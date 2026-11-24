---
title: Business logic flaws and race conditions
description: Double-booked appointments, reused refunds, skipped workflow steps and TOCTOU bugs, fixed with Postgres transactions, row locks, constraints and idempotency keys.
sidebar:
  order: 9
---

Some of the most damaging bugs contain no malicious payload at all. Every request is well formed and authenticated; the attacker just uses your features in an order, or at a speed, you did not expect. This page shows how that happens in ClinicLite and how to make the database enforce your rules.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Picture a clinic with two receptionists sharing one paper appointment book. A patient phones each of them at the same moment asking for the last 9:00 slot. Both look at the book, both see it free, both write a name in. Two patients turn up at 9:00. Nobody broke in; the process allowed it.

A [**business logic flaw**](/start-here/glossary/#business-logic-flaw) is a gap between what your rules say and what your code enforces. A [**race condition**](/start-here/glossary/#race-condition) is the special case where the outcome depends on the timing of two operations that overlap. Scanners rarely find either, because the requests look normal.

In ClinicLite this shows up as double-booked video visits, a "first visit free" coupon redeemed ten times, a refund issued twice, or a prescription renewal that skips the clinician-review step. In the OWASP Top 10 (2021) these fall under A04 Insecure Design, and skipped steps often also under A01 Broken Access Control. Relevant [**CWE**](/start-here/glossary/#cwe) ids are CWE-362 (race condition), CWE-367 (time-of-check time-of-use), CWE-840 (business logic errors) and CWE-841 (improper enforcement of behavioural workflow).

## How it works

### Check, then act

Most race bugs follow one pattern: read some state, decide, then write. If two requests both read before either writes, both decisions are based on stale state. This is called [**TOCTOU**](/start-here/glossary/#toctou), time-of-check to time-of-use.

```text
 time   Request A (patient 1)               Request B (patient 2)
  |     SELECT slot 42 -> status 'open'
  |                                         SELECT slot 42 -> status 'open'
  |     "open, so book it"                  "open, so book it"
  |     UPDATE slot 42 SET patient=1
  |                                         UPDATE slot 42 SET patient=2
  v     COMMIT  -> 200 OK                   COMMIT  -> 200 OK
                       result: one slot, two confirmation emails
```

The window between the `SELECT` and the `UPDATE` might be only a few milliseconds. An attacker with a script can send 30 requests in that window. A web framework running several workers and async tasks makes the overlap easy.

### Multi-step workflows

The second pattern is skipping steps. A prescription renewal in ClinicLite should go: patient requests, clinician reviews, clinician approves, pharmacy is notified. If the "notify pharmacy" endpoint only checks [**authentication**](/start-here/glossary/#authentication) (that the caller is logged in) and not [**authorization**](/start-here/glossary/#authorization) plus workflow state, a patient can call it directly. The server must track the state of each workflow and refuse transitions that are not allowed, rather than trusting the front end to show buttons in order.

### The fixes, in one picture

```text
 Problem                       Database tool that fixes it
 +--------------------------+  +-----------------------------------------------+
 | two writers, one row     |  | SELECT ... FOR UPDATE (row lock) in a txn     |
 | "only one may exist"     |  | UNIQUE constraint / partial unique index      |
 | "count must not go < 0"  |  | atomic UPDATE ... WHERE stock > 0 RETURNING   |
 | client retries / doubles |  | idempotency key with a UNIQUE constraint      |
 | steps out of order       |  | state column + allowed transitions in UPDATE  |
 +--------------------------+  +-----------------------------------------------+
```

The theme: put the rule where all concurrent requests must pass through it, which is the database, inside a [**database transaction**](/start-here/glossary/#database-transaction): a group of statements that commit together or not at all.

## A worked example

### Double booking

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

app = FastAPI()

@app.post("/slots/{slot_id}/book")
async def book(slot_id: int, db: AsyncSession = Depends(get_db),
               user=Depends(current_patient)):
    row = (await db.execute(
        text("SELECT status FROM slots WHERE id = :id"), {"id": slot_id})).one()
    if row.status != "open":                      # time of check
        raise HTTPException(409, "Slot taken")
    await db.execute(text(                         # time of use
        "UPDATE slots SET status = 'booked', patient_id = :p WHERE id = :id"),
        {"p": user.id, "id": slot_id})
    await db.commit()
    await send_confirmation(user, slot_id)
    return {"ok": True}
```

Two concurrent requests both pass the check, and both get confirmations.

```python
# FIXED
@app.post("/slots/{slot_id}/book")
async def book(slot_id: int, db: AsyncSession = Depends(get_db),
               user=Depends(current_patient)):
    async with db.begin():
        row = (await db.execute(text(
            "SELECT status FROM slots WHERE id = :id FOR UPDATE"),
            {"id": slot_id})).one_or_none()
        if row is None or row.status != "open":
            raise HTTPException(409, "Slot taken")
        await db.execute(text(
            "UPDATE slots SET status = 'booked', patient_id = :p WHERE id = :id"),
            {"p": user.id, "id": slot_id})
    await send_confirmation(user, slot_id)       # only after the commit succeeded
    return {"ok": True}
```

`SELECT ... FOR UPDATE` takes a row lock. The second request waits at that line until the first commits, then reads `booked` and gets 409. An even simpler version needs no explicit lock, because a single statement is atomic:

```sql
-- FIXED
UPDATE slots SET status = 'booked', patient_id = $1
WHERE id = $2 AND status = 'open'
RETURNING id;       -- zero rows returned means someone else got it
```

Add a constraint as a backstop, so even a future bug cannot create two bookings for one slot:

```sql
-- FIXED
CREATE UNIQUE INDEX one_active_booking_per_slot
  ON appointments (slot_id) WHERE status IN ('booked', 'checked_in');
```

### Coupon and refund reuse

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
@app.post("/payments/{payment_id}/refund")
async def refund(payment_id: int, db: AsyncSession = Depends(get_db),
                 user=Depends(current_staff)):
    p = await get_payment(db, payment_id)
    if p.refunded:
        raise HTTPException(409, "Already refunded")
    await payments_provider.refund(p.provider_charge_id, p.amount)
    await mark_refunded(db, payment_id)
    return {"ok": True}
```

Two parallel clicks, or a retry after a slow response, both pass `if p.refunded` and money goes out twice. The fix combines an [**idempotency**](/start-here/glossary/#idempotency) key (a unique id the client sends so retries of the same operation are recognised) with a constraint and a state transition:

```python
# FIXED
from fastapi import Header
from sqlalchemy.exc import IntegrityError

@app.post("/payments/{payment_id}/refund")
async def refund(payment_id: int, idempotency_key: str = Header(...),
                 db: AsyncSession = Depends(get_db), user=Depends(current_staff)):
    try:
        async with db.begin():
            # refunds.payment_id is UNIQUE: one refund per payment, ever
            await db.execute(text(
                "INSERT INTO refunds (payment_id, idempotency_key, status, created_by) "
                "VALUES (:pid, :key, 'pending', :uid)"),
                {"pid": payment_id, "key": idempotency_key, "uid": user.id})
            updated = await db.execute(text(
                "UPDATE payments SET state = 'refund_pending' "
                "WHERE id = :pid AND state = 'captured' RETURNING provider_charge_id, amount"),
                {"pid": payment_id})
            p = updated.one_or_none()
            if p is None:
                raise HTTPException(409, "Payment not refundable")
    except IntegrityError:
        return await existing_refund_response(db, payment_id)   # replay, not a new refund
    # Pass the same key on to the provider so its side is idempotent too
    await payments_provider.refund(p.provider_charge_id, p.amount,
                                   idempotency_key=idempotency_key)
    await mark_refund_done(db, payment_id)
    return {"ok": True}
```

The `UPDATE ... WHERE state = 'captured'` is also how you stop skipped workflow steps: every transition names the state it must come from. For the prescription flow, `UPDATE renewals SET state='sent_to_pharmacy' WHERE id=:id AND state='approved' AND approved_by IS NOT NULL` makes the skip impossible, whatever the front end does. See [webhooks and idempotency](/api/webhooks-idempotency/) for the same idea on incoming events.

### How to test for it

Race conditions need truly parallel requests. On your own local stack, use `asyncio` and `httpx` to fire many at once:

```python
# race_test.py: run only against your own local ClinicLite
import asyncio
import httpx

URL = "http://localhost:8000/slots/42/book"
TOKENS = [f"test-patient-{i}" for i in range(20)]   # seeded local test users

async def one(client: httpx.AsyncClient, token: str) -> int:
    r = await client.post(URL, headers={"Authorization": f"Bearer {token}"})
    return r.status_code

async def main() -> None:
    limits = httpx.Limits(max_connections=50)
    async with httpx.AsyncClient(limits=limits, timeout=10) as client:
        codes = await asyncio.gather(*(one(client, t) for t in TOKENS))
    print({c: codes.count(c) for c in set(codes)})

asyncio.run(main())
```

On the vulnerable version you will often see several `200`s. On the fixed version you must see exactly one `200` and the rest `409`. Then check the database directly: `SELECT slot_id, count(*) FROM appointments GROUP BY 1 HAVING count(*) > 1` must return nothing. Run it ten times, since races are probabilistic.

Also test logic by hand: call each workflow step's endpoint directly, out of order, as each role. Replay the same refund request with the same and with different idempotency keys. Try negative quantities and amounts, and coupons on someone else's account. Burp Suite's Repeater can send a group of requests in parallel for the same purpose; see [Burp Suite and ZAP](/offensive/burp-zap/).

## Common mistakes

- Checking in application code only. A Python `if` cannot see what another worker is doing. Put the rule in a constraint or a conditional `UPDATE`.
- Locking outside a transaction. `FOR UPDATE` only holds the lock until the transaction ends. In autocommit mode it is released immediately and protects nothing.
- Side effects before commit. Sending the email or calling the payment provider before the commit means a rolled-back booking still told the patient "confirmed". Commit first, then act, or use an outbox table.
- Trusting the front end to enforce order. Hiding a button is not a control. The server must know each workflow's state and the allowed transitions.
- Idempotency keys without a unique constraint. Storing the key but checking it with a `SELECT` first is the same TOCTOU bug again.
- Testing only one request at a time. Unit tests run serially and will never show a race. Add a parallel test like the one above to CI. See [security testing in CI](/sdlc/security-in-ci/).

## Try it yourself

1. Build the vulnerable booking endpoint against a local Postgres in Docker, seed 20 test patients and run `race_test.py`. Count double bookings, then apply each fix in turn.
2. Work through the PortSwigger Web Security Academy labs on race conditions and on business logic vulnerabilities.
3. Run OWASP Juice Shop locally and solve its challenges around coupons, negative quantities and order manipulation.
4. Map ClinicLite's prescription renewal as a state machine on paper and list, for each endpoint, which state it must start from. Compare with your [**threat model**](/start-here/glossary/#threat-model), built as in [the STRIDE walkthrough](/sdlc/threat-modeling-stride/).

## Key terms

- [**Business logic flaw**](/start-here/glossary/#business-logic-flaw): a gap between your rules and what your code enforces.
- [**Race condition**](/start-here/glossary/#race-condition): a bug that depends on the timing of overlapping operations.
- [**TOCTOU**](/start-here/glossary/#toctou): state changes between when you check it and when you use it.
- [**Idempotency**](/start-here/glossary/#idempotency): repeating an operation has the same effect as doing it once.
- [**Database transaction**](/start-here/glossary/#database-transaction): statements that commit together or not at all.
- [**Authorization**](/start-here/glossary/#authorization): deciding what a logged-in user may do.
- [**CWE**](/start-here/glossary/#cwe): MITRE's catalogue of weakness types.

## Go deeper

- [OWASP Top 10 (2021): A04 Insecure Design](https://owasp.org/Top10/A04_2021-Insecure_Design/)
- [PortSwigger: Race conditions](https://portswigger.net/web-security/race-conditions)
- [PortSwigger: Business logic vulnerabilities](https://portswigger.net/web-security/logic-flaws)
- [PostgreSQL docs: Explicit locking](https://www.postgresql.org/docs/current/explicit-locking.html)
- [PostgreSQL docs: Transaction isolation](https://www.postgresql.org/docs/current/transaction-iso.html)
- [CWE-367: Time-of-check Time-of-use Race Condition](https://cwe.mitre.org/data/definitions/367.html)
