---
title: Webhooks, idempotency and replay protection
description: Verify webhook signatures over the raw body, reject replays, make retries safe with idempotency keys in Postgres, and send webhooks without creating new risks.
sidebar:
  order: 4
---

ClinicLite receives webhooks from its payment and video providers, and sends webhooks to clinics' own systems. This page covers how to tell a genuine webhook from a forged one, how to survive the same event arriving twice, and how to make your own endpoints safe to retry.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

A [**webhook**](/start-here/glossary/#webhook) is an HTTP request another system sends to you when something happens: "payment succeeded", "video visit ended". It is like a courier dropping a letter through your door. Anyone can walk up and push an envelope through, so you need a wax seal you can check, and you need to notice when someone slips in a photocopy of yesterday's letter.

Without a signature check, an attacker who finds `https://api.cliniclite.example/webhooks/payments` can post `{"type": "payment.succeeded"}` and get a free consultation. Without replay protection, they can capture one genuine signed request and send it again later. And because providers retry when your server is slow, even honest traffic delivers duplicates: you must not charge a card or issue a prescription twice.

## How it works

### Signatures with HMAC

An [**HMAC**](/start-here/glossary/#hmac) (hash-based message authentication code) is a short fingerprint computed from a message and a shared [**secret**](/start-here/glossary/#secret). Only someone with the secret can produce the right fingerprint, and changing one byte of the message changes it completely. It proves [**integrity**](/start-here/glossary/#integrity) (not modified) and [**authenticity**](/start-here/glossary/#authenticity) (came from the secret holder).

Most providers sign `timestamp + "." + raw_body` and send the result in a header. Two details matter:

- *Sign and verify the raw bytes.* If you parse JSON and re-serialize it, key order and whitespace may change and the HMAC will not match. Worse, code that verifies a re-serialized object can be tricked by duplicate keys.
- *Compare in constant time.* A normal `==` stops at the first differing byte, so response time hints at how many bytes were right. A [**constant-time comparison**](/start-here/glossary/#constant-time-comparison) always takes the same time.

### Replay protection

A [**replay attack**](/start-here/glossary/#replay-attack) resends a valid, signed message. Two layers stop it. First, a timestamp tolerance: reject anything signed more than about five minutes ago. Second, an event ID store: record every event ID you have processed and ignore repeats. The timestamp keeps the store small; the store catches replays inside the window.

### Idempotency

[**Idempotency**](/start-here/glossary/#idempotency) means doing something twice has the same effect as doing it once. An [**idempotency key**](/start-here/glossary/#idempotency-key) is a unique value the client sends with a request (often an `Idempotency-Key` header) so the server can recognise a retry and return the original result instead of acting again.

```text
 provider                         ClinicLite webhook endpoint                Postgres
    |  POST /webhooks/payments          |                                       |
    |  Sig: t=1732440000,v1=ab12...     |                                       |
    |---------------------------------->| 1. read raw body                      |
    |                                   | 2. |now - t| <= 300s ?                |
    |                                   | 3. HMAC(secret, t.body) == v1 ?       |
    |                                   |    (constant time)                    |
    |                                   | 4. INSERT event_id ON CONFLICT ------>|
    |                                   |    new? -> process   seen? -> skip    |
    |<----------------------------------| 5. 2xx quickly (queue slow work)      |
    |   no 2xx? provider retries later  |                                       |
```

## A worked example

### Receiving: the naive handler

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import hashlib, hmac, json, os
from fastapi import FastAPI, Request

app = FastAPI()
SECRET = os.environ["PAYMENTS_WEBHOOK_SECRET"].encode()

@app.post("/webhooks/payments")
async def payments_webhook(request: Request):
    event = await request.json()
    expected = hmac.new(SECRET, json.dumps(event).encode(), hashlib.sha256).hexdigest()
    if request.headers.get("x-signature") != expected:   # timing leak, re-serialized body
        return {"ok": False}                             # 200 on failure, too
    if event["type"] == "payment.succeeded":
        await mark_appointment_paid(event["data"]["appointment_id"])  # runs on every replay
    return {"ok": True}
```

Problems: the HMAC is over re-serialized JSON, the compare is not constant time, there is no timestamp so a captured request works forever, duplicates are processed every time, and a bad signature still gets a 200.

### Receiving: the fixed handler

```python
# FIXED
import hashlib
import hmac
import json
import os
import time

import asyncpg
from fastapi import FastAPI, HTTPException, Request

app = FastAPI()
SECRETS = [s.encode() for s in os.environ["PAYMENTS_WEBHOOK_SECRETS"].split(",")]  # allows rotation
TOLERANCE_SECONDS = 300

def parse_sig_header(header: str) -> tuple[int, list[str]]:
    parts = [p.split("=", 1) for p in header.split(",") if "=" in p]
    ts = next(int(v) for k, v in parts if k == "t")
    sigs = [v for k, v in parts if k == "v1"]
    return ts, sigs

def verify(raw: bytes, header: str) -> None:
    try:
        ts, sigs = parse_sig_header(header)
    except (StopIteration, ValueError):
        raise HTTPException(400, "bad signature header")
    if abs(time.time() - ts) > TOLERANCE_SECONDS:
        raise HTTPException(400, "stale timestamp")
    signed = str(ts).encode() + b"." + raw
    for secret in SECRETS:
        expected = hmac.new(secret, signed, hashlib.sha256).hexdigest()
        if any(hmac.compare_digest(expected, s) for s in sigs):
            return
    raise HTTPException(400, "bad signature")

@app.post("/webhooks/payments")
async def payments_webhook(request: Request):
    raw = await request.body()                      # exact bytes the provider signed
    verify(raw, request.headers.get("x-signature", ""))
    event = json.loads(raw)

    pool: asyncpg.Pool = request.app.state.pool
    async with pool.acquire() as conn, conn.transaction():
        inserted = await conn.fetchval(
            """INSERT INTO webhook_events (provider, event_id, received_at)
               VALUES ('payments', $1, now())
               ON CONFLICT (provider, event_id) DO NOTHING
               RETURNING 1""",
            event["id"],
        )
        if inserted is None:
            return {"ok": True, "duplicate": True}  # already handled: acknowledge, do nothing
        if event["type"] == "payment.succeeded":
            await enqueue_job(conn, "mark_paid", event["data"]["appointment_id"])
    return {"ok": True}
```

The event row and the queued job commit in one transaction, so a crash cannot record the event without the work or vice versa. The handler returns quickly; a worker does the slow part. Some providers publish an SDK that does this verification for you; prefer it when available.

### Making your own API safe to retry

ClinicLite's mobile app calls `POST /prescriptions/{id}/refill-requests`. On a flaky train connection the app retries, and a pharmacist sees three refill requests. Idempotency keys fix that.

```sql
-- FIXED
CREATE TABLE idempotency_keys (
  user_id       bigint      NOT NULL,
  key           text        NOT NULL CHECK (length(key) BETWEEN 16 AND 128),
  request_hash  text        NOT NULL,
  status_code   int,
  response_body jsonb,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, key)
);
```

```python
# FIXED  (continues the app above)
import hashlib
import json

from fastapi import Depends, Header
from fastapi.responses import JSONResponse

@app.post("/prescriptions/{rx_id}/refill-requests", status_code=201)
async def request_refill(
    rx_id: int,
    request: Request,
    idempotency_key: str = Header(min_length=16, max_length=128),
    user=Depends(current_user),
):
    req_hash = hashlib.sha256(f"{rx_id}:".encode() + await request.body()).hexdigest()
    pool: asyncpg.Pool = request.app.state.pool
    async with pool.acquire() as conn, conn.transaction():
        claimed = await conn.fetchval(
            """INSERT INTO idempotency_keys (user_id, key, request_hash)
               VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING 1""",
            user.id, idempotency_key, req_hash,
        )
        if claimed is None:
            row = await conn.fetchrow(
                """SELECT request_hash, status_code, response_body FROM idempotency_keys
                   WHERE user_id = $1 AND key = $2 FOR UPDATE""",
                user.id, idempotency_key,
            )
            if row["request_hash"] != req_hash:
                raise HTTPException(422, "key reused with a different request")
            return JSONResponse(json.loads(row["response_body"]), status_code=row["status_code"])

        refill = await create_refill_request(conn, rx_id, user)   # checks ownership inside
        body = {"refill_request_id": refill.id}
        await conn.execute(
            """UPDATE idempotency_keys SET status_code = 201, response_body = $3
               WHERE user_id = $1 AND key = $2""",
            user.id, idempotency_key, json.dumps(body),
        )
    return body
```

Keys are scoped per user, so one user cannot read another's stored response by guessing a key. Because the insert and the work share a transaction, a concurrent retry blocks on the row lock until the first finishes, then sees the stored result. Delete keys older than a day or so with a scheduled job.

### Sending webhooks safely

When ClinicLite notifies a clinic's system that "lab result ready", you are the provider:

- *Sign every delivery* with a per-subscriber secret, including a timestamp and a unique event ID, and support two active secrets during rotation.
- *Send thin events.* Put `{"type": "lab_result.ready", "id": "lr_9131"}` in the payload, not the result itself. The receiver fetches details through your authorized API, so a misconfigured endpoint does not receive [**PHI**](/start-here/glossary/#phi).
- *Treat subscriber URLs as hostile.* A clinic admin who can set a webhook URL can point it at your internal network. Require HTTPS, resolve and block private addresses, disable redirects. That is [**SSRF**](/start-here/glossary/#ssrf) defense; see [SSRF](/web/ssrf/).
- *Retry with backoff.* Use short timeouts, exponential backoff with jitter, a cap on attempts, and a dead-letter list you can inspect.

## Common mistakes

- *Verifying parsed JSON instead of raw bytes.* Frameworks that parse the body before your code runs can make the raw bytes unavailable. Read the body once as bytes, verify, then parse.
- *Using `==` for signatures.* Use `hmac.compare_digest` in Python or `crypto.timingSafeEqual` in Node.
- *No timestamp check.* A signature with no expiry is a permanent pass for anyone who captures one request.
- *Doing slow work before replying.* Providers time out and retry, multiplying duplicates. Acknowledge fast and queue the work.
- *Trusting the payload's claims.* Even a signed event says only that the provider sent it. For high-stakes actions, fetch the object from the provider's API to confirm its current state.
- *Global idempotency keys.* Keys not scoped to the caller let one user collide with, or read, another user's result.
- *Logging the secret or full payload.* Webhook bodies often contain PHI and payment data; log event IDs and types.

## Try it yourself

1. Build the fixed webhook receiver locally. Write a small script that signs a payload with your test secret and posts it with `curl`. Confirm it is accepted.
2. Change one byte of the body, then resend with a timestamp ten minutes old. Confirm both are rejected with 400.
3. Send the same valid event twice and check that `webhook_events` has one row and one job.
4. Fire five concurrent refill requests with the same idempotency key (for example with `xargs -P 5`) and confirm exactly one refill row exists. Then reuse the key with a different body and expect 422.

## Key terms

- [**Webhook**](/start-here/glossary/#webhook): an HTTP callback one system sends another when an event happens.
- [**HMAC**](/start-here/glossary/#hmac): a keyed fingerprint proving a message came from a secret holder and was not changed.
- [**Secret**](/start-here/glossary/#secret): a value such as a key or password that must stay private.
- [**Integrity**](/start-here/glossary/#integrity): assurance that data has not been altered.
- [**Authenticity**](/start-here/glossary/#authenticity): assurance that data came from who it claims.
- [**Constant-time comparison**](/start-here/glossary/#constant-time-comparison): comparing secrets without leaking information through timing.
- [**Replay attack**](/start-here/glossary/#replay-attack): resending a captured valid message.
- [**Idempotency**](/start-here/glossary/#idempotency): repeating an action has no extra effect.
- [**Idempotency key**](/start-here/glossary/#idempotency-key): a client-chosen ID that lets a server recognise retries.
- [**SSRF**](/start-here/glossary/#ssrf): tricking a server into calling addresses the attacker chooses.
- [**PHI**](/start-here/glossary/#phi): health information tied to an identifiable person.

## Go deeper

- [RFC 2104: HMAC](https://datatracker.ietf.org/doc/html/rfc2104)
- [CWE-208: Observable Timing Discrepancy](https://cwe.mitre.org/data/definitions/208.html)
- [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)
- [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [PostgreSQL: INSERT ... ON CONFLICT](https://www.postgresql.org/docs/current/sql-insert.html)
- [MDN: Idempotent](https://developer.mozilla.org/en-US/docs/Glossary/Idempotent)
