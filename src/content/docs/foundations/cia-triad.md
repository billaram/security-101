---
title: The CIA triad
description: Confidentiality, integrity and availability, plus authenticity and non-repudiation, explained with ClinicLite examples and FastAPI code.
sidebar:
  order: 1
---

Almost every security decision comes down to protecting one of three properties: keeping data secret, keeping it correct, and keeping it reachable. This page explains that trio, the [**CIA triad**](/start-here/glossary/#cia-triad), and two close relatives you will meet constantly in healthcare.

## Why it matters

Think about a paper medical chart in a clinic. You would be upset if a stranger read it (a secrecy problem). You would be alarmed if someone quietly changed your allergy from "penicillin" to "none" (a correctness problem). And you would be stuck if the chart was locked in a room nobody could open on the day of your surgery (an access problem).

Those are three different failures with three different fixes. A lock on the filing cabinet stops strangers reading it, but does nothing about the wrong allergy. A backup copy helps when the room is locked, but makes secrecy harder because now there are two copies to protect.

The CIA triad gives you names for these three goals so you can ask, for every feature: which of them matters most here, and what protects each one? It is the simplest checklist in security and still one of the most useful.

## How it works

### Confidentiality

[**Confidentiality**](/start-here/glossary/#confidentiality) means only the right people (and systems) can read the data. In ClinicLite, that means a patient sees only their own records, a clinician sees only their clinic's patients, and the LLM provider sees only what you deliberately send it.

Typical controls: [**authentication**](/start-here/glossary/#authentication) (proving who you are), [**authorization**](/start-here/glossary/#authorization) (checking what you may do), and [**encryption**](/start-here/glossary/#encryption) (scrambling data so it is useless without a key).

### Integrity

[**Integrity**](/start-here/glossary/#integrity) means data is correct and has not been changed by anyone who should not change it, or in ways nobody can see. A lab result showing potassium at 4.1 must not become 6.1 because of a bug, a malicious insider or a tampered message.

Typical controls: authorization on writes, database constraints, input validation, version history, and cryptographic checks such as a [**hash function**](/start-here/glossary/#hash-function) or [**HMAC**](/start-here/glossary/#hmac) that detect any change to a message.

### Availability

[**Availability**](/start-here/glossary/#availability) means the system works when people need it. A telehealth app that is down during clinic hours is a clinical problem, not just an inconvenience.

Typical controls: capacity limits, [**rate limiting**](/start-here/glossary/#rate-limiting), timeouts, redundancy across zones, and a tested [**backup**](/start-here/glossary/#backup) you can restore.

### The two relatives: authenticity and non-repudiation

Two more properties come up constantly, especially in healthcare and payments.

[**Authenticity**](/start-here/glossary/#authenticity) means you can trust *where* something came from. Was this prescription really issued by Dr. Rao, or by someone with her session cookie? Was this webhook really sent by your lab partner?

[**Non-repudiation**](/start-here/glossary/#non-repudiation) means someone cannot later credibly deny they did something. If a clinician signs off a lab result and the patient is harmed, the record of who signed, and when, must hold up. A [**digital signature**](/start-here/glossary/#digital-signature) plus a tamper-evident [**audit log**](/start-here/glossary/#audit-log) gets you close.

```text
                     +-------------------+
                     |  Confidentiality  |   who can READ it?
                     +---------+---------+
                              / \
                             /   \
                            /     \
          +----------------+       +----------------+
          |   Integrity    |-------|  Availability  |
          | is it CORRECT? |       | can I REACH it?|
          +----------------+       +----------------+

   Relatives:  Authenticity      -> did it really come from who it claims?
               Non-repudiation   -> can they deny doing it later?
```

### The goals pull against each other

The three goals often trade off. More copies of data (good for availability) means more places to leak (bad for confidentiality). Strict locking of records (good for confidentiality) can block a clinician in an emergency (bad for availability). Healthcare systems handle this with things like "break-glass" access: emergency access is allowed, but loudly logged and reviewed.

Good security design names the trade-off and picks deliberately instead of maximising one goal by accident.

## A worked example

Let us look at two ClinicLite endpoints, one through the availability lens and one through integrity.

### Availability: an unbounded list endpoint

Clinicians see a list of messages from patients. The first version lets the client choose how many to fetch.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db
from .models import Message

router = APIRouter()

@router.get("/messages")
def list_messages(limit: int = 50, clinic_id: int = 0, db: Session = Depends(get_db)):
    rows = db.scalars(
        select(Message).where(Message.clinic_id == clinic_id).limit(limit)
    ).all()
    return [{"id": m.id, "body": m.body} for m in rows]
```

Two CIA failures hide here. Availability: anyone can send `?limit=50000000`, forcing Postgres to read and the API to serialise millions of rows; a few parallel requests and the app stops responding for everyone. Confidentiality: `clinic_id` comes from the query string, so a caller can read any clinic's messages.

```python
# FIXED
from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from .auth import CurrentUser, get_current_user
from .db import get_db
from .models import Message

router = APIRouter()

@router.get("/messages")
def list_messages(
    limit: int = Query(default=20, ge=1, le=100),    # hard upper bound
    before_id: int | None = Query(default=None, ge=1),  # keyset pagination
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = select(Message).where(Message.clinic_id == user.clinic_id)
    if before_id is not None:
        stmt = stmt.where(Message.id < before_id)
    rows = db.scalars(stmt.order_by(Message.id.desc()).limit(limit)).all()
    return [{"id": m.id, "body": m.body} for m in rows]
```

FastAPI rejects out-of-range values with a 422 before your code runs. Pair this with a statement timeout on the database role (`ALTER ROLE cliniclite_api SET statement_timeout = '5s';`) and rate limiting at the edge, and one caller can no longer starve everyone else.

### Integrity and non-repudiation: amending a lab result

Lab results sometimes need correcting. The naive version overwrites the value in place.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
@router.put("/lab-results/{result_id}")
def update_result(result_id: int, value: str, db: Session = Depends(get_db)):
    result = db.get(LabResult, result_id)
    result.value = value          # old value is gone forever
    db.commit()
    return {"ok": True}
```

Anyone who can reach this endpoint can change any result, and afterwards nobody can tell what it used to say or who changed it. That breaks integrity (unauthorised change) and non-repudiation (no record of who did it).

```python
# FIXED
from datetime import datetime, timezone

from fastapi import HTTPException
from pydantic import BaseModel, Field

class Amendment(BaseModel):
    value: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=5, max_length=500)

@router.post("/lab-results/{result_id}/amendments", status_code=201)
def amend_result(
    result_id: int,
    body: Amendment,
    user: CurrentUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if "lab:amend" not in user.permissions:
        raise HTTPException(status_code=403)
    current = db.scalar(
        select(LabResult).where(
            LabResult.id == result_id, LabResult.clinic_id == user.clinic_id
        )
    )
    if current is None:
        raise HTTPException(status_code=404)
    # Append a new version; never overwrite history.
    db.add(LabResultVersion(
        result_id=current.id,
        previous_value=current.value,
        new_value=body.value,
        reason=body.reason,
        amended_by=user.id,
        amended_at=datetime.now(timezone.utc),
    ))
    current.value = body.value
    db.commit()
    return {"result_id": current.id, "value": current.value}
```

Now only users with the right permission, within their own clinic, can amend; every change keeps the old value, a reason, a person and a time. To make that history tamper-evident, the [logging page](/data/logging-without-leaking/) shows shipping audit records to append-only storage that the API itself cannot rewrite.

## Common mistakes

- *Thinking security means only confidentiality.* Teams encrypt everything, then lose a week of data because nobody tested restores. Availability and integrity failures hurt patients just as much.
- *Assuming encryption gives integrity.* Some encryption modes let an attacker flip bits without the key. Use authenticated encryption such as AES-GCM; the [symmetric encryption page](/crypto/symmetric-encryption/) explains why.
- *Overwriting records in place.* Without history, you cannot detect tampering or answer "who changed this?" Health data should be versioned or append-only.
- *Ignoring cheap availability attacks.* Unbounded queries, huge uploads and slow regexes let one user take you down without any "hacking" at all.
- *Confusing a log with non-repudiation.* A log the same admin can edit proves little. Evidence needs to be stored where the actor cannot change it.

## Try it yourself

On your own machine, with a small FastAPI app:

1. Write a list endpoint with `limit: int = 50` and no bounds, backed by SQLite or a local Postgres with 200,000 fake rows (generate them with a short Python loop).
2. Call it with `curl "http://localhost:8000/messages?limit=200000"` and time it with `time`. Watch memory in your activity monitor.
3. Change the parameter to `Query(default=20, ge=1, le=100)` and repeat. Note the 422 response.
4. For one table in your own app, write down which CIA property matters most and which control protects it. If you cannot name a control for one of them, you have found your next task.

## Key terms

- [**CIA triad**](/start-here/glossary/#cia-triad): confidentiality, integrity, availability; the three core security goals.
- [**Confidentiality**](/start-here/glossary/#confidentiality): only the right parties can read data.
- [**Integrity**](/start-here/glossary/#integrity): data is correct and unchanged except by authorised actions.
- [**Availability**](/start-here/glossary/#availability): the system works when needed.
- [**Authenticity**](/start-here/glossary/#authenticity): you can verify where something came from.
- [**Non-repudiation**](/start-here/glossary/#non-repudiation): an actor cannot credibly deny an action.
- [**Audit log**](/start-here/glossary/#audit-log): a record of who did what, when, kept for accountability.
- [**HMAC**](/start-here/glossary/#hmac): a keyed checksum proving a message was not altered.
- [**Digital signature**](/start-here/glossary/#digital-signature): proof, using a private key, that a specific party produced data.
- [**Rate limiting**](/start-here/glossary/#rate-limiting): capping how many requests a caller can make.

## Go deeper

- [NIST glossary: confidentiality](https://csrc.nist.gov/glossary/term/confidentiality): the formal definition, with links to integrity and availability.
- [NIST SP 800-12 Rev. 1, An Introduction to Information Security](https://csrc.nist.gov/pubs/sp/800/12/r1/final): a readable government primer.
- [HHS: Summary of the HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/laws-regulations/index.html): note how it frames confidentiality, integrity and availability of ePHI.
- [OWASP Denial of Service Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html): practical availability controls.
- [FastAPI: query parameters and validation](https://fastapi.tiangolo.com/tutorial/query-params-str-validations/): how `Query` bounds work.
