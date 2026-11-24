---
title: Core security principles
description: Defense in depth, least privilege, secure defaults, failing safely and separation of duties, applied to ClinicLite with FastAPI and Postgres examples.
sidebar:
  order: 4
---

A handful of design principles explain why most good security controls look the way they do. Learn these five and you can judge a new design, or a pull request, even before you know the specific attack it might face.

## Why it matters

A hospital pharmacy does not rely on one thing to stop the wrong drug reaching a patient. The doctor writes the order, a pharmacist checks it, the cabinet only opens for the right badge, a nurse scans the patient's wristband, and every step is logged. Any one of those can fail, and the patient is usually still safe.

That is not bureaucracy for its own sake. It is a set of principles: several independent layers, each person able to do only their part, safe settings by default, stopping (not guessing) when something is wrong, and no single person able to do the whole dangerous thing alone.

Software teams rediscover these principles the hard way, one incident at a time. Learning them up front lets you build them into ClinicLite from the first commit, where they are cheap, instead of retrofitting them after a breach, where they are expensive.

## How it works

### Defense in depth

[**Defense in depth**](/start-here/glossary/#defense-in-depth) means stacking several independent controls so one failure does not lead to a breach. The key word is *independent*: two checks that share the same bug are one check.

```text
  Request to read a lab result
        |
        v
  [1] Ingress: TLS, rate limit, WAF       -- stops floods and junk
        |
        v
  [2] API: verify session, check role     -- stops strangers
        |
        v
  [3] API: query filters clinic + owner   -- stops IDOR
        |
        v
  [4] Postgres row-level security         -- stops a missed filter in [3]
        |
        v
  [5] Audit log + alert on bulk reads     -- catches what slipped past
```

If a developer forgets the filter in layer 3, layer 4 still blocks the cross-clinic read, and layer 5 tells you someone tried.

### Least privilege

The [**principle of least privilege**](/start-here/glossary/#principle-of-least-privilege) says every user, service and process gets only the access it needs, for only as long as it needs it. The ClinicLite API needs to read and write appointments; it does not need to drop tables or create database users. A support agent needs to reset a patient's MFA; they do not need to read clinical notes.

Least privilege does not stop compromise. It limits the [**blast radius**](/start-here/glossary/#blast-radius): how much damage a compromised part can do.

### Secure defaults

[**Secure defaults**](/start-here/glossary/#secure-defaults) means the out-of-the-box setting is the safe one, and being less safe requires a deliberate, visible choice. New ClinicLite endpoints should require authentication unless someone explicitly marks them public. New S3 buckets should be private. New staff accounts should have no permissions until assigned a role.

People rarely change defaults. If the default is insecure, most deployments will be.

### Fail safely

To [**fail safe**](/start-here/glossary/#fail-safe) (also called "fail closed" or "fail secure") means that when something breaks, the system denies access rather than allowing it. If the authorization service times out, the answer is "no", not "probably fine". If a signature check throws an exception, the webhook is rejected.

Failing safely costs some availability, which is a real trade-off in healthcare. The usual answer is to fail closed for *access decisions* and design separate, logged "break-glass" paths for genuine emergencies.

### Separation of duties

[**Separation of duties**](/start-here/glossary/#separation-of-duties) means no single person (or single credential) can complete a high-risk action alone. At ClinicLite, the engineer who writes a database migration should not be the only one who approves it into production, and the person who requests a bulk patient export should not be the one who approves it.

This protects against honest mistakes and against a single compromised account. It is why branch protection with required reviews matters ([Security testing in CI](/sdlc/security-in-ci/)).

## A worked example

Two snippets from ClinicLite, each breaking a principle, then fixed.

### Failing open on an authorization check

ClinicLite calls a small policy service to decide whether a clinician may view a patient. The first version tries to be "resilient".

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import httpx

async def can_view_patient(user_id: int, patient_id: int) -> bool:
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await client.get(
                "http://policy:8080/check",
                params={"user": user_id, "patient": patient_id},
            )
            return r.json()["allowed"]
    except Exception:
        # Don't block clinicians if the policy service is flaky.
        return True
```

Anyone who can make the policy service slow (by flooding it, for example) gets access to every patient. A non-200 response with an unexpected body also falls into the `except` and returns `True`.

```python
# FIXED
import logging

import httpx

log = logging.getLogger("authz")

async def can_view_patient(user_id: int, patient_id: int) -> bool:
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await client.get(
                "http://policy:8080/check",
                params={"user": user_id, "patient": patient_id},
            )
            r.raise_for_status()
            return r.json().get("allowed") is True   # anything but an explicit True is "no"
    except (httpx.HTTPError, ValueError):
        log.warning("authz check failed closed user=%s", user_id)
        return False
```

Notice three things: only an explicit `True` grants access, errors deny, and the failure is logged so the on-call engineer sees it.

### An all-powerful database user

The API connects to Postgres as the user that created the database.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sql
-- VULNERABLE
-- API connects as the owner: can read every table, alter schema, drop data.
CREATE ROLE cliniclite LOGIN SUPERUSER PASSWORD 'change-me';
```

One SQL injection bug now means an attacker can read every table, disable row-level security, or delete the database.

```sql
-- FIXED
-- Owner role: used only by migrations in CI, never by the running app.
CREATE ROLE cliniclite_owner NOLOGIN;

-- App role: can log in, cannot change schema, cannot bypass RLS.
CREATE ROLE cliniclite_api LOGIN PASSWORD 'from-secrets-manager' NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA app TO cliniclite_api;
GRANT SELECT, INSERT, UPDATE ON app.appointments, app.messages TO cliniclite_api;
GRANT SELECT ON app.lab_results TO cliniclite_api;   -- amendments go through another table
GRANT INSERT ON app.lab_result_versions TO cliniclite_api;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO cliniclite_api;
ALTER ROLE cliniclite_api SET statement_timeout = '5s';
```

This applies three principles at once. Least privilege: the app can do only what it needs, with no `DELETE` and no `DROP`. Separation of duties: schema changes require the owner role, which only the reviewed migration pipeline uses. Defense in depth: even a successful injection hits row-level security and the timeout. The real password comes from a [**secret**](/start-here/glossary/#secret) store, never the SQL file. [Database security](/data/database-security/) walks through the full setup, including the RLS policies.

### Secure default for routes

Finally, make authentication the default instead of something each route must remember.

```python
# FIXED
from fastapi import APIRouter, Depends, FastAPI

from .auth import get_current_user

public = APIRouter()                                          # explicit opt-out
private = APIRouter(dependencies=[Depends(get_current_user)]) # every route authenticated

@public.get("/healthz")
def health():
    return {"ok": True}

@private.get("/appointments")
def my_appointments():
    ...

app = FastAPI()
app.include_router(public)
app.include_router(private)
```

A developer adding a new route to `private` gets authentication for free; making something public means putting it on a router literally named `public`, which reviewers notice.

## Common mistakes

- *Layers that are not independent.* Checking tenancy in the API and again in the same helper function used by every query is one layer, not two. Put the second layer somewhere else, like the database.
- *"Temporary" broad access.* Admin rights granted for a migration "just this once" tend to stay forever. Time-box elevated access and review grants regularly.
- *Catching all exceptions in security code.* A bare `except` that returns a default value turns every unexpected error into a decision. In access checks, that decision must be "deny".
- *Shared accounts.* A single `admin@` login used by three people destroys separation of duties and [**non-repudiation**](/start-here/glossary/#non-repudiation): you cannot tell who did what.
- *Defaults chosen for the demo.* Open CORS, debug mode and public buckets set up for a quick demo are what ship. Start safe and loosen deliberately.

## Try it yourself

On a local Postgres (for example `docker run --rm -e POSTGRES_PASSWORD=dev -p 5432:5432 postgres:16`):

1. Create the `cliniclite_api` role and grants above, with a small `app.appointments` table.
2. Connect as `cliniclite_api` with `psql` and try `DROP TABLE app.appointments;`, `DELETE FROM app.appointments;` and `ALTER TABLE app.appointments ADD COLUMN x int;`. Each should fail with a permission error.
3. In a small FastAPI app, write the fail-open `can_view_patient`, point it at a port where nothing is listening, and confirm it returns `True`. Switch to the fixed version and confirm it returns `False` and logs a warning.
4. Review your own app's routes: how many would be public if a developer forgot to add an auth dependency? Move to the router pattern above.

## Key terms

- [**Defense in depth**](/start-here/glossary/#defense-in-depth): several independent layers of protection.
- [**Principle of least privilege**](/start-here/glossary/#principle-of-least-privilege): grant only the access needed, for only as long as needed.
- [**Least privilege**](/start-here/glossary/#least-privilege): the short name for the same idea.
- [**Blast radius**](/start-here/glossary/#blast-radius): how much damage one compromised part can cause.
- [**Secure defaults**](/start-here/glossary/#secure-defaults): the out-of-the-box setting is the safe one.
- [**Fail safe**](/start-here/glossary/#fail-safe): deny rather than allow when something breaks.
- [**Separation of duties**](/start-here/glossary/#separation-of-duties): no single person can complete a high-risk action alone.
- [**Non-repudiation**](/start-here/glossary/#non-repudiation): actions can be tied to a specific actor who cannot deny them.
- [**Secret**](/start-here/glossary/#secret): a credential such as a password, key or token that grants access.

## Go deeper

- [OWASP Secure Product Design Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html): principles for designing secure systems from the start.
- [NIST SP 800-160 Vol. 1 Rev. 1, Engineering Trustworthy Secure Systems](https://csrc.nist.gov/pubs/sp/800/160/v1/r1/final): the formal treatment of security design principles.
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html): deny by default and least privilege in practice.
- [PostgreSQL: Database roles](https://www.postgresql.org/docs/current/user-manag.html): how roles and privileges work.
- [CWE-636: Not Failing Securely ('Failing Open')](https://cwe.mitre.org/data/definitions/636.html): the weakness in the first example.
