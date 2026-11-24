---
title: Authentication vs authorization
description: The difference between proving who someone is and deciding what they may do, with a FastAPI example where a logged-in user reads data that is not theirs.
sidebar:
  order: 1
---

Two words that sound alike, get abbreviated alike ("authn" and "authz"), and are confused constantly. This page separates them, shows where each lives in a FastAPI app, and walks through the bug you get when you do one and forget the other.

## Why it matters

Picture the front desk of a hospital. A visitor shows a government ID, and the guard checks the photo against their face. That is *authentication*: proving who you are. The guard then prints a badge that opens the maternity ward but not the pharmacy. That is *authorization*: deciding what you may do now that we know who you are.

The two checks happen at different times and answer different questions. A badge that perfectly identifies you is useless as a security control if every door in the building opens for any badge. That is exactly what happens in many young apps: login is solid (often outsourced to a good provider), but every API endpoint simply asks "is there a logged-in user?" and never "is *this* user allowed to see *this* record?"

In ClinicLite, a patient who logs in correctly is authenticated. If they can then change `/lab-results/1041` to `/lab-results/1042` in the URL and read a stranger's HIV test, the app has an authorization failure. Broken access control has been the number one category in the OWASP Top 10 (2021), and it is almost always an authorization bug, not an authentication bug.

## How it works

[**Authentication**](/start-here/glossary/#authentication) answers "who are you?" The user presents evidence: something they know (a password), something they have (a phone or security key), or something they are (a fingerprint that unlocks a key on their device). The server checks that evidence and, if it holds up, establishes an identity, usually a stable user ID. Using two different kinds of evidence is [**MFA**](/start-here/glossary/#mfa), covered in [passwords, MFA and passkeys](/identity/passwords-mfa-passkeys/).

After login, the server does not want to re-check your password on every click. So it hands the browser something that stands for "already authenticated": a [**session**](/start-here/glossary/#session) cookie or a [**token**](/start-here/glossary/#token). Each later request carries that proof. The details of that handoff are on [sessions, tokens and JWTs](/identity/sessions-tokens-jwt/).

[**Authorization**](/start-here/glossary/#authorization) answers "may this identity do this action on this thing?" It needs three inputs: the *subject* (user 42, a clinician at Clinic A), the *action* (read, update, cancel), and the *resource* (appointment 9001, which belongs to Clinic B). The rules that combine those inputs are your [**access control**](/start-here/glossary/#access-control) policy.

```text
   request: GET /lab-results/1042   Cookie: session=abc...
        |
        v
 +----------------------+   fails   +-------------------------+
 | 1. Authentication    |---------->| 401 Unauthorized        |
 |  who is this?        |           | ("log in first")        |
 +----------------------+           +-------------------------+
        | user_id=42, role=patient, clinic=A
        v
 +----------------------+   fails   +-------------------------+
 | 2. Authorization     |---------->| 403 Forbidden or 404    |
 |  may 42 read 1042?   |           | ("not yours")           |
 +----------------------+           +-------------------------+
        | yes
        v
 +----------------------+
 | 3. Business logic    |
 |  load + return data  |
 +----------------------+
```

Note the HTTP status codes. `401 Unauthorized` is badly named: it really means "unauthenticated", that is, "I don't know who you are." `403 Forbidden` means "I know who you are, and the answer is no." For records a user should not even know exist, many APIs return `404 Not Found` instead of 403 so an attacker cannot probe which IDs are real.

### Where each one lives

Authentication tends to be *centralised*. You implement it once, often by delegating to an [**identity provider (IdP)**](/start-here/glossary/#identity-provider-idp) like Clerk or Auth0, and a single middleware or dependency turns a cookie or token into a user. That is good: one place to get right.

Authorization is *scattered* by nature. Every endpoint touches different data with different rules. A clinician may read appointments at their own clinic; a patient may read only their own; a billing user may read invoices but not clinical notes. No provider can know these rules for you, which is why [identity providers leave authorization to you](/identity/identity-providers/).

### Authorization decisions must use server-side facts

The subject's role, clinic and relationships must come from somewhere the user cannot edit: your database, or the verified claims of a signed token. Anything in the request body, query string, a plain cookie, or a custom header is attacker-controlled. The principle of [**least privilege**](/start-here/glossary/#least-privilege) then says each identity should get only the permissions it needs, and the default answer should be "no" (a [**fail safe**](/start-here/glossary/#fail-safe) default).

## A worked example

ClinicLite has an endpoint that returns a lab result. The team wired up authentication properly: a dependency verifies the session and returns the current user. They stopped there.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from typing import Annotated
from fastapi import Depends, FastAPI, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import get_current_user      # verifies the session cookie
from app.db import get_db
from app.models import LabResult, User

app = FastAPI()

@app.get("/lab-results/{result_id}")
def read_lab_result(
    result_id: int,
    user: Annotated[User, Depends(get_current_user)],   # authentication: done
    db: Annotated[Session, Depends(get_db)],
    as_role: str = Query("patient"),                    # client says what it is
):
    result = db.get(LabResult, result_id)
    if result is None:
        raise HTTPException(status_code=404)
    if as_role == "clinician":
        return result                                   # trusts the client
    return result                                       # ...and so does this
```

Two flaws. First, the patient path never compares `result.patient_id` with the caller, so any logged-in user can read any result by changing the number. Second, the role comes from a query parameter, so even if the patient path were fixed, anyone could add `?as_role=clinician`. Authentication worked perfectly in both cases.

The fix loads everything the decision needs from the database and denies by default.

```python
# FIXED
from typing import Annotated
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.db import get_db
from app.models import CareTeamMember, LabResult, User

app = FastAPI()

def can_read_lab_result(db: Session, user: User, result: LabResult) -> bool:
    # Rule 1: never cross clinics (tenants).
    if result.clinic_id != user.clinic_id:
        return False
    # Rule 2: patients see their own results, and only once released.
    if user.role == "patient":
        return result.patient_id == user.patient_id and result.released
    # Rule 3: clinicians see results for patients on their care team.
    if user.role == "clinician":
        stmt = select(CareTeamMember).where(
            CareTeamMember.clinician_id == user.id,
            CareTeamMember.patient_id == result.patient_id,
        )
        return db.scalars(stmt).first() is not None
    return False                       # unknown role: deny

@app.get("/lab-results/{result_id}")
def read_lab_result(
    result_id: int,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
):
    result = db.get(LabResult, result_id)
    if result is None or not can_read_lab_result(db, user, result):
        raise HTTPException(status_code=404)   # same answer: no ID probing
    return result
```

`user.role`, `user.clinic_id` and `user.patient_id` come from the `users` table, loaded by `get_current_user` using the verified session. The rules are in one named function, so they can be unit-tested and reviewed. The [authorization models](/identity/authorization-models/) page turns this into a reusable FastAPI dependency and adds tenant checks at the query level.

## Common mistakes

- *Treating "logged in" as "allowed".* A `Depends(get_current_user)` on every route feels secure but only proves identity. Every handler that touches a specific record still needs an ownership or permission check.
- *Reading roles from the client.* Roles in query strings, request bodies, `localStorage`, or unsigned cookies can be edited in seconds with browser dev tools. Load them from your database or from verified token claims.
- *Hiding buttons instead of checking on the server.* Removing the "Delete" button from the Next.js UI for patients does nothing; the API endpoint still answers anyone who calls it with `curl`.
- *Inconsistent checks across endpoints.* The `GET` checks ownership, but the `PATCH` or the CSV export does not. Attackers look for the one path someone forgot. See [broken access control and IDOR](/web/broken-access-control/).
- *Mixing up 401 and 403.* Returning 401 for "not allowed" can make frontends loop back to login, and returning 403 for records that should be invisible confirms they exist. Decide deliberately.
- *Default allow.* An `if role == "patient": ... else: return data` branch silently grants access to any new role you add later. End every rule with an explicit deny.

## Try it yourself

1. Run OWASP Juice Shop locally: `docker run --rm -p 3000:3000 bkimminich/juice-shop`, then open `http://localhost:3000`.
2. Register two accounts. Log in as the first, add items to your basket, and watch the requests in the browser's Network tab. Find the request that loads the basket by ID.
3. Replay that request with a different basket ID. Note whether authentication (your token) was valid and whether authorization (is it your basket?) was checked.
4. In your own FastAPI app, list every route and write next to each one: "authn only" or "authn + authz rule X". Any route that returns or changes a specific record and says "authn only" is a bug to fix.

## Key terms

- [**Authentication**](/start-here/glossary/#authentication): proving who a user or service is.
- [**Authorization**](/start-here/glossary/#authorization): deciding whether a known identity may perform an action on a resource.
- [**Access control**](/start-here/glossary/#access-control): the rules and mechanisms that enforce authorization.
- [**Session**](/start-here/glossary/#session): server-side memory that a browser has already logged in.
- [**Token**](/start-here/glossary/#token): a string a client presents to prove identity or permission.
- [**MFA**](/start-here/glossary/#mfa): logging in with two or more different kinds of evidence.
- [**Identity provider (IdP)**](/start-here/glossary/#identity-provider-idp): a service that handles login for your app.
- [**Least privilege**](/start-here/glossary/#least-privilege): grant only the permissions a task needs.
- [**Fail safe**](/start-here/glossary/#fail-safe): when in doubt or on error, deny.

## Go deeper

- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Top 10 (2021): A01 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [PortSwigger Web Security Academy: Access control](https://portswigger.net/web-security/access-control)
- [MDN: HTTP 401 and 403 status codes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Status)
- [CWE-862: Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
