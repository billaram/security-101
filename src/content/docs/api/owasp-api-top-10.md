---
title: The OWASP API Security Top 10 (2023)
description: All ten risks in the OWASP API Security Top 10 (2023), explained in plain English with ClinicLite examples and fixes.
sidebar:
  order: 1
---

Most of ClinicLite is not web pages at all; it is an API that the Next.js frontend, the mobile app and partner systems call. This page walks through the OWASP API Security Top 10 (2023), the most widely used list of what goes wrong in APIs, one risk at a time.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Think of a hospital records room with a service window. A traditional website is like a receptionist who only hands over the folder you ask for after looking at your ID. An API is the service window with no receptionist: anyone who knows the shelf number can slide a request slip through, and a clerk in the back fetches whatever the slip says.

The [**OWASP**](/start-here/glossary/#owasp) (Open Worldwide Application Security Project) community noticed that APIs fail in their own patterns, different enough from classic web bugs to deserve a separate list. In APIs the client is fully under the attacker's control. They can skip your frontend, edit every field, call endpoints your UI never shows, and do it ten thousand times a minute.

For a healthcare app this matters doubly. ClinicLite's API returns [**PHI**](/start-here/glossary/#phi) (protected health information): lab results, prescriptions, visit notes. One missing check on one endpoint can expose every patient in every clinic.

## How it works

Every API request crosses a [**trust boundary**](/start-here/glossary/#trust-boundary): the line between code you control and input you do not. The server has to answer several questions on every request, and most of the Top 10 is one of those questions left unasked.

```text
  client (untrusted)                  ClinicLite API (trusted)
 +----------------+  HTTP request   +---------------------------------------+
 | browser, app,  | --------------> | 1. Who are you?                (API2) |
 | curl, script   |                 | 2. May you call this route?    (API5) |
 +----------------+                 | 3. May you see THIS object?    (API1) |
                                    | 4. May you see/set THIS field? (API3) |
                                    | 5. How much may you ask for? (API4,6) |
                                    +---------------------------------------+
                                        |              |              |
                                     Postgres     FHIR server   3rd-party APIs
                                                                (API7, API10)
   API8 (misconfiguration) and API9 (inventory) are about the whole system.
```

### The ten risks at a glance

| ID | Name (2023) | One-line ClinicLite example |
|----|-------------|-----------------------------|
| API1:2023 | Broken Object Level Authorization | `GET /appointments/812` returns another patient's appointment |
| API2:2023 | Broken Authentication | Login endpoint allows unlimited password guesses |
| API3:2023 | Broken Object Property Level Authorization | Patient sets `"role": "clinician"` in a profile update |
| API4:2023 | Unrestricted Resource Consumption | `?limit=1000000` on lab results, or unbounded LLM summary calls |
| API5:2023 | Broken Function Level Authorization | A patient token can call `POST /admin/clinics` |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | A bot books every free video slot for a week |
| API7:2023 | Server Side Request Forgery | "Import avatar from URL" fetches cloud metadata |
| API8:2023 | Security Misconfiguration | Debug mode on, wildcard CORS with credentials |
| API9:2023 | Improper Inventory Management | Old `/v1/` endpoints still live without new checks |
| API10:2023 | Unsafe Consumption of APIs | Trusting a lab partner's response without validating it |

### API1: Broken Object Level Authorization

[**Broken object level authorization (BOLA)**](/start-here/glossary/#broken-object-level-authorization-bola) means the API checks that you are logged in but not that the specific record belongs to you. It is the API name for [**IDOR**](/start-here/glossary/#idor). In ClinicLite, a patient changes `/lab-results/5001` to `/lab-results/5002` and reads a stranger's results. The fix is an ownership check on every object lookup; see [broken access control](/web/broken-access-control/).

### API2: Broken Authentication

[**Authentication**](/start-here/glossary/#authentication) is proving who you are. It breaks when tokens are not verified properly, when password reset links never expire, or when the login endpoint has no [**rate limiting**](/start-here/glossary/#rate-limiting). A ClinicLite example: the API accepts a [**JWT**](/start-here/glossary/#jwt) without checking its signature. See [sessions, tokens and JWTs](/identity/sessions-tokens-jwt/).

### API3: Broken Object Property Level Authorization

This merges two older items: exposing fields the caller should not *read*, and accepting fields the caller should not *write*. The write side is [**mass assignment**](/start-here/glossary/#mass-assignment). ClinicLite returns the full user row including `password_hash`, or lets a patient PATCH their own `clinic_id`. The fix is explicit request and response models, covered in [input validation](/api/input-validation/).

### API4: Unrestricted Resource Consumption

Every request costs CPU, memory, database time, and sometimes money (SMS, email, LLM tokens). Without limits, one caller can exhaust them. ClinicLite's "generate visit summary" endpoint calls an LLM; an unthrottled loop can run up a large bill in an hour. Cap page sizes, upload sizes, timeouts and per-user quotas; see [rate limiting](/web/rate-limiting/).

### API5: Broken Function Level Authorization

Where API1 is about *which record*, API5 is about *which action*. [**Authorization**](/start-here/glossary/#authorization) for admin or clinician functions is missing, so a patient token can call `DELETE /clinics/3/users/9` simply by guessing the URL. Check the caller's role on the server for every route, ideally with a default-deny dependency.

### API6: Unrestricted Access to Sensitive Business Flows

Some flows are fine for a human and harmful when automated. A script that books every open clinician slot, then cancels them, denies care to real patients without exploiting any bug. Defenses include per-account limits on bookings, device or behaviour signals, and making the flow costly to automate. See [business logic flaws](/web/business-logic-race-conditions/).

### API7: Server Side Request Forgery

[**SSRF**](/start-here/glossary/#ssrf) happens when your server fetches a URL the caller supplies. If ClinicLite lets a clinician "import a referral PDF from a link", an attacker supplies an internal address such as the cloud metadata endpoint, and your server fetches its own credentials for them. See [SSRF](/web/ssrf/).

### API8: Security Misconfiguration

Default settings, verbose errors, permissive CORS, missing TLS between services, unpatched servers. ClinicLite's FastAPI app deployed with `debug=True` returns full stack traces to anyone. See [security misconfiguration](/web/security-misconfiguration/) and [error handling](/api/error-handling/).

### API9: Improper Inventory Management

You cannot protect endpoints you forgot you have. ClinicLite added ownership checks to `/v2/prescriptions` but `/v1/prescriptions` still runs, unchecked, for an old mobile build. Keep a list of every host, version and environment, and retire old ones on a schedule. Your [attack surface](/foundations/attack-surface/) includes the forgotten parts.

### API10: Unsafe Consumption of APIs

Developers tend to trust data from partners more than data from users. If ClinicLite's lab partner is compromised and returns a result with a script in the comment field, or redirects your server elsewhere, you are hit through them. Validate third-party responses like user input, use TLS, set timeouts, and do not follow redirects blindly.

## A worked example

Here is the single most common API bug, API1, in a FastAPI endpoint. The route requires a login, so it *looks* protected.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from .auth import current_user, User
from .db import get_session
from .models import LabResult

router = APIRouter()

@router.get("/lab-results/{result_id}")
async def get_lab_result(
    result_id: int,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(get_session),
):
    result = await db.get(LabResult, result_id)
    if result is None:
        raise HTTPException(status_code=404)
    return result  # any logged-in user can read any result, and every column leaks
```

Two Top 10 items in eight lines: no ownership check (API1), and returning the raw ORM object exposes every column (API3). The fix scopes the query to the caller and returns an explicit response model.

```python
# FIXED
from pydantic import BaseModel
from sqlalchemy import select

class LabResultOut(BaseModel):
    id: int
    test_name: str
    value: str
    released_at: str | None

@router.get("/lab-results/{result_id}", response_model=LabResultOut)
async def get_lab_result(
    result_id: int,
    user: User = Depends(current_user),
    db: AsyncSession = Depends(get_session),
):
    stmt = select(LabResult).where(
        LabResult.id == result_id,
        LabResult.clinic_id == user.clinic_id,      # tenant scope
        LabResult.patient_id == user.patient_id,    # object ownership
    )
    result = (await db.execute(stmt)).scalar_one_or_none()
    if result is None:
        raise HTTPException(status_code=404, detail="Not found")
    return result
```

Notice the fixed version returns 404 whether the result does not exist or belongs to someone else, so a caller cannot tell the difference. [Error handling](/api/error-handling/) explains why.

## Common mistakes

- *Checking ownership in the frontend only.* The Next.js page hides other patients' links, but the API never checks. Attackers call the API directly, so every check must live on the server.
- *Treating "logged in" as "allowed".* Authentication answers *who*; it says nothing about *which records*. Every object lookup needs its own authorization condition.
- *Using sequential IDs as a defense.* Switching to UUIDs makes guessing harder, but IDs leak through URLs, logs and shared links. Random IDs are a speed bump; the ownership check is the wall.
- *Forgetting other routes to the same data.* Teams secure `GET` and forget the `PATCH`, bulk export, or CSV download version of the same data.
- *No inventory.* If nobody can list every deployed API version and environment, API9 is already happening.

## Try it yourself

1. Run crAPI (OWASP's "completely ridiculous API") locally with Docker, following its README on the OWASP project page. It is built to contain most of the Top 10.
2. Create two user accounts. Using your browser's developer tools or a local proxy such as [Burp Suite or ZAP](/offensive/burp-zap/), capture a request that returns data for user A, then replay it with user B's token. That is an API1 test.
3. In your own ClinicLite-style app, write a pytest that logs in as patient A and requests patient B's lab result. Assert a 404. Add one such test per object type; they catch regressions forever.
4. Map each endpoint in your OpenAPI file (`/openapi.json` in FastAPI) to the Top 10 row it is most exposed to.

## Key terms

- [**OWASP**](/start-here/glossary/#owasp): open community that publishes free security guidance like this list.
- [**Broken object level authorization (BOLA)**](/start-here/glossary/#broken-object-level-authorization-bola): reading or changing a record that is not yours by changing its ID.
- [**IDOR**](/start-here/glossary/#idor): insecure direct object reference, the web name for the same bug.
- [**Mass assignment**](/start-here/glossary/#mass-assignment): the API copies request fields onto a record, including ones you should not set.
- [**Authentication**](/start-here/glossary/#authentication): proving who the caller is.
- [**Authorization**](/start-here/glossary/#authorization): deciding what that caller may do.
- [**Rate limiting**](/start-here/glossary/#rate-limiting): capping how often a caller can do something.
- [**SSRF**](/start-here/glossary/#ssrf): tricking your server into making requests on the attacker's behalf.
- [**Trust boundary**](/start-here/glossary/#trust-boundary): where data moves from untrusted to trusted code.
- [**PHI**](/start-here/glossary/#phi): health information linked to an identifiable person.
- [**JWT**](/start-here/glossary/#jwt): a signed token format often used for API authentication.

## Go deeper

- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [OWASP API Security Project](https://owasp.org/www-project-api-security/)
- [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [PortSwigger Web Security Academy: API testing](https://portswigger.net/web-security/api-testing)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
