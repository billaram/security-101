---
title: Broken access control and IDOR
description: Why "logged in" is not the same as "allowed", shown with an IDOR on ClinicLite's lab results API in FastAPI and Next.js, the server-side fix, and two-user tests.
sidebar:
  order: 5
---

Broken access control is the number one risk in the OWASP Top 10 (2021), and in a healthcare app it is the bug most likely to expose one patient's records to another. This page shows how it happens on ClinicLite's lab results endpoints, how to fix it on the server, and how to prove the fix with tests that use two users.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Picture a clinic's records room. The receptionist checks your ID at the door, which is good. But once you are inside, every folder is on an open shelf, labelled with a number. You came for folder 1041, your own. Nothing stops you from also reading 1042, 1043 and 1044.

That is the heart of broken [**access control**](/start-here/glossary/#access-control). [**Authentication**](/start-here/glossary/#authentication) (checking who you are) happened at the door. [**Authorization**](/start-here/glossary/#authorization) (checking whether *this* person may see *this* folder) did not happen at the shelf. In ClinicLite, the folder is a lab result, it is [**PHI**](/start-here/glossary/#phi), and every exposed record is a reportable breach under laws like [HIPAA](/healthcare/hipaa-security-rule/).

The OWASP Top 10 (2021) ranks it first as *A01:2021 Broken Access Control*. The CWE ids you will meet most are CWE-639 (authorization bypass through a user-controlled key, which is IDOR), CWE-862 (missing authorization), CWE-863 (incorrect authorization) and the umbrella CWE-284 (improper access control). The OWASP API Security Top 10 (2023) calls the object-level version "Broken Object Level Authorization" and ranks it first too; see [the OWASP API Top 10](/api/owasp-api-top-10/).

## How it works

Every request to your API carries two separate questions:

1. Who is this? Your login system answers, using a session or a [**JWT**](/start-here/glossary/#jwt).
2. May this person do this action on this specific thing? *Only your code can answer*, and it must answer on every request.

An [**IDOR**](/start-here/glossary/#idor) (insecure direct object reference) is the most common failure of question 2. The URL or body names an object directly, like `/api/lab-results/1042`, and the server fetches it by id without checking that the caller is allowed to see it. Changing a number in the URL is all it takes. Random UUIDs make ids harder to guess, but they leak through logs, emails, shared links and other API responses, so they are not a control.

```text
 Patient Alice (patient_id=7)                     Patient Bob (patient_id=9)
        |                                                 |
        | GET /api/lab-results/1041   (Alice's result)    | GET /api/lab-results/1041
        v                                                 v
 +---------------------------------------------------------------------+
 | FastAPI: authenticated?  yes (both have valid sessions)             |
 |          SELECT * FROM lab_results WHERE id = 1041                  |
 |          --> returns the row to BOTH callers          <-- the bug   |
 +---------------------------------------------------------------------+
```

There are two directions of [**privilege escalation**](/start-here/glossary/#privilege-escalation):

- Horizontal: a user reaches another user's data at the *same* privilege level. Bob reads Alice's lab result. In a [**multi-tenancy**](/start-here/glossary/#multi-tenancy) app there is a nastier version: a clinician at Clinic A reads a patient at Clinic B.
- Vertical: a user performs an action reserved for a *higher* role. A patient calls `POST /api/lab-results/1041/release`, an endpoint meant only for clinicians, and releases a result before the clinician has reviewed it.

The fix is a principle more than a line of code: [**deny by default**](/start-here/glossary/#deny-by-default), and enforce every decision on the server. The Next.js UI hiding the "Release" button is a convenience, not a control. Attackers talk to your API with curl, not through your buttons.

## A worked example

### The IDOR in FastAPI

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.deps import current_user, get_db
from app.models import LabResult

router = APIRouter()

@router.get("/api/lab-results/{result_id}")
def get_lab_result(result_id: int, user=Depends(current_user), db: Session = Depends(get_db)):
    result = db.get(LabResult, result_id)          # any id, any patient, any clinic
    if result is None:
        raise HTTPException(status_code=404)
    return result

@router.post("/api/lab-results/{result_id}/release")
def release_lab_result(result_id: int, user=Depends(current_user),
                       db: Session = Depends(get_db)):
    result = db.get(LabResult, result_id)          # no role check either
    result.status = "released"
    db.commit()
    return {"ok": True}
```

`Depends(current_user)` makes both endpoints look protected, and a quick glance in code review might pass them. But it only answers question 1. Any logged-in user can read every lab result, and any logged-in patient can release one.

The fix puts the authorization decision in one place and scopes the database query itself, so a missing check fails closed.

```python
# FIXED
from dataclasses import dataclass
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import false, select
from sqlalchemy.orm import Session

from app.deps import current_user, get_db
from app.models import LabResult, CareTeamMember

router = APIRouter()

@dataclass(frozen=True)
class Principal:
    user_id: int
    clinic_id: int
    role: Literal["patient", "clinician", "clinic_admin"]
    patient_id: int | None = None

def visible_lab_results(user: Principal):
    """The ONLY way handlers query lab results. Scoped by tenant and role."""
    q = select(LabResult).where(LabResult.clinic_id == user.clinic_id)
    if user.role == "patient":
        return q.where(LabResult.patient_id == user.patient_id,
                       LabResult.status == "released")
    if user.role == "clinician":
        on_care_team = select(CareTeamMember.patient_id).where(
            CareTeamMember.clinician_user_id == user.user_id)
        return q.where(LabResult.patient_id.in_(on_care_team))
    return q.where(false())                           # deny by default for any other role

@router.get("/api/lab-results/{result_id}")
def get_lab_result(result_id: int, user: Principal = Depends(current_user),
                   db: Session = Depends(get_db)):
    result = db.scalars(visible_lab_results(user).where(LabResult.id == result_id)).first()
    if result is None:
        raise HTTPException(status_code=404)        # same answer for "missing" and "not yours"
    return result

def require_role(*roles: str):
    def check(user: Principal = Depends(current_user)) -> Principal:
        if user.role not in roles:
            raise HTTPException(status_code=403)
        return user
    return check

@router.post("/api/lab-results/{result_id}/release")
def release_lab_result(result_id: int, user: Principal = Depends(require_role("clinician")),
                       db: Session = Depends(get_db)):
    result = db.scalars(visible_lab_results(user).where(LabResult.id == result_id)).first()
    if result is None:
        raise HTTPException(status_code=404)
    result.status = "released"
    result.released_by = user.user_id
    db.commit()
    return {"ok": True}
```

Four ideas are doing the work here:

- *Scope the query, don't check afterwards.* `visible_lab_results` builds the filter into SQL, so there is no "fetch first, check later" gap to forget. Every handler starts from it.
- *Tenant first.* Every query is pinned to the caller's `clinic_id`, which comes from the verified session, never from the request body or URL.
- *Role checks for vertical escalation.* `require_role("clinician")` blocks patients before any data is touched. The release also records who did it, for the [**audit log**](/start-here/glossary/#audit-log).
- *404, not 403, for other people's objects.* Returning 403 confirms the record exists. Returning 404 for both cases leaks less.

As a second layer, Postgres [**row-level security (RLS)**](/start-here/glossary/#row-level-security-rls) can enforce the tenant filter inside the database, so even a forgotten scope returns nothing. That is covered in [database security](/data/database-security/). For choosing between role- and relationship-based models, see [authorization models](/identity/authorization-models/).

### The same bug in a Next.js route handler

ClinicLite's Next.js app has a backend-for-frontend route that proxies to the database for the patient dashboard.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```ts
// VULNERABLE
// app/api/lab-results/[id]/route.ts
import { NextResponse } from "next/server";
import { getSession } from "@/lib/auth";
import { db } from "@/lib/db";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  const { id } = await params;
  const result = await db.labResult.findUnique({ where: { id } });
  return NextResponse.json(result);
}
```

The developer relied on the dashboard only linking to the patient's own results, and on middleware that checks "is logged in". Neither checks ownership.

```ts
// FIXED
// app/api/lab-results/[id]/route.ts
import { NextResponse } from "next/server";
import { getSession } from "@/lib/auth";
import { db } from "@/lib/db";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const session = await getSession();
  if (!session) return NextResponse.json({ error: "unauthenticated" }, { status: 401 });
  if (session.role !== "patient" || !session.patientId) {
    return NextResponse.json({ error: "not found" }, { status: 404 });
  }
  const { id } = await params;
  const result = await db.labResult.findFirst({
    where: {
      id,
      clinicId: session.clinicId,
      patientId: session.patientId,
      status: "released",
    },
  });
  if (!result) return NextResponse.json({ error: "not found" }, { status: 404 });
  return NextResponse.json(result);
}
```

Do the check inside the handler (or in a data-access function it calls), not only in Next.js middleware. Middleware is good for redirects and coarse "logged in" gates, but it is easy to misconfigure its matcher, and authorization belongs next to the data access. The same applies to Server Actions: each one is a public HTTP endpoint and needs its own check.

### How to test for it with two users

Access control bugs are invisible to a single-user test. You need at least two users in the same role, and one in a different role or tenant.

1. *Seed a fixture world.* Alice and Bob are patients at Clinic A. Carol is a clinician at Clinic A on Alice's care team. Dave is a clinician at Clinic B.
2. *Swap identities by hand.* Log in as Alice, capture a request for her lab result in [Burp Suite or OWASP ZAP](/offensive/burp-zap/), then replay it with Bob's session cookie. Burp extensions such as Autorize automate this replay across a whole browsing session.
3. *Try every verb.* Reading is not the only risk. Try `PUT`, `PATCH` and `DELETE` on the same ids, and try changing ids inside JSON bodies, not just URLs.
4. *Write it as a matrix test*, so every new endpoint has to declare who may call it:

```python
# tests/test_lab_results_access.py
import pytest

@pytest.fixture
def alice_result_id(seed):
    return seed.lab_result(patient=seed.alice, clinic=seed.clinic_a, status="released").id

@pytest.mark.parametrize("who, expected", [
    ("alice", 200),        # owner
    ("bob", 404),          # horizontal: same clinic, other patient
    ("carol", 200),        # clinician on Alice's care team
    ("dave", 404),         # cross-tenant clinician
])
def test_read_lab_result(client_as, alice_result_id, who, expected):
    r = client_as(who).get(f"/api/lab-results/{alice_result_id}")
    assert r.status_code == expected

@pytest.mark.parametrize("who, expected", [("alice", 403), ("bob", 403), ("carol", 200), ("dave", 404)])
def test_release_lab_result(client_as, alice_result_id, who, expected):
    r = client_as(who).post(f"/api/lab-results/{alice_result_id}/release")
    assert r.status_code == expected
```

5. *Check list endpoints too.* `GET /api/lab-results?patient_id=7` is the same bug in a filter parameter. The scoped query fixes it, but test it anyway.

## Common mistakes

- *Treating authentication as authorization.* A valid session only says who someone is. Every handler must still ask whether that person may touch that object.
- *Trusting ids from the client.* Taking `clinic_id` or `patient_id` from the request body lets users pick their own tenant. Derive them from the verified session.
- *Hiding instead of enforcing.* Removing a button or a route from the Next.js UI does nothing against a direct API call.
- *Checks scattered across handlers.* When every endpoint writes its own `if`, one gets forgotten. Centralize the policy in one function or library and make the scoped query the default path.
- *Relying on unguessable ids.* UUIDs reduce guessing but leak through URLs, logs and referrers. They are a speed bump, not a lock.
- *Forgetting indirect paths.* Exports, PDFs, search results, webhooks, FHIR endpoints and LLM tools can all return the same records. Each needs the same scope; see [FHIR security](/healthcare/fhir-security/) and [tool and agent security](/ai/tool-agent-security/).

## Try it yourself

1. Run OWASP Juice Shop locally with Docker. Solve "View Basket" (view another user's basket) by changing an id, then find where the same pattern could exist in your own app.
2. Build the vulnerable FastAPI endpoint with SQLite and two fake patients. Reproduce the IDOR with `curl` and two session tokens, apply the fix, and add the matrix test.
3. Run crAPI (OWASP's deliberately vulnerable API) locally and look for object-level and function-level authorization bugs.
4. List every route in your app and write, next to each, which roles and which relationship ("owner", "care team", "same clinic") may call it. Any route you cannot fill in is a finding.

## Key terms

- [**Access control**](/start-here/glossary/#access-control): rules deciding who may do what to which resource.
- [**Authentication**](/start-here/glossary/#authentication): proving who you are.
- [**Authorization**](/start-here/glossary/#authorization): deciding what an identified user may do.
- [**IDOR**](/start-here/glossary/#idor): reaching an object just by changing its id.
- [**Privilege escalation**](/start-here/glossary/#privilege-escalation): gaining access beyond what you were granted, sideways or upward.
- [**Deny by default**](/start-here/glossary/#deny-by-default): anything not explicitly allowed is refused.
- [**Multi-tenancy**](/start-here/glossary/#multi-tenancy): one system serving several isolated customers.
- [**Row-level security (RLS)**](/start-here/glossary/#row-level-security-rls): database rules that filter rows per user or tenant.
- [**Audit log**](/start-here/glossary/#audit-log): a tamper-resistant record of who did what, when.
- [**JWT**](/start-here/glossary/#jwt): a signed token that carries identity claims.
- [**PHI**](/start-here/glossary/#phi): health information linked to a person.

## Go deeper

- [OWASP Top 10 (2021): A01 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP Insecure Direct Object Reference Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)
- [PortSwigger Web Security Academy: Access control](https://portswigger.net/web-security/access-control)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-862: Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
