---
title: Authorization models - RBAC, ABAC, ReBAC and multi-tenancy
description: Role-based, attribute-based and relationship-based access control, keeping tenants apart, and fixing broken object-level authorization in a FastAPI endpoint with a reusable dependency.
sidebar:
  order: 6
---

Once you know who a user is, you need a consistent way to decide what they may touch. This page compares the three main authorization models, explains how multi-tenancy adds a second wall, and fixes the single most common API vulnerability: broken object-level authorization.

## Why it matters

Think of a hospital's keys. A *role* key ("all nurses can open the supply room") is simple. A *rule* key ("supply room, but only during your shift, and only on your ward") is more precise. A *relationship* key ("you can open this patient's room because you are on their care team") matches how clinical work actually happens. Real hospitals use all three. And in a building shared by several hospitals, no key should ever open another hospital's floor, whatever it says on it.

[**Broken object-level authorization (BOLA)**](/start-here/glossary/#broken-object-level-authorization-bola) is the number one risk in the OWASP API Security Top 10 (2023). It happens when an API takes an object ID from the request, loads the object, and returns it without asking "does this caller have a right to *this* object?" In ClinicLite, that means a patient changing `/appointments/1001` to `/appointments/1002` and seeing someone else's appointment reason, clinician notes and video link. It is easy to write, easy to exploit, and invisible in normal testing because everyone tests with their own data.

## How it works

### RBAC: roles

[**RBAC**](/start-here/glossary/#rbac) (role-based access control) assigns permissions to roles and roles to users. `clinician` can `appointment:read`, `appointment:update`; `patient` can `appointment:read` and `appointment:cancel`; `billing` can `invoice:read`. It is easy to understand and audit. Its weakness is that roles are coarse: "clinician may read appointments" does not say *which* appointments, and teams respond by inventing ever more roles (`clinician_clinic_a_cardiology_readonly`), known as role explosion.

### ABAC: attributes

[**ABAC**](/start-here/glossary/#abac) (attribute-based access control) evaluates rules over attributes of the subject, the resource, the action and the environment. For example: allow `read` if `user.clinic_id == appointment.clinic_id` and `user.role == "clinician"` and `appointment.status != "deleted"`. ABAC handles tenant checks, time windows and data sensitivity labels well. The cost is that rules can become hard to reason about, so keep them in one place, written as code you can test.

### ReBAC: relationships

[**ReBAC**](/start-here/glossary/#rebac) (relationship-based access control) grants access through a graph of relationships: Dr. Rao is *a member of* the cardiology care team, which is *assigned to* patient P, who *owns* appointment 1002, so Dr. Rao may read appointment 1002. This model, popularised by Google's Zanzibar paper and tools such as OpenFGA and SpiceDB, fits sharing, delegation (a parent viewing a child's records) and care teams naturally.

```text
            RBAC                      ABAC                         ReBAC
  user --has--> role          if subject.attr ==           user --member--> team
  role --grants--> perm          resource.attr and         team --assigned--> patient
                                 env.time in shift         patient --owns--> appointment
  "clinicians can read"       "same clinic, on shift"      "on this patient's team"
```

Most real apps blend them: RBAC for broad capability, ABAC for tenant and status rules, ReBAC for "is this mine or my patient's?"

### Multi-tenancy: the outer wall

[**Multi-tenancy**](/start-here/glossary/#multi-tenancy) means one deployment serves many customer organisations, each a [**tenant**](/start-here/glossary/#tenant). In ClinicLite each clinic is a tenant. Tenant isolation is the rule that sits *above* every other rule: no role, attribute or relationship may ever cross it. A clinician who is an admin at Clinic A has exactly zero rights at Clinic B unless they hold a separate membership there.

There are three common ways to enforce it. You can give each tenant its own database (strong isolation, heavy operations). You can share tables with a `clinic_id` column on every row and filter every query (cheap, easy to forget). Or you can share tables and also let Postgres enforce the filter with [**row-level security (RLS)**](/start-here/glossary/#row-level-security-rls), worked through on [database security](/data/database-security/). Defence in depth suggests the application filter plus RLS.

### Where the check goes

The decision for an object needs the object, so it has to happen *after* you know which object, and *before* you return or change it. The safest pattern is to fetch through a function that already includes the caller's scope, so an out-of-scope object simply is not found.

```text
  GET /appointments/1002
        |
  [authenticate] -> user 7, memberships: {clinic_a: patient}
        |
  [load in scope] SELECT ... WHERE id = 1002 AND clinic_id IN (user's clinics)
        |  none? -> 404
  [object rule]   patient? owns it.  clinician? on care team.  else deny -> 404
        |
  [return]
```

## A worked example

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from typing import Annotated
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.db import get_db
from app.models import Appointment, User

app = FastAPI()

@app.get("/appointments/{appointment_id}")
def get_appointment(
    appointment_id: int,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
):
    appt = db.get(Appointment, appointment_id)   # any appointment, any clinic
    if appt is None:
        raise HTTPException(status_code=404)
    return appt
```

The user is authenticated, so this passes a casual review. But nothing ties `appt` to `user`. Sequential integer IDs make it worse, since an attacker can loop from 1 to 100,000. Switching to UUIDs helps against guessing but is not a fix: IDs leak through URLs, logs, emails and shared links.

The fix has three layers: scope the query to the caller's tenant, apply an object rule, and package both as a dependency so every route gets them the same way.

```python
# FIXED
from typing import Annotated
from fastapi import Depends, FastAPI, HTTPException, Path
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.db import get_db
from app.models import Appointment, CareTeamMember, Membership, User

app = FastAPI()

def active_memberships(db: Session, user: User) -> dict[str, str]:
    rows = db.execute(
        select(Membership.clinic_id, Membership.role).where(
            Membership.user_id == user.id, Membership.active.is_(True)
        )
    ).all()
    return {clinic_id: role for clinic_id, role in rows}   # clinic_id -> role

def can_access(db: Session, user: User, role: str, appt: Appointment,
               action: str) -> bool:
    if role == "patient":
        return appt.patient_user_id == user.id and action in {"read", "cancel"}
    if role == "clinician":
        on_team = db.scalars(select(CareTeamMember.id).where(
            CareTeamMember.clinician_id == user.id,
            CareTeamMember.patient_id == appt.patient_id,
        )).first()
        return on_team is not None and action in {"read", "update"}
    if role == "front_desk":
        return action in {"read", "reschedule"}
    return False                                            # deny by default

def appointment_for(action: str):
    """Build a dependency that loads an appointment the caller may `action`."""
    def dependency(
        appointment_id: Annotated[int, Path(gt=0)],
        user: Annotated[User, Depends(get_current_user)],
        db: Annotated[Session, Depends(get_db)],
    ) -> Appointment:
        clinics = active_memberships(db, user)
        appt = db.scalars(select(Appointment).where(
            Appointment.id == appointment_id,
            Appointment.clinic_id.in_(list(clinics)),       # tenant wall
        )).first()
        if appt is None or not can_access(db, user, clinics[appt.clinic_id],
                                          appt, action):
            raise HTTPException(status_code=404)            # don't confirm it exists
        return appt
    return dependency

@app.get("/appointments/{appointment_id}")
def get_appointment(appt: Annotated[Appointment, Depends(appointment_for("read"))]):
    return appt

@app.post("/appointments/{appointment_id}/cancel")
def cancel_appointment(
    appt: Annotated[Appointment, Depends(appointment_for("cancel"))],
    db: Annotated[Session, Depends(get_db)],
):
    appt.status = "cancelled"
    db.commit()
    return {"status": appt.status}
```

Now a handler cannot even receive an `Appointment` without the checks having run, and adding a new route means choosing an action, not remembering to write a check. The tenant filter is part of the SQL, so a bug in `can_access` still cannot leak across clinics. Returning `404` in every denial case gives an attacker no signal about which IDs exist.

:::tip
Write a test per rule, for example "patient in clinic A gets 404 for patient B's appointment" and "clinician not on the care team gets 404". These tests catch regressions that code review misses.
:::

## Common mistakes

- *Checking the list endpoint but not the detail endpoint.* `GET /appointments` filters by user, but `GET /appointments/{id}`, `PATCH`, exports and file downloads do not. Every path that takes an ID needs the check.
- *Trusting a tenant ID from the request.* `?clinic_id=` or a header is a request to act in that tenant, not proof of membership. Verify against your membership table.
- *Fixing BOLA with unguessable IDs.* UUIDs reduce guessing but IDs still leak. Authorization must not depend on secrecy of identifiers.
- *Checking the parent but not the child.* `/appointments/{a}/messages/{m}` checks `a` but loads `m` by ID alone, so any message ID works under your own appointment. Load children through their parent.
- *Role explosion.* Encoding tenant and team into role names creates hundreds of roles nobody can audit. Use attributes or relationships for the "which" part.
- *Default allow at the end.* A final `return True` or a missing `else` turns every new role into a superuser. End with `return False`.

## Try it yourself

1. Run crAPI (OWASP's completely ridiculous API) locally with Docker Compose from its official repository, and find its BOLA challenges, where one user can read another's vehicle data.
2. In your own FastAPI app, create two users in two different tenants. Write a pytest that logs in as user A, fetches one of user B's object IDs directly from the database, and asserts `404` on every route that takes that ID type.
3. Use Burp Suite Community or OWASP ZAP against your local app, as shown in [using Burp or ZAP](/offensive/burp-zap/): capture a request with an ID, send it to the repeater, and swap IDs between accounts.
4. Add a Postgres RLS policy on `appointments` keyed on a `app.clinic_id` setting, then deliberately remove the tenant filter from one query and confirm the database still blocks the leak.

## Key terms

- [**Authorization**](/start-here/glossary/#authorization): deciding whether a caller may act on a resource.
- [**Access control**](/start-here/glossary/#access-control): the rules and mechanisms that enforce authorization.
- [**RBAC**](/start-here/glossary/#rbac): permissions granted via roles.
- [**ABAC**](/start-here/glossary/#abac): permissions computed from attributes of user, resource and context.
- [**ReBAC**](/start-here/glossary/#rebac): permissions derived from relationships in a graph.
- [**Multi-tenancy**](/start-here/glossary/#multi-tenancy): many customers sharing one system while kept apart.
- [**Tenant**](/start-here/glossary/#tenant): one customer organisation, here one clinic.
- [**Broken object-level authorization (BOLA)**](/start-here/glossary/#broken-object-level-authorization-bola): returning or changing an object without checking the caller's right to it.
- [**IDOR**](/start-here/glossary/#idor): the classic web name for the same bug, an insecure direct object reference.
- [**Row-level security (RLS)**](/start-here/glossary/#row-level-security-rls): database-enforced filtering of rows per user or tenant.
- [**Least privilege**](/start-here/glossary/#least-privilege): grant only what each role needs.

Related reading: [broken access control and IDOR](/web/broken-access-control/), the [OWASP API Security Top 10](/api/owasp-api-top-10/), and [FHIR compartment scoping](/api/graphql-fhir/).

## Go deeper

- [OWASP API Security Top 10 (2023): API1 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [NIST SP 800-162: Guide to ABAC](https://csrc.nist.gov/publications/detail/sp/800-162/final)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [PortSwigger: Access control vulnerabilities](https://portswigger.net/web-security/access-control)
- [PostgreSQL: Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
