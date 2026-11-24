---
title: Using an identity provider (Clerk, Auth0, Firebase)
description: What a hosted identity provider handles for you, and the security work that stays with your app - authorization, tenant mapping, revocation, webhooks and token verification in FastAPI.
sidebar:
  order: 5
---

Hosted identity providers make login dramatically easier and usually much safer than building it yourself. They do not make your app secure on their own. This page draws the line between what the provider owns and what you still own, then shows the most common integration bug in a FastAPI backend.

## Why it matters

Hiring a security company to staff your building's front door is a great idea. They check IDs, issue badges, and spot fake documents better than your receptionist would. But the security company does not know that the accountant should not enter the server room, that a contractor's badge should stop working the day their contract ends, or which floor belongs to which tenant company. Somebody has to tell the doors those rules, and that somebody is you.

An [**identity provider (IdP)**](/start-here/glossary/#identity-provider-idp) such as Clerk, Auth0 or Firebase Authentication is that security company. It handles [**authentication**](/start-here/glossary/#authentication): passwords, [**MFA**](/start-here/glossary/#mfa), passkeys, social login, and the token plumbing. ClinicLite still has to decide which clinic a user belongs to, whether a clinician may open a chart, what happens when a clinic offboards someone, and whether a token arriving at the API is genuine. Founders who think "Clerk does auth, so we're covered" ship APIs that trust whatever the frontend says.

## How it works

### What the IdP owns

- *Credential handling*: storing password hashes, breached-password checks, brute-force protection.
- *Login factors*: TOTP, SMS, [**passkeys**](/start-here/glossary/#passkey), social and enterprise SSO.
- *Login UI and flows*: sign-up, email verification, password reset, the [**OpenID Connect (OIDC)**](/start-here/glossary/#openid-connect-oidc) or OAuth redirects.
- *Token issuance*: signing [**JWTs**](/start-here/glossary/#jwt) and publishing their public keys.
- *Its own infrastructure security*, under a [**shared responsibility model**](/start-here/glossary/#shared-responsibility-model) not unlike the one in [cloud shared responsibility](/cloud/shared-responsibility/).

### What you still own

```text
 +-------------------- Identity provider --------------------+
 |  login UI, passwords, MFA, passkeys, social/SSO, signing  |
 +-----------------------------+-----------------------------+
                               | signed token: sub, iss, aud, exp, (org claims)
                               v
 +---------------------------- ClinicLite ---------------------------------+
 |  1. Verify the token (signature, iss, aud/azp, exp)        <- you        |
 |  2. Map sub -> internal user -> clinic memberships          <- you        |
 |  3. Decide: may this user do this action on this record?    <- you        |
 |  4. Revoke: offboarding, lost device, suspicious activity   <- you + IdP  |
 |  5. Sync: handle user.updated / user.deleted webhooks       <- you        |
 |  6. Audit: log who accessed which PHI                       <- you        |
 +-------------------------------------------------------------------------+
```

*Token verification.* Every request to your API must have its token verified by your API, even if the Next.js middleware already checked it. Clerk session tokens, Auth0 access tokens and Firebase ID tokens are all JWTs signed with keys published at a [**JWKS**](/start-here/glossary/#jwks) endpoint, so the method from [sessions, tokens and JWTs](/identity/sessions-tokens-jwt/) applies. Check the issuer, and check the audience: for Auth0 that is your API identifier; for Firebase, `aud` is your project ID; for Clerk, check the `azp` (authorized party) claim against the origins your frontend runs on, since its session tokens do not carry a conventional `aud` by default.

*[**Authorization**](/start-here/glossary/#authorization).* The IdP may offer roles or organizations, but your data model is where clinics, patients, care teams and appointments live. Treat IdP roles as a hint at most, and make final decisions against your database. See [authorization models](/identity/authorization-models/).

*[**Tenant**](/start-here/glossary/#tenant) mapping.* ClinicLite is [**multi-tenancy**](/start-here/glossary/#multi-tenancy) software: each clinic is a tenant. A user's token says who they are; your `memberships` table says which clinics they belong to and in what role. If you use IdP organizations (Clerk Organizations, Auth0 Organizations), store the mapping from the IdP's org ID to your clinic ID, and still confirm membership server-side, because a user can belong to several clinics and switch between them.

*[**Session revocation**](/start-here/glossary/#session-revocation).* When a clinic removes a nurse, you must end their access now, not when a token expires. Each provider has a way: Firebase Admin's `auth.revoke_refresh_tokens(uid)` plus `verify_id_token(token, check_revoked=True)`; Clerk's Backend API to revoke sessions or ban a user; Auth0's Management API to block a user and revoke refresh tokens. Because already-issued access tokens stay valid until `exp`, also mark the membership inactive in *your* database so step 3 fails immediately.

*[**Webhooks**](/start-here/glossary/#webhook).* Providers send events (user created, email changed, user deleted) to your backend. These arrive from the internet, so you must verify their signatures and handle retries and duplicates, as described in [webhooks and idempotency](/api/webhooks-idempotency/). An unverified webhook endpoint lets anyone tell your app "user X changed their email to attacker@example.com".

## A worked example

ClinicLite's Next.js app uses Clerk. The frontend gets the user and active clinic from Clerk's hooks, and the team "simplified" the API by passing those along.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI, Header
from sqlalchemy import select

from app.db import SessionLocal
from app.models import Appointment

app = FastAPI()

@app.get("/clinics/current/appointments")
def list_appointments(
    x_user_id: str = Header(...),       # set by our Next.js frontend
    x_clinic_id: str = Header(...),     # "the user picked this clinic"
    x_role: str = Header("patient"),
):
    with SessionLocal() as db:
        stmt = select(Appointment).where(Appointment.clinic_id == x_clinic_id)
        if x_role != "clinician":
            stmt = stmt.where(Appointment.patient_user_id == x_user_id)
        return db.scalars(stmt).all()
```

The API trusts three headers that any caller can set with `curl -H "X-Clinic-Id: clinic_b" -H "X-Role: clinician"`. Clerk did its job perfectly, and none of it reaches the backend. The fix verifies the token on the API, maps the IdP identity to an internal user, and checks clinic membership in the database.

```python
# FIXED
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Appointment, Membership, User

CLERK_ISSUER = "https://clerk.clinic-lite.example"        # your Frontend API URL
ALLOWED_AZP = {"https://app.clinic-lite.example"}
jwks = jwt.PyJWKClient(f"{CLERK_ISSUER}/.well-known/jwks.json")
bearer = HTTPBearer()
app = FastAPI()

def verified_claims(
    creds: Annotated[HTTPAuthorizationCredentials, Depends(bearer)],
) -> dict:
    try:
        key = jwks.get_signing_key_from_jwt(creds.credentials).key
        claims = jwt.decode(creds.credentials, key, algorithms=["RS256"],
                            issuer=CLERK_ISSUER, leeway=10,
                            options={"require": ["exp", "iat", "sub"]})
    except (jwt.InvalidTokenError, jwt.PyJWKClientError):
        raise HTTPException(status_code=401)
    if claims.get("azp") not in ALLOWED_AZP:
        raise HTTPException(status_code=401)
    return claims

def current_user(claims: Annotated[dict, Depends(verified_claims)],
                 db: Annotated[Session, Depends(get_db)]) -> User:
    user = db.scalars(select(User).where(
        User.idp_issuer == CLERK_ISSUER, User.idp_subject == claims["sub"],
    )).first()
    if user is None or user.disabled:
        raise HTTPException(status_code=401)
    return user

def current_membership(
    user: Annotated[User, Depends(current_user)],
    db: Annotated[Session, Depends(get_db)],
    x_clinic_id: str = Header(...),       # a *request*, checked below
) -> Membership:
    m = db.scalars(select(Membership).where(
        Membership.user_id == user.id, Membership.clinic_id == x_clinic_id,
        Membership.active.is_(True),
    )).first()
    if m is None:
        raise HTTPException(status_code=403)
    return m

@app.get("/clinics/current/appointments")
def list_appointments(m: Annotated[Membership, Depends(current_membership)],
                      db: Annotated[Session, Depends(get_db)]):
    stmt = select(Appointment).where(Appointment.clinic_id == m.clinic_id)
    if m.role != "clinician":
        stmt = stmt.where(Appointment.patient_user_id == m.user_id)
    return db.scalars(stmt).all()
```

The clinic header is still there, but it is now a *request* ("I'd like to act in clinic B"), not a fact. The membership query decides whether it is honoured, and the role comes from the membership row. Users are keyed on issuer plus `sub`, never on email.

Webhooks get the same treatment. Clerk delivers webhooks through Svix, so verification uses the `svix` library:

```python
# FIXED
import os
from fastapi import APIRouter, HTTPException, Request
from svix.webhooks import Webhook, WebhookVerificationError

router = APIRouter()
wh = Webhook(os.environ["CLERK_WEBHOOK_SECRET"])

@router.post("/webhooks/clerk")
async def clerk_webhook(request: Request):
    payload = await request.body()                 # raw bytes, not parsed JSON
    try:
        event = wh.verify(payload, dict(request.headers))  # checks svix-signature
    except WebhookVerificationError:
        raise HTTPException(status_code=400)
    if event["type"] == "user.deleted":
        deactivate_user(event["data"]["id"])       # idempotent: safe to repeat
    return {"ok": True}
```

## Common mistakes

- *Verifying only in Next.js middleware.* Middleware protects pages, not your FastAPI service. Anything reachable directly must verify tokens itself.
- *Trusting custom claims you can edit from the client.* Some providers have "unsafe" or client-writable metadata. Only claims set by your backend should feed authorization, and the database is still the source of truth.
- *No offboarding path.* Removing a user in the IdP dashboard does not delete their membership rows or cut existing tokens. Write and test an offboarding runbook.
- *Linking by email.* Matching IdP users to your users by email address invites takeover when emails are unverified or recycled. See [invitations and account linking](/identity/invitations-account-linking/).
- *Unsigned or unchecked webhooks.* Always verify the signature over the raw body and reject old timestamps.
- *Forgetting the IdP is a supplier.* It processes personal data, so check its data-processing terms, region, and (for US PHI) whether it will sign a [**business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa). See [HIPAA Security Rule basics](/healthcare/hipaa-security-rule/).

## Try it yourself

1. Create a free development instance in Clerk, Auth0 or Firebase. Build a two-route FastAPI app: one using the vulnerable header pattern, one using the fixed dependencies.
2. Get a real token from your dev frontend (for Clerk, `await getToken()`; for Firebase, `await user.getIdToken()`), paste it into a JWT decoder you run locally, and list its claims. Which ones identify the user, the app, and the issuer?
3. With `curl`, call the vulnerable route with forged `X-User-Id` and `X-Clinic-Id` headers and no token. Then call the fixed route the same way and confirm `401`/`403`.
4. Remove a test user's membership in your database while their token is still valid, and confirm the next API call fails.

## Key terms

- [**Identity provider (IdP)**](/start-here/glossary/#identity-provider-idp): a hosted service that logs users in for you.
- [**Authentication**](/start-here/glossary/#authentication): proving who a user is; the IdP's job.
- [**Authorization**](/start-here/glossary/#authorization): deciding what a user may do; still your job.
- [**Tenant**](/start-here/glossary/#tenant): one customer organisation in a shared system, such as one clinic.
- [**Multi-tenancy**](/start-here/glossary/#multi-tenancy): serving many tenants from one deployment while keeping them apart.
- [**JWKS**](/start-here/glossary/#jwks): the provider's published public keys for verifying tokens.
- [**Session revocation**](/start-here/glossary/#session-revocation): ending a user's access before their tokens expire.
- [**Webhook**](/start-here/glossary/#webhook): an HTTP callback a service sends your app when something happens.
- [**Shared responsibility model**](/start-here/glossary/#shared-responsibility-model): the split of security duties between you and a provider.

## Go deeper

- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)
- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [FastAPI: Security](https://fastapi.tiangolo.com/tutorial/security/)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [RFC 8725: JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)
