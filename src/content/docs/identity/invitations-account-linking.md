---
title: Invitations, account linking and email verification
description: How invite tokens, social-login account linking and email changes go wrong, including pre-account takeover, and how to build each flow safely.
sidebar:
  order: 7
---

The login form gets all the attention, but some of the nastiest account takeovers happen in the flows around it: accepting an invitation, signing in with Google for the first time, or changing an email address. This page explains each flow, the trap in it, and a safe FastAPI implementation.

## Why it matters

Imagine a hotel that gives you a room key if you say a guest's name at the desk, because "the name matches the booking." Or one that lets a stranger book a room under your name, then hands *you* a key to that same room when you arrive, while the stranger keeps their copy. Both sound absurd, yet apps do the digital equivalent all the time.

ClinicLite invites clinicians by email, lets patients sign in with a password or with Google, and lets people change their email. Each flow decides "this person is now this account." If any flow trusts an email address that nobody proved they control, an attacker can end up inside a clinician's account, with access to a clinic's patients, without ever knowing a password. That is [**account takeover**](/start-here/glossary/#account-takeover) through the side door.

## How it works

### An email address is a claim, not a proof

When a user types an email at sign-up, or an [**identity provider (IdP)**](/start-here/glossary/#identity-provider-idp) returns an `email` claim, all you know is that *someone* says this is their address. [**Email verification**](/start-here/glossary/#email-verification) is the step that proves control: you send a secret link or code to the address, and only someone who can read that inbox can complete it. In [**OpenID Connect (OIDC)**](/start-here/glossary/#openid-connect-oidc), providers include an `email_verified` claim, which is only as trustworthy as that provider's own checks. Some providers let users set any email without verifying it.

The rule that follows: identify accounts by a stable identifier (your own user ID, or the IdP's `iss` + `sub`), and treat email as a contact attribute that is either verified or not.

### Invitations

An [**invite token**](/start-here/glossary/#invite-token) is a one-time secret sent to an email address that lets the recipient join a specific clinic with a specific role. It is effectively a password with a short life, so it needs the same care as any [**token**](/start-here/glossary/#token):

- Generated with a cryptographically secure random source (see [randomness and tokens](/crypto/randomness-tokens/)), at least 128 bits.
- Stored as a hash, so a database leak does not hand out live invites. A fast [**hash function**](/start-here/glossary/#hash-function) like SHA-256 is fine here because the token is long and random, unlike a password.
- Bound to the clinic, the role, and the invited email.
- Single use, short expiry (days, not months), revocable by the clinic admin.

The subtle part is *who* accepts it. Invite links get forwarded, pasted into chat, and caught by email security scanners that "click" links. If accepting only requires possession of the link, whoever has it joins as a clinician. Accepting should require the user to be logged in with a *verified* email that matches the invite, or explicitly confirm with an admin when it does not.

### Account linking

[**Account linking**](/start-here/glossary/#account-linking) connects a second login method (Google, Microsoft, a passkey) to an existing account. Done carelessly, it is "if an account with this email exists, log them into it." If the incoming email is unverified, an attacker creates a provider account with the victim's address and walks straight in.

### Pre-account takeover

[**Pre-account takeover**](/start-here/glossary/#pre-account-takeover) runs the attack in the other order. The attacker registers first, before the victim ever uses the app.

```text
 Day 1  Attacker  --> signs up with password, email = dr.rao@clinic-a.example
                      (app does not require verification before use)
                      account #77 exists, attacker knows its password

 Day 9  Dr. Rao   --> "Sign in with Google" (email verified by Google)
        ClinicLite --> finds account #77 by email, links Google to it

 Day 9+ Dr. Rao uses account #77, accepts clinic invite, sees patients
        Attacker  --> logs in to #77 with the Day 1 password. Same account.
```

The fix has two halves: an unverified account must not "own" an email for linking purposes, and when a verified login arrives for an address held by an unverified account, you either refuse to merge or wipe the unverified account's credentials and sessions before handing it over.

### Email change

Changing an email changes where password resets go, so it is a takeover path if someone briefly gets access to a logged-in session. A safe flow:

```text
  user requests change (re-authenticates: password, passkey or MFA)
     |
     +--> send confirm link to NEW address (proves control)
     +--> send notice + "this wasn't me" link to OLD address
     |
  user clicks link at NEW address within 30 min
     |
     +--> swap email, revoke other sessions, keep old address on record
```

Until the new address is confirmed, the old one stays primary. Never let an email change and a password reset happen in the same unconfirmed step.

## A worked example

Here is ClinicLite's first OIDC callback handler for "Sign in with Google or Microsoft", after the token itself has been verified as on [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import Identity, User

def link_or_create(db: Session, claims: dict) -> User:
    user = db.scalars(select(User).where(User.email == claims["email"])).first()
    if user is None:
        user = User(email=claims["email"])
        db.add(user)
    # Attach this social login to whatever account owns the email.
    db.add(Identity(user=user, issuer=claims["iss"], subject=claims["sub"]))
    db.commit()
    return user
```

It ignores `email_verified`, so an unverified provider email logs into someone else's account. It links to existing accounts that may themselves be unverified, enabling pre-account takeover. And it re-adds an identity on every login instead of looking up the stable `iss` + `sub` first.

```python
# FIXED
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.models import Identity, User
from app.sessions import revoke_all_sessions

class LinkRequired(Exception):
    """Ask the user to log in to the existing account to link explicitly."""

def link_or_create(db: Session, claims: dict) -> User:
    # 1. Known identity? That is the account. Email is irrelevant here.
    ident = db.scalars(select(Identity).where(
        Identity.issuer == claims["iss"], Identity.subject == claims["sub"],
    )).first()
    if ident:
        return ident.user

    email = claims.get("email", "").strip().lower()
    verified = claims.get("email_verified") is True
    existing = db.scalars(select(User).where(User.email == email)).first() if email else None

    if existing is None:
        user = User(email=email or None, email_verified=verified)
        db.add(user)
    elif not verified:
        # Never attach an unverified email to someone else's account.
        raise LinkRequired()
    elif not existing.email_verified:
        # Pre-account takeover defence: the old holder never proved the
        # address. Strip their credentials and sessions before handover.
        existing.password_hash = None
        existing.email_verified = True
        revoke_all_sessions(db, existing.id)
        user = existing
    else:
        # Verified both sides. Still safer to require explicit linking
        # (log in the old way, then click "connect Google") for clinicians.
        raise LinkRequired()

    db.add(Identity(user=user, issuer=claims["iss"], subject=claims["sub"]))
    db.commit()
    return user
```

And here is invitation acceptance, which requires a logged-in user whose verified email matches:

```python
# FIXED
import hashlib, secrets
from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.db import get_db
from app.models import Invite, Membership, User

router = APIRouter()

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def create_invite(db: Session, clinic_id: str, email: str, role: str) -> str:
    token = secrets.token_urlsafe(32)                    # 256 bits
    db.add(Invite(token_hash=hash_token(token), clinic_id=clinic_id,
                  email=email.lower(), role=role,
                  expires_at=datetime.now(timezone.utc) + timedelta(days=3)))
    db.commit()
    return token                                         # goes in the email link only

class AcceptIn(BaseModel):
    token: str

@router.post("/invites/accept")
def accept_invite(body: AcceptIn,
                  user: Annotated[User, Depends(get_current_user)],
                  db: Annotated[Session, Depends(get_db)]):
    now = datetime.now(timezone.utc)
    # Atomically claim the invite so two requests cannot both use it.
    invite = db.scalars(
        update(Invite)
        .where(Invite.token_hash == hash_token(body.token),
               Invite.used_at.is_(None), Invite.revoked.is_(False),
               Invite.expires_at > now)
        .values(used_at=now, used_by=user.id)
        .returning(Invite)
    ).first()
    if invite is None:
        raise HTTPException(status_code=400, detail="Invite invalid or expired")
    if not (user.email_verified and user.email == invite.email):
        db.rollback()
        raise HTTPException(status_code=403, detail="Sign in with the invited email")
    db.add(Membership(user_id=user.id, clinic_id=invite.clinic_id,
                      role=invite.role, active=True))
    db.commit()
    return {"clinic_id": invite.clinic_id, "role": invite.role}
```

The atomic `UPDATE ... RETURNING` prevents two simultaneous accepts from both succeeding, a [**race condition**](/start-here/glossary/#race-condition) covered on [business logic and race conditions](/web/business-logic-race-conditions/). The role comes from the invite row, never from the request.

## Common mistakes

- *Letting unverified accounts do anything meaningful.* If an unverified account can accept invites, book visits or hold an email for linking, verification is decorative.
- *Trusting `email_verified` from every provider equally.* Some IdPs verify emails strictly; others let users type anything. Know the behaviour of each provider you enable, or require your own verification.
- *Invites that grant roles from the URL.* `?role=admin` in an invite link is an edit away from privilege escalation. Store role and clinic server-side, keyed by the token hash.
- *Reusable or eternal invites.* An invite that works forever, for anyone, becomes a public sign-up link the day it is forwarded.
- *Email change without re-authentication or notice.* A borrowed laptop becomes a permanent takeover once the email and then the password are changed. Re-authenticate, confirm the new address, notify the old one.
- *Revealing which emails have accounts.* "This email is already registered" during sign-up or invite flows aids enumeration. See [rate limiting and enumeration](/web/rate-limiting/).
- *Comparing emails inconsistently.* `Dr.Rao@Clinic-A.example` and `dr.rao@clinic-a.example` should be the same address in your lookups. Normalise case on the domain at minimum, and be consistent.

## Try it yourself

1. In a local toy app, implement the vulnerable `link_or_create`. Create a password account for `victim@example.test` without verifying it, then simulate an OIDC login with claims `{"iss": "https://idp.test", "sub": "g-1", "email": "victim@example.test", "email_verified": true}`. Confirm the old password still logs into the linked account. Swap in the fixed version and repeat.
2. Write tests for the invite flow: expired token, reused token, wrong logged-in email, and two concurrent accepts (use a thread pool to fire both at once).
3. Read PortSwigger Web Security Academy's authentication and OAuth sections, then try their labs involving account linking and password reset flaws on their purpose-built targets.
4. Map every flow in your app that sets or changes `user.email`, including admin tools and IdP webhooks. For each, write down what proves the user controls the new address.

## Key terms

- [**Account takeover**](/start-here/glossary/#account-takeover): an attacker gaining control of a legitimate user's account.
- [**Email verification**](/start-here/glossary/#email-verification): proving a user controls an address by sending them a secret.
- [**Invite token**](/start-here/glossary/#invite-token): a one-time secret that lets an invited person join with a set role.
- [**Account linking**](/start-here/glossary/#account-linking): attaching another login method to an existing account.
- [**Pre-account takeover**](/start-here/glossary/#pre-account-takeover): registering a victim's email first so you share their future account.
- [**Identity provider (IdP)**](/start-here/glossary/#identity-provider-idp): a service that logs users in for your app.
- [**OpenID Connect (OIDC)**](/start-here/glossary/#openid-connect-oidc): the login layer that supplies `sub` and `email_verified`.
- [**Token**](/start-here/glossary/#token): a string presented as proof of identity or permission.
- [**Hash function**](/start-here/glossary/#hash-function): a one-way fingerprint of data, used to store tokens safely.
- [**Race condition**](/start-here/glossary/#race-condition): a bug where timing between requests changes the outcome.

## Go deeper

- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [PortSwigger: Authentication vulnerabilities](https://portswigger.net/web-security/authentication)
- [PortSwigger: OAuth 2.0 vulnerabilities](https://portswigger.net/web-security/oauth)
- [CWE-287: Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)
- [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html)
