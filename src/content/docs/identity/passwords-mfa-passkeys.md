---
title: Passwords, MFA, passkeys and WebAuthn
description: Modern password rules from NIST SP 800-63B, how TOTP and SMS codes work and fail, and why passkeys built on WebAuthn resist phishing.
sidebar:
  order: 2
---

Passwords are still the front door of most apps, and the door is weak. This page covers what current guidance says about passwords, how second factors like TOTP and SMS actually work, and why passkeys change the game by making phishing mechanically impossible.

## Why it matters

Imagine a house key that you have to read aloud to anyone who asks "are you the owner?" A con artist dressed as a locksmith asks, you read it out, and now they have a copy. That is a password: a secret you *tell* the server, which means you can be tricked into telling the wrong server. A one-time code is a key that changes every 30 seconds, but you still read it aloud, so a fast con artist can still use it.

A passkey is different. It is a key that never leaves your pocket; instead, it signs a note that says "I'm at the door of *clinic-lite.example*." If the con artist's door says *clinic-lite-login.example*, the signature is for the wrong door and is worthless. For ClinicLite, where a clinician account can open hundreds of patient charts, that difference matters a lot. [**Credential stuffing**](/start-here/glossary/#credential-stuffing) (replaying passwords leaked from other sites) and [**phishing**](/start-here/glossary/#phishing) are the two most common ways accounts get taken over.

## How it works

### Passwords, per NIST SP 800-63B

NIST Special Publication 800-63B is the US government's guidance on [**authentication**](/start-here/glossary/#authentication), and it is widely used outside government. Revision 4 (finalised in 2025) keeps the direction earlier revisions set, which surprises people used to old corporate rules:

- *Length beats complexity.* Require a minimum length (revision 4 asks for at least 15 characters when a password is the only factor, and at least 8 when it is one part of MFA). Allow long passphrases, at least 64 characters.
- *No composition rules.* Do not demand "one uppercase, one symbol". People respond with `Password1!`, which every attacker tries first.
- *No forced periodic changes.* Only force a change when there is evidence of compromise. Scheduled rotation produces `Spring2026!` then `Summer2026!`.
- *Check a blocklist.* Reject passwords that appear in breach corpuses, dictionary words, and context words like "cliniclite".
- *Limit failed attempts* with [**rate limiting**](/start-here/glossary/#rate-limiting), and allow paste so password managers work.

On the server, never store the password itself; store a slow, salted hash with Argon2 or bcrypt, as explained on [password storage](/crypto/password-storage/).

### Second factors: TOTP and SMS

[**MFA**](/start-here/glossary/#mfa) means combining different kinds of evidence, so a stolen password alone is not enough. The two most common second factors are codes from an app and codes by text message.

[**TOTP**](/start-here/glossary/#totp) (time-based one-time password, RFC 6238) works like this. At enrollment, the server generates a random secret and shows it as a QR code. The authenticator app stores it. Every 30 seconds, both sides compute `HMAC(secret, current_time / 30)` and truncate it to six digits. Because both sides share the secret and roughly agree on the time, they get the same code without talking to each other. It uses an [**HMAC**](/start-here/glossary/#hmac) under the hood.

SMS codes are sent by the server over the phone network. They are better than nothing, but weak in specific ways. A [**SIM swap**](/start-here/glossary/#sim-swap) (talking a carrier into moving your number to an attacker's SIM) redirects the codes. Telephone network signalling weaknesses and malware that reads texts can intercept them. NIST 800-63B treats SMS as a "restricted" authenticator: allowed, but with extra obligations and a push to offer alternatives.

The weakness TOTP and SMS share is that the user types the code. A phishing site can show a fake login page, relay the password and code to the real site within seconds, and capture the resulting session. This is called real-time phishing or adversary-in-the-middle, and off-the-shelf kits automate it.

### Phishing resistance

[**Phishing resistance**](/start-here/glossary/#phishing-resistance) means the authenticator itself refuses to help a fake site, no matter what the user does. The way to get there is to bind the proof to the website's real domain, which only the browser can see reliably. That is what [**WebAuthn**](/start-here/glossary/#webauthn) does.

### Passkeys and the WebAuthn ceremony

A [**passkey**](/start-here/glossary/#passkey) is a WebAuthn credential: a key pair created on the user's device (phone, laptop, or a hardware security key), often synced by the platform's password manager. The private key stays on the device. The server, called the [**relying party**](/start-here/glossary/#relying-party), stores only the public key. Login is a challenge-response using a [**digital signature**](/start-here/glossary/#digital-signature), described in [asymmetric crypto](/crypto/asymmetric-crypto/). WebAuthn calls each exchange a "ceremony".

```text
 REGISTRATION (once)
 Browser/Authenticator                         ClinicLite server (relying party)
   |  <-- options: challenge, rp.id="clinic-lite.example", user.id --|
   |  navigator.credentials.create()                                 |
   |  user unlocks device (Face ID / PIN)                            |
   |  device makes key pair, scoped to rp.id                         |
   |  --- credential id + PUBLIC key + signed clientData ----------->|
   |                                       verify challenge + origin |
   |                                       store (cred id, pub key)  |

 AUTHENTICATION (every login)
   |  <-- options: fresh random challenge, rp.id --------------------|
   |  navigator.credentials.get()                                    |
   |  browser builds clientData = {challenge, origin, type}          |
   |  device signs (authenticatorData + hash(clientData))            |
   |  --- credential id + signature + clientData ------------------->|
   |                        check challenge matches, origin matches, |
   |                        rpIdHash matches, signature valid with   |
   |                        stored public key, user verified flag    |
   |  <-- session cookie --------------------------------------------|
```

The magic is the `origin` field. The *browser*, not the web page, writes the real origin into the signed data, and the authenticator will only use a credential for the matching relying party ID. A phishing page on another domain cannot ask for a signature for `clinic-lite.example`, and if it relays someone else's challenge, the signed origin gives it away. The fresh challenge acts as a [**nonce**](/start-here/glossary/#nonce), so captured responses cannot be replayed.

## A worked example

ClinicLite added TOTP for clinicians. The first version looked fine in testing.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import pyotp
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.auth import get_half_logged_in_user   # password ok, MFA pending
from app.sessions import upgrade_to_full_session

router = APIRouter()

class OtpIn(BaseModel):
    code: str

@router.post("/mfa/verify")
def verify_mfa(body: OtpIn, user=Depends(get_half_logged_in_user)):
    totp = pyotp.TOTP(user.totp_secret)
    # Accept codes from 10 minutes either side "for clock drift".
    if not totp.verify(body.code, valid_window=20):
        raise HTTPException(status_code=401, detail="Bad code")
    return upgrade_to_full_session(user)
```

Three problems. A six-digit code has a million possibilities, and a window of 20 steps either side accepts about 41 of them at any moment, so unlimited guessing succeeds quickly. There is no attempt limit at all. And a code that worked once can be reused within the window, so a code shoulder-surfed or phished a minute ago still works.

```python
# FIXED
from datetime import datetime, timezone

import pyotp
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.auth import get_half_logged_in_user
from app.limits import too_many_attempts, record_failure, reset_failures
from app.sessions import upgrade_to_full_session
from app.db import save_user

router = APIRouter()

class OtpIn(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")

@router.post("/mfa/verify")
def verify_mfa(body: OtpIn, user=Depends(get_half_logged_in_user)):
    if too_many_attempts(f"mfa:{user.id}", limit=5, per_seconds=900):
        raise HTTPException(status_code=429, detail="Try again later")

    totp = pyotp.TOTP(user.totp_secret)
    now = datetime.now(timezone.utc)
    if not totp.verify(body.code, for_time=now, valid_window=1):  # +/- 30 s
        record_failure(f"mfa:{user.id}")
        raise HTTPException(status_code=401, detail="Bad code")

    # Block replay: each 30-second step can be used once.
    step = totp.timecode(now)
    if user.last_totp_step is not None and step <= user.last_totp_step:
        raise HTTPException(status_code=401, detail="Code already used")
    user.last_totp_step = step
    save_user(user)

    reset_failures(f"mfa:{user.id}")
    return upgrade_to_full_session(user)   # also rotate the session ID here
```

This version allows one step of drift, caps attempts per user, and remembers the last accepted time step. It is now a solid TOTP check, but still phishable. For clinician accounts, the stronger move is passkeys. A library such as `webauthn` (py_webauthn) handles the hard verification; your code passes the expected values explicitly:

```python
# FIXED
from webauthn import verify_authentication_response

verification = verify_authentication_response(
    credential=request_json,                      # from navigator.credentials.get()
    expected_challenge=stored_challenge_bytes,    # one-time, from this login attempt
    expected_rp_id="clinic-lite.example",
    expected_origin="https://clinic-lite.example",
    credential_public_key=cred.public_key,
    credential_current_sign_count=cred.sign_count,
    require_user_verification=True,
)
cred.sign_count = verification.new_sign_count
```

## Common mistakes

- *MFA that can be skipped.* If `/mfa/verify` is a separate step, make sure the "half-logged-in" session cannot call any other endpoint. Test by calling the API directly after only the password step.
- *Weak recovery flows.* Strong MFA is pointless if "lost your phone?" sends an SMS or lets support reset it after a friendly phone call. Recovery is an authentication path and must be as strong as login.
- *Old password rules.* Forced 90-day rotation and symbol requirements make passwords weaker and users angrier. Follow current NIST guidance and check against breached-password lists instead.
- *Not rate limiting codes.* Six digits is a small space. Without limits, an attacker scripts the guesses. Lock or slow down per account and per IP.
- *Assuming TOTP stops phishing.* It stops password-only reuse, not real-time relays. Offer passkeys, at least for privileged roles.
- *Skipping WebAuthn checks.* Hand-rolled verification that forgets the origin or challenge check throws away the phishing resistance. Use a maintained library.

## Try it yourself

1. Install `pyotp` and generate a secret with `pyotp.random_base32()`. Build a provisioning URI with `pyotp.TOTP(secret).provisioning_uri(name="you@example.com", issuer_name="ClinicLite Dev")`, render it as a QR code, and scan it with an authenticator app. Confirm `verify()` accepts the app's code.
2. Write a test that submits the same valid code twice and assert the second attempt fails. Then write one that submits 6 wrong codes and expect a 429.
3. Add passkey registration to a local toy app using py_webauthn's `generate_registration_options` and `verify_registration_response`. In Chrome DevTools, open the WebAuthn panel and enable a virtual authenticator so you do not need real hardware. Register, then decode the `clientDataJSON` your server receives (it is base64url JSON) and find the `origin` and `challenge` fields. Change `expected_origin` to a different port and watch verification fail.
4. Try PortSwigger Web Security Academy's authentication labs, which include 2FA bypass exercises on purpose-built targets.

## Key terms

- [**Authentication**](/start-here/glossary/#authentication): proving who a user is.
- [**MFA**](/start-here/glossary/#mfa): combining two or more kinds of evidence at login.
- [**TOTP**](/start-here/glossary/#totp): six-digit codes derived from a shared secret and the clock.
- [**SIM swap**](/start-here/glossary/#sim-swap): hijacking a phone number to receive someone's SMS codes.
- [**Phishing**](/start-here/glossary/#phishing): tricking a user into giving credentials to a fake site.
- [**Phishing resistance**](/start-here/glossary/#phishing-resistance): an authenticator that cannot be used on the wrong site.
- [**Passkey**](/start-here/glossary/#passkey): a device-held WebAuthn key pair used instead of a password.
- [**WebAuthn**](/start-here/glossary/#webauthn): the browser standard for public-key login.
- [**Relying party**](/start-here/glossary/#relying-party): the website that relies on a login, here ClinicLite.
- [**Credential stuffing**](/start-here/glossary/#credential-stuffing): replaying passwords leaked from other sites.
- [**Nonce**](/start-here/glossary/#nonce): a value used once to stop replays.

## Go deeper

- [NIST SP 800-63B: Authentication and Lifecycle Management](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [W3C Web Authentication (WebAuthn) Level 2](https://www.w3.org/TR/webauthn-2/)
- [MDN: Web Authentication API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API)
- [RFC 6238: TOTP](https://datatracker.ietf.org/doc/html/rfc6238)
- [PortSwigger: Authentication vulnerabilities](https://portswigger.net/web-security/authentication)
