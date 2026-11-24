---
title: Sessions vs tokens, and verifying a JWT properly
description: Server-side sessions versus bearer tokens, how a JWT is built, and how to verify one in FastAPI with PyJWT, including algorithms, audience, issuer, expiry and JWKS key rotation.
sidebar:
  order: 3
---

After a user logs in, every later request needs to carry proof of that login. This page compares the two main ways to do it, takes a JWT apart, and shows a FastAPI verification that is broken in the classic ways, then a version that checks everything it should.

## Why it matters

Think of a cloakroom. When you hand over your coat, you get a numbered ticket. The ticket itself is worthless; the attendant looks up the number in their book. If you lose the ticket, the attendant can cross out that number. That is a server-side [**session**](/start-here/glossary/#session).

Now think of a festival wristband. The guard at each stage glances at the wristband's colour and hologram and lets you in. Nobody looks anything up. That is a self-contained token like a [**JWT**](/start-here/glossary/#jwt). It is fast and works across many stages, but if a guard does not check the hologram carefully, a home-made wristband gets in. And you cannot "cross out" a wristband once it is on someone's arm; you wait for it to expire.

ClinicLite's FastAPI backend receives tokens from an identity provider and from its own Next.js frontend. If token verification is sloppy, anyone can mint a token saying "I am Dr. Rao at Clinic A" and read that clinic's charts. Token verification bugs are among the highest-impact bugs an API can have, because they bypass [**authentication**](/start-here/glossary/#authentication) entirely.

## How it works

### Server sessions

On login, the server creates a random session ID (see [randomness and tokens](/crypto/randomness-tokens/)), stores `session_id -> user_id, expiry` in a database or Redis, and sends the ID in a [**cookie**](/start-here/glossary/#cookie) marked [**HttpOnly**](/start-here/glossary/#httponly), `Secure` and [**SameSite**](/start-here/glossary/#samesite). On each request it looks the ID up. Logging out or revoking is a delete. The cost is a lookup per request and shared storage between servers.

### Bearer tokens

A [**bearer token**](/start-here/glossary/#bearer-token) is a credential where possession equals permission: whoever *bears* it is let in, like cash. It usually travels in the `Authorization: Bearer <token>` header. Bearer tokens can be opaque random strings (the server still looks them up) or self-contained JWTs that carry their own data and a signature, so any service with the right key can verify them without a database call.

| | Server session | Self-contained JWT |
|---|---|---|
| Where the truth lives | Your session store | Inside the token |
| Revoke instantly | Yes, delete the row | No, wait for `exp` or keep a denylist |
| Works across services | Needs shared store | Yes, with the public key |
| Typical lifetime | Hours to days | Minutes (access tokens) |

A common pattern combines them: a short-lived JWT [**access token**](/start-here/glossary/#access-token) (5 to 15 minutes) plus a longer-lived [**refresh token**](/start-here/glossary/#refresh-token) that is stored and revocable server-side.

### Anatomy of a JWT

A JWT is three base64url-encoded parts joined by dots: `header.payload.signature`. Base64url is [**encoding**](/start-here/glossary/#encoding), not encryption; anyone can read the contents.

```text
 eyJhbGciOiJSUzI1NiIsImtpZCI6ImsyMDI2LTExIn0 . eyJzdWIiOiJ1c2VyXzQyIi... . kX9f...Qz
 |------------- header ---------------------|   |------ payload ------|   |- signature -|

 header  = {"alg": "RS256", "kid": "k2026-11", "typ": "JWT"}
 payload = {"iss": "https://auth.clinic-lite.example/",    <- who issued it
            "aud": "cliniclite-api",                        <- who it is for
            "sub": "user_42",                               <- who it is about
            "iat": 1795000000, "exp": 1795000600,           <- issued / expires
            "clinic_id": "clinic_a"}                         <- custom claim
 signature = RSA-sign( header + "." + payload ) with the issuer's PRIVATE key
```

Each field in the payload is a [**claim**](/start-here/glossary/#claim). The [**digital signature**](/start-here/glossary/#digital-signature) proves the header and payload were produced by someone holding the signing key and not altered since. To verify a token properly you must check *all* of these:

1. *Signature*, using a key you chose, with an algorithm you chose. Never let the token pick.
2. *`alg`* is on your allow-list (for example only `RS256`).
3. *`iss`* equals your expected issuer, so tokens from another tenant or provider fail.
4. *`aud`* includes your API, so a token minted for a different app cannot be replayed at yours.
5. *`exp`* is in the future (with a small leeway for clock skew), and `nbf` if present.

### Keys, kid and rotation

Identity providers publish their public keys as a [**JWKS**](/start-here/glossary/#jwks) (JSON Web Key Set) at a URL such as `https://issuer/.well-known/jwks.json`. Each key has a `kid` (key ID). The token header names the `kid` used to sign it, and the verifier fetches the matching public key. [**Key rotation**](/start-here/glossary/#key-rotation) then works smoothly: the issuer publishes the new key alongside the old one, starts signing with the new `kid`, and removes the old key after the last old tokens expire.

### The alg trap

The `alg` header is attacker-controlled. Two infamous attacks exploit verifiers that trust it. With `alg: none`, a library that honours it skips the signature entirely. With [**algorithm confusion**](/start-here/glossary/#algorithm-confusion), the attacker switches `RS256` (asymmetric) to `HS256` (symmetric, an [**HMAC**](/start-here/glossary/#hmac)) and signs the token using the server's *public* key as the HMAC secret. A naive verifier that "uses the configured key with whatever alg the token says" then accepts it, because the public key is, well, public.

## A worked example

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from typing import Annotated

import jwt                                     # PyJWT
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

app = FastAPI()
bearer = HTTPBearer()
PUBLIC_KEY_PEM = open("idp_public.pem").read()

def current_claims_v1(
    creds: Annotated[HTTPAuthorizationCredentials, Depends(bearer)],
) -> dict:
    # "We just need the user id; the gateway already checked it."
    return jwt.decode(creds.credentials, options={"verify_signature": False})

def current_claims_v2(
    creds: Annotated[HTTPAuthorizationCredentials, Depends(bearer)],
) -> dict:
    header = jwt.get_unverified_header(creds.credentials)
    try:
        return jwt.decode(
            creds.credentials,
            PUBLIC_KEY_PEM,
            algorithms=[header["alg"]],   # the token chooses its own rules
        )                                 # no audience, no issuer check
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401)

@app.get("/me")
def me(claims: Annotated[dict, Depends(current_claims_v1)]):
    return {"user": claims["sub"]}
```

Version 1 accepts any string that looks like a JWT; an attacker writes `{"sub": "admin"}`, base64-encodes it, and is in. Version 2 checks a signature, but lets the token choose the algorithm and never checks `aud` or `iss`. Current PyJWT releases refuse to use a PEM public key as an HMAC secret, which blocks the textbook confusion attack here, but you should not depend on a library guardrail you did not ask for, and other libraries or older versions lack it. Even with a valid signature, version 2 accepts a token the same IdP issued for a *different* application, because nobody checked the audience.

Here is the fixed version, using PyJWT's `PyJWKClient` to fetch and cache the issuer's JWKS and pick the key by `kid`.

```python
# FIXED
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

ISSUER = "https://auth.clinic-lite.example/"
AUDIENCE = "cliniclite-api"
ALLOWED_ALGS = ["RS256"]                         # never taken from the token

jwks_client = jwt.PyJWKClient(
    f"{ISSUER}.well-known/jwks.json",
    cache_keys=True,                             # cache keys by kid
    lifespan=300,                                # refetch the set every 5 min
)

app = FastAPI()
bearer = HTTPBearer()

def current_claims(
    creds: Annotated[HTTPAuthorizationCredentials, Depends(bearer)],
) -> dict:
    token = creds.credentials
    try:
        # Looks up the header's kid in the JWKS; an unknown kid triggers a
        # refetch, which is how newly rotated keys are picked up.
        signing_key = jwks_client.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=ALLOWED_ALGS,
            audience=AUDIENCE,
            issuer=ISSUER,
            leeway=30,                           # seconds of clock skew
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except (jwt.InvalidTokenError, jwt.PyJWKClientError):
        raise HTTPException(status_code=401, detail="Invalid token")

@app.get("/me")
def me(claims: Annotated[dict, Depends(current_claims)]):
    return {"user": claims["sub"]}
```

What each line buys you: `algorithms` pins the algorithm, so `none` and HS256 tricks fail. `audience` and `issuer` reject tokens minted for other apps or by other issuers. `require` makes missing claims an error rather than silently skipped (PyJWT only checks `exp` if it is present unless you require it). `leeway` tolerates small clock drift without accepting truly old tokens. Errors map to `401` without leaking which check failed.

:::note
This dependency proves *who* the caller is. It does not decide what they may do. Use `claims["sub"]` to load the user and their clinic memberships from your database, as described in [authorization models](/identity/authorization-models/).
:::

## Common mistakes

- *Decoding without verifying.* `verify_signature: False` sometimes sneaks in "just for debugging" and ships. Search your codebase for it. If a gateway really verifies upstream, make sure nothing can reach the service except through that gateway.
- *Trusting the header's `alg` or `jku`.* Pin algorithms in code and fetch keys only from a URL you configured. A token-supplied key URL lets the attacker supply their own key.
- *Skipping `aud`.* One IdP tenant often serves several apps. Without an audience check, a token for your marketing site works on your clinical API.
- *Long-lived access tokens.* A JWT valid for 30 days cannot be revoked in practice. Keep access tokens short and put revocation on the refresh token or session.
- *Putting secrets or PHI in the payload.* The payload is readable by anyone who sees the token, including logs and browser extensions. Put an ID in it, not a diagnosis.
- *Storing tokens in `localStorage`.* Any [**cross-site scripting (XSS)**](/start-here/glossary/#cross-site-scripting-xss) bug can read them. For browser apps, prefer HttpOnly cookies (with CSRF defences) or a backend-for-frontend that keeps tokens server-side. See [browser security](/systems/browser-security/).
- *No refetch on unknown `kid`.* Hard-coding one public key breaks every login the day the IdP rotates keys, which tempts someone to "temporarily" disable verification.

## Try it yourself

1. In a scratch Python environment, `pip install pyjwt[crypto] cryptography`. Generate an RSA key pair, sign a token with `jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": "k1"})`, and verify it with the fixed `jwt.decode` call.
2. Tamper with the payload (change `sub`) by editing the base64url segment by hand and confirm verification fails. Change `aud` and confirm `InvalidAudienceError`. Set `exp` to a minute ago and try with `leeway=0` and `leeway=120`.
3. Craft an `alg: none` token (header `{"alg":"none"}`, empty signature) and send it to both dependencies from the worked example on your local app. Note which one accepts it.
4. Work through PortSwigger Web Security Academy's JWT labs, which cover unverified signatures, `none`, weak HMAC keys, and algorithm confusion on purpose-built targets.

## Key terms

- [**Session**](/start-here/glossary/#session): server-side record of a logged-in user, referenced by an ID cookie.
- [**Bearer token**](/start-here/glossary/#bearer-token): a credential that grants access to whoever holds it.
- [**JWT**](/start-here/glossary/#jwt): a signed, self-contained token of JSON claims.
- [**Claim**](/start-here/glossary/#claim): one statement inside a token, such as `sub` or `exp`.
- [**Access token**](/start-here/glossary/#access-token): a short-lived token presented to an API.
- [**Refresh token**](/start-here/glossary/#refresh-token): a longer-lived, revocable token used to get new access tokens.
- [**JWKS**](/start-here/glossary/#jwks): a published set of public keys for verifying tokens.
- [**Key rotation**](/start-here/glossary/#key-rotation): replacing signing keys on a schedule without breaking clients.
- [**Algorithm confusion**](/start-here/glossary/#algorithm-confusion): tricking a verifier into using the wrong algorithm for a key.
- [**Digital signature**](/start-here/glossary/#digital-signature): proof that data came from a key holder and was not changed.
- [**HttpOnly**](/start-here/glossary/#httponly): a cookie flag that hides the cookie from JavaScript.

## Go deeper

- [RFC 7519: JSON Web Token](https://datatracker.ietf.org/doc/html/rfc7519)
- [RFC 8725: JWT Best Current Practices](https://datatracker.ietf.org/doc/html/rfc8725)
- [OWASP JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [PortSwigger: JWT attacks](https://portswigger.net/web-security/jwt)
- [FastAPI: Security tutorial](https://fastapi.tiangolo.com/tutorial/security/)
