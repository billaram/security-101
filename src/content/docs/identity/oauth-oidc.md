---
title: OAuth 2.0 and OpenID Connect
description: How the authorization code flow with PKCE works, why the implicit flow was retired, the difference between ID tokens and access tokens, and what state and nonce protect against.
sidebar:
  order: 4
---

"Log in with Google" and "let this app read your calendar" are both built on OAuth 2.0, and the login part adds OpenID Connect on top. This page draws the flows step by step, explains every parameter that matters for security, and builds a FastAPI login callback the wrong way and then the right way.

## Why it matters

Picture a hotel valet key. You want the valet to park your car, but not open the glovebox or the boot. So you hand over a special key that only starts the engine. You never gave the valet your master key, and you can take the valet key back. [**OAuth 2.0**](/start-here/glossary/#oauth-20) is a valet key system for APIs: an app gets a limited [**access token**](/start-here/glossary/#access-token) to act on your behalf, without ever seeing your password.

OAuth on its own says "this app may do X." It does not say "this person is Priya." Apps abused it for login anyway, with painful bugs, so [**OpenID Connect (OIDC)**](/start-here/glossary/#openid-connect-oidc) was layered on top to add a signed statement of who logged in. ClinicLite uses OIDC so clinicians can sign in with their clinic's identity provider, and SMART on FHIR (covered in [FHIR security](/healthcare/fhir-security/)) uses OAuth so third-party apps can read a patient's records with consent. Getting the redirect dance subtly wrong lets an attacker log a victim into the attacker's account, or steal a code and log in as the victim.

## How it works

### The cast

- *Resource owner*: the user (a patient or clinician).
- *Client*: the app that wants access (ClinicLite's web app).
- *Authorization server*: the login service that issues tokens, usually your [**identity provider (IdP)**](/start-here/glossary/#identity-provider-idp).
- *Resource server*: the API that accepts access tokens (ClinicLite's FastAPI backend, or a FHIR server).

A *public client* (a single-page app or mobile app) cannot keep a secret, because its code runs on the user's device. A *confidential client* (a server-side backend) can hold a client secret.

### Authorization code flow with PKCE

The [**authorization code flow**](/start-here/glossary/#authorization-code-flow) never puts tokens in the browser's address bar. Instead, the browser carries a short-lived, single-use *code*, and the client trades it for tokens over a direct back-channel request. [**PKCE**](/start-here/glossary/#pkce) (Proof Key for Code Exchange, RFC 7636, said "pixie") makes sure that only the client that *started* the login can redeem the code.

```text
 Browser                  ClinicLite backend            Authorization server (IdP)
    |  click "Log in"            |                                  |
    |--------------------------->|                                  |
    |                            | make: state, nonce,              |
    |                            |   code_verifier (random, secret) |
    |                            |   code_challenge =               |
    |                            |     BASE64URL(SHA256(verifier))  |
    |                            | store state/nonce/verifier in    |
    |                            |   the user's server session      |
    |  302 to /authorize?response_type=code&client_id=...           |
    |     &redirect_uri=https://app/callback&scope=openid email     |
    |     &state=S&nonce=N&code_challenge=C&code_challenge_method=S256
    |<---------------------------|                                  |
    |-------------------------------------------------------------->|
    |                  user logs in (password, MFA, passkey)        |
    |  302 to https://app/callback?code=XYZ&state=S                 |
    |<--------------------------------------------------------------|
    |--------------------------->|                                  |
    |                            | check state == stored S          |
    |                            | POST /token  code=XYZ            |
    |                            |   code_verifier=V, client auth   |
    |                            |--------------------------------->|
    |                            |      IdP checks SHA256(V) == C,  |
    |                            |      code unused, redirect match |
    |                            |<---------------------------------|
    |                            | {id_token, access_token,         |
    |                            |  refresh_token}                  |
    |                            | verify id_token: sig, iss, aud,  |
    |                            |   exp, nonce == stored N         |
    |  Set-Cookie: session=...   |                                  |
    |<---------------------------|                                  |
```

An attacker who steals the code from a log file or a malicious app sharing the redirect scheme cannot redeem it, because they never saw the `code_verifier`. The challenge travelled through the browser, but only its hash.

### State and nonce

[**State**](/start-here/glossary/#state-parameter) is a random value the client generates and checks on return. It ties the callback to a login *this browser* started. Without it, an attacker can start a login with their own account, stop before the callback, and trick the victim's browser into visiting `/callback?code=ATTACKER_CODE`. The victim is now silently logged into the attacker's account, and any lab results they upload land there. That is a login-flavoured [**cross-site request forgery (CSRF)**](/start-here/glossary/#cross-site-request-forgery-csrf).

A [**nonce**](/start-here/glossary/#nonce) in OIDC is a random value the client sends in the authorization request, which the IdP copies into the ID token. The client checks that the ID token's `nonce` claim matches. This blocks replaying an ID token captured from a different login. PKCE covers much of the same ground for the code itself, which is why RFC 9700 lets clients that use PKCE rely on it for CSRF protection, but using `state` and `nonce` as well is cheap and widely expected.

### ID token vs access token

| | ID token | Access token |
|---|---|---|
| Defined by | OpenID Connect | OAuth 2.0 |
| Audience (`aud`) | The client app | The API (resource server) |
| Purpose | "Who just logged in, and when" | "May call this API with these scopes" |
| Format | Always a [**JWT**](/start-here/glossary/#jwt) | JWT or opaque string |
| Who reads it | The client | The API only |

An [**ID token**](/start-here/glossary/#id-token) is a receipt for the client: verify it once at login, then create your own session. Do not send it to APIs as a credential. An access token is for the API. Do not parse it in the frontend to decide who the user is, and do not accept an ID token at your API just because it is a valid JWT from the same IdP. The [**scope**](/start-here/glossary/#scope) values requested (`openid`, `email`, `patient/Observation.read`) limit what the access token can do. Verification details are on [sessions, tokens and JWTs](/identity/sessions-tokens-jwt/).

### Why the implicit flow died

The [**implicit flow**](/start-here/glossary/#implicit-flow) (`response_type=token`) was designed in 2012 for browser apps that could not make cross-origin back-channel calls. The IdP returned the access token directly in the URL fragment: `https://app/callback#access_token=...`.

That turned out badly. Tokens in URLs end up in browser history, can leak to other sites and scripts on the page, and can be injected by an attacker into a victim's session, with no way for the client to prove the token was meant for it. Once browsers supported CORS, the reason for implicit vanished. The OAuth 2.0 Security Best Current Practice, published as RFC 9700 in January 2025, says clients should not use the implicit grant, must not use the resource owner password grant, should use PKCE for all clients (it is required for public clients), and requires exact string matching of [**redirect URIs**](/start-here/glossary/#redirect-uri). If a tutorial tells you to use `response_type=token`, it is out of date.

## A worked example

ClinicLite's backend handles the OIDC callback itself (a "backend for frontend"), so tokens never reach browser JavaScript. Here is the first attempt.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import httpx, jwt
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse

app = FastAPI()
IDP = "https://auth.clinic-lite.example"

@app.get("/login")
def login():
    return RedirectResponse(
        f"{IDP}/authorize?response_type=code&client_id=cliniclite-web"
        f"&redirect_uri=https://app.clinic-lite.example/callback&scope=openid%20email"
    )                                            # no state, no nonce, no PKCE

@app.get("/callback")
async def callback(request: Request, code: str):
    async with httpx.AsyncClient() as client:
        r = await client.post(f"{IDP}/oauth/token", data={
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": "https://app.clinic-lite.example/callback",
            "client_id": "cliniclite-web", "client_secret": "s3cr3t-in-source",
        })
    tokens = r.json()
    claims = jwt.decode(tokens["id_token"], options={"verify_signature": False})
    request.session["user_email"] = claims["email"]       # identity by email
    return RedirectResponse("/")
```

No `state`, so login CSRF works. No PKCE, so a stolen code is redeemable. The ID token is not verified, and `nonce` is never checked. The secret is hard-coded. And the user is identified by `email` rather than the stable `sub`, which matters a great deal on [invitations and account linking](/identity/invitations-account-linking/).

```python
# FIXED
import base64, hashlib, os, secrets

import httpx, jwt
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

IDP = "https://auth.clinic-lite.example"
ISSUER = f"{IDP}/"
CLIENT_ID = "cliniclite-web"
REDIRECT_URI = "https://app.clinic-lite.example/callback"   # registered exactly
jwks = jwt.PyJWKClient(f"{IDP}/.well-known/jwks.json")

app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key=os.environ["SESSION_KEY"],
                   https_only=True, same_site="lax")

def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

@app.get("/login")
def login(request: Request):
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)                       # 86 chars
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    request.session["oidc"] = {"state": state, "nonce": nonce, "verifier": verifier}
    params = httpx.QueryParams({
        "response_type": "code", "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI, "scope": "openid email",
        "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
    })
    return RedirectResponse(f"{IDP}/authorize?{params}")

@app.get("/callback")
async def callback(request: Request, code: str, state: str):
    pending = request.session.pop("oidc", None)                # single use
    if not pending or not secrets.compare_digest(state, pending["state"]):
        raise HTTPException(status_code=400, detail="Invalid login state")

    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.post(f"{IDP}/oauth/token", data={
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": REDIRECT_URI, "client_id": CLIENT_ID,
            "client_secret": os.environ["OIDC_CLIENT_SECRET"],
            "code_verifier": pending["verifier"],
        })
    if r.status_code != 200:
        raise HTTPException(status_code=400, detail="Token exchange failed")
    id_token = r.json()["id_token"]

    key = jwks.get_signing_key_from_jwt(id_token).key
    claims = jwt.decode(id_token, key, algorithms=["RS256"], audience=CLIENT_ID,
                        issuer=ISSUER, leeway=30,
                        options={"require": ["exp", "iat", "sub", "nonce"]})
    if not secrets.compare_digest(claims["nonce"], pending["nonce"]):
        raise HTTPException(status_code=400, detail="Nonce mismatch")

    request.session.clear()                       # fresh session after login
    request.session["idp_sub"] = claims["sub"]    # stable ID, not email
    return RedirectResponse("/")
```

In production, prefer a maintained client library (Authlib for Python, Auth.js for Next.js, or your IdP's SDK) over hand-rolled code. This version exists so you can see what those libraries do for you, and check that yours does it. Starlette's `SessionMiddleware` stores data in a signed cookie, which is fine for this short-lived login state; your long-lived app session can live server-side.

## Common mistakes

- *Loose redirect URI matching.* Allowing `https://app.clinic-lite.example/*` or any subdomain lets an attacker redirect codes to a page they control. Register exact URIs.
- *Skipping state or PKCE "because it works without it".* It does work without them, for attackers too. Use both.
- *Using access tokens as proof of identity.* An access token for some API says nothing reliable to your client about who logged in. Use the verified ID token, or the userinfo endpoint.
- *Accepting ID tokens at the API.* The ID token's audience is the client, not the API. Configure the API to require its own audience.
- *Identifying users by email.* Emails change and can be unverified. Key accounts on `iss` + `sub`.
- *Requesting broad scopes.* Ask for the minimum. A visit-summary integration that only needs `patient/Observation.read` should not request write scopes.
- *Shipping a client secret in frontend code.* Anything in a Next.js client bundle is public. Public clients use PKCE with no secret.

## Try it yourself

1. Run Keycloak locally: `docker run -p 8080:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin quay.io/keycloak/keycloak start-dev`. Create a realm, a confidential client with redirect URI `http://localhost:8000/callback`, and a test user.
2. Point the fixed example at your realm (`http://localhost:8080/realms/<realm>` as issuer, with its `protocol/openid-connect/auth`, `token` and `certs` endpoints) and log in.
3. Replay the callback URL in a private window and confirm it fails on state. Tamper with the `code_verifier` and watch the token exchange fail.
4. Try PortSwigger Web Security Academy's OAuth authentication labs on purpose-built targets.

## Key terms

- [**OAuth 2.0**](/start-here/glossary/#oauth-20): a framework for granting apps limited access to APIs.
- [**OpenID Connect (OIDC)**](/start-here/glossary/#openid-connect-oidc): an identity layer on OAuth that adds login.
- [**Authorization code flow**](/start-here/glossary/#authorization-code-flow): exchanging a short-lived code for tokens over a back channel.
- [**PKCE**](/start-here/glossary/#pkce): binds a code to the client that requested it.
- [**State parameter**](/start-here/glossary/#state-parameter): a random value that ties a callback to the browser that started login.
- [**Nonce**](/start-here/glossary/#nonce): a one-time value echoed in the ID token to stop replays.
- [**ID token**](/start-here/glossary/#id-token): a signed JWT telling the client who logged in.
- [**Access token**](/start-here/glossary/#access-token): a credential an API accepts for specific scopes.
- [**Scope**](/start-here/glossary/#scope): a named permission requested by a client.
- [**Implicit flow**](/start-here/glossary/#implicit-flow): a retired flow that returned tokens in the URL.
- [**Redirect URI**](/start-here/glossary/#redirect-uri): where the IdP sends the user back after login.

## Go deeper

- [RFC 9700: OAuth 2.0 Security Best Current Practice (2025)](https://datatracker.ietf.org/doc/html/rfc9700)
- [RFC 6749: The OAuth 2.0 Authorization Framework](https://datatracker.ietf.org/doc/html/rfc6749)
- [RFC 7636: PKCE](https://datatracker.ietf.org/doc/html/rfc7636)
- [OWASP OAuth 2.0 Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html)
- [PortSwigger: OAuth 2.0 authentication vulnerabilities](https://portswigger.net/web-security/oauth)
