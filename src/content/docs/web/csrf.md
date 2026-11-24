---
title: Cross-site request forgery (CSRF)
description: How CSRF tricks a logged-in browser into acting for an attacker, what SameSite cookies do and don't fix, and how to add CSRF tokens and Origin checks in FastAPI.
sidebar:
  order: 3
---

Cross-site request forgery makes a victim's own browser send a request to your app, with the victim's login attached, without the victim meaning to. This page shows the classic attack against ClinicLite, what SameSite cookies changed, and the token and Origin checks that close the gap.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Picture a clinic where the front desk accepts any form slipped through the mail slot, as long as it is on clinic letterhead. A patient's letterhead is in their bag. A stranger cannot steal it, but they can trick the patient into posting a form the stranger filled in. The desk sees real letterhead and processes it.

That is [**cross-site request forgery (CSRF)**](/start-here/glossary/#cross-site-request-forgery-csrf). Your app's "letterhead" is the session [**cookie**](/start-here/glossary/#cookie), and the browser attaches it automatically to requests to your site, no matter which website started the request. If a clinician visits a malicious page while logged in to ClinicLite, that page can submit a form to ClinicLite that changes the clinician's email address, adds a new admin, or re-routes lab results. The attacker never sees the cookie. They do not need to.

In the OWASP Top 10 (2021), CSRF is mapped to *A01:2021 Broken Access Control*, as CWE-352. Your app does an action the real user did not authorize.

## How it works

Three conditions make CSRF possible:

1. The app identifies the user only by something the browser sends automatically: a cookie, HTTP basic auth, or a client certificate.
2. There is an action worth forging, such as changing an email or approving a prescription.
3. The request has no value the attacker cannot predict or produce.

```text
 victim's browser (logged in to app.cliniclite.example; session cookie stored)

  1. visits  https://evil.example/free-coupon
  2. page contains an auto-submitting form:
       <form action="https://app.cliniclite.example/account/email" method="POST">
         <input name="email" value="attacker@evil.example">
       </form>
  3. browser sends POST --> app.cliniclite.example
       Cookie: session=abc123        <-- attached automatically (if cookie rules allow)
       Origin: https://evil.example  <-- the browser tells the truth here
  4. app sees a valid session --> changes the email --> attacker resets the password
```

Notice that step 3 is a "simple" form POST. [**CORS**](/start-here/glossary/#cors) does not stop it: CORS controls whether the attacker's page can *read* the response, not whether the browser *sends* the request. For CSRF, sending is enough.

### What SameSite changed

[**SameSite**](/start-here/glossary/#samesite) is a cookie attribute that tells the browser when to attach the cookie to requests started by *other* sites.

- `SameSite=Strict`: never on cross-site requests, not even when a user clicks a link to you from email. Very safe, sometimes annoying.
- `SameSite=Lax`: sent on cross-site *top-level navigations* using safe methods like GET, but not on cross-site POSTs, iframes or background fetches. Most browsers now treat cookies without a SameSite attribute as Lax by default.
- `SameSite=None; Secure`: always sent. Needed for genuine cross-site embeds, and it brings back full CSRF risk.

`Lax` kills the classic form-POST attack above. It is a big improvement, but not a complete defense, for three reasons. First, any state-changing GET endpoint is still exposed, since Lax allows cross-site GET navigations. Second, "site" means the registrable domain: `uploads.cliniclite.example` is the *same site* as `app.cliniclite.example`, so a compromised or user-content subdomain can forge requests freely. Third, browser defaults vary, and older clients may ignore the attribute. Treat SameSite as one layer of [**defense in depth**](/start-here/glossary/#defense-in-depth).

### CSRF tokens and Origin checks

A [**CSRF token**](/start-here/glossary/#csrf-token) is a secret, unpredictable value that your app puts in its own forms (or exposes to its own JavaScript) and requires on every state-changing request. The attacker's page cannot read it because of the [**same-origin policy**](/start-here/glossary/#same-origin-policy), so it cannot include it. A good pattern is a token derived from the [**session**](/start-here/glossary/#session) with an [**HMAC**](/start-here/glossary/#hmac), so you do not need to store it.

An Origin check is simpler. Browsers add an `Origin` header to cross-origin requests and to same-origin POSTs, and modern browsers also send `Sec-Fetch-Site` (values like `same-origin`, `same-site`, `cross-site`). Your server can reject unsafe methods whose [**origin**](/start-here/glossary/#origin) is not your own. Pages cannot forge these headers.

### Why bearer-token APIs are different

If your Next.js app calls FastAPI with `Authorization: Bearer <token>` and keeps the token in memory, browsers never attach that header automatically. An attacker's page cannot make the victim's browser send it, so classic CSRF does not apply. The risk moves elsewhere: a token readable by JavaScript is exposed to [XSS](/web/xss/), and an overly loose CORS policy could let other sites call your API with credentials. If you put the [**JWT**](/start-here/glossary/#jwt) back in a cookie, you are back to cookie rules and need CSRF defenses again. See [sessions, tokens and JWTs](/identity/sessions-tokens-jwt/) for the trade-offs.

## A worked example

ClinicLite's account settings page is a server-rendered form handled by FastAPI with a cookie session.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI, Depends, Form
from fastapi.responses import RedirectResponse

from app.deps import current_user_from_cookie, get_db

app = FastAPI()

@app.post("/account/email")
def change_email(email: str = Form(...), user=Depends(current_user_from_cookie),
                 db=Depends(get_db)):
    user.email = email
    db.commit()
    return RedirectResponse("/account", status_code=303)

# Elsewhere, at login:
# response.set_cookie("session", session_id, httponly=True, samesite="none", secure=True)

# And a convenience endpoint someone added:
@app.get("/account/delete-sessions")
def logout_everywhere(user=Depends(current_user_from_cookie), db=Depends(get_db)):
    db.delete_all_sessions(user.id)
    return RedirectResponse("/login", status_code=303)
```

There are three problems: the cookie is `SameSite=None`, there is no token or Origin check, and a state-changing action is a GET (forgeable even under Lax, with a simple link).

The fix layers three defenses: an Origin check middleware, a stateless CSRF token, and better cookie settings.

```python
# FIXED
import hashlib
import hmac
import os

from fastapi import FastAPI, Depends, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

from app.deps import current_user_from_cookie, get_db, session_id_from_cookie

app = FastAPI()

CSRF_KEY = os.environ["CSRF_KEY"].encode()          # 32+ random bytes, from your secret store
ALLOWED_ORIGINS = {"https://app.cliniclite.example"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

@app.middleware("http")
async def origin_check(request: Request, call_next):
    if request.method not in SAFE_METHODS:
        origin = request.headers.get("origin")
        fetch_site = request.headers.get("sec-fetch-site")
        if origin is not None:
            if origin not in ALLOWED_ORIGINS:
                return JSONResponse({"detail": "bad origin"}, status_code=403)
        elif fetch_site not in ("same-origin", "none"):
            return JSONResponse({"detail": "missing origin"}, status_code=403)
    return await call_next(request)

def csrf_token_for(session_id: str) -> str:
    return hmac.new(CSRF_KEY, session_id.encode(), hashlib.sha256).hexdigest()

async def require_csrf(request: Request, session_id: str = Depends(session_id_from_cookie)):
    sent = request.headers.get("x-csrf-token")
    if sent is None:
        form = await request.form()
        sent = form.get("csrf_token")
    if not sent or not hmac.compare_digest(str(sent), csrf_token_for(session_id)):
        raise HTTPException(status_code=403, detail="CSRF token missing or invalid")

@app.post("/account/email", dependencies=[Depends(require_csrf)])
def change_email(email: str = Form(...), user=Depends(current_user_from_cookie),
                 db=Depends(get_db)):
    user.email = email
    db.commit()
    return RedirectResponse("/account", status_code=303)

@app.post("/account/delete-sessions", dependencies=[Depends(require_csrf)])
def logout_everywhere(user=Depends(current_user_from_cookie), db=Depends(get_db)):
    db.delete_all_sessions(user.id)
    return RedirectResponse("/login", status_code=303)

# At login: host-only cookie, Lax, HttpOnly, Secure. The __Host- prefix forbids a Domain attribute.
# response.set_cookie("__Host-session", session_id, httponly=True, secure=True,
#                     samesite="lax", path="/")
```

The form template includes the token in a hidden field: `<input type="hidden" name="csrf_token" value="{{ csrf_token }}">`. Next.js code calling the same endpoint with `fetch` sends it as an `X-CSRF-Token` header instead. Because the token is an HMAC of the session id, it changes when the session changes, and `hmac.compare_digest` compares it in constant time.

The Origin check rejects requests with neither `Origin` nor a same-origin `Sec-Fetch-Site`. That is strict, and it is the right default for cookie-authenticated browser endpoints. Server-to-server callers should use bearer tokens on a separate route prefix instead.

:::note
Frameworks with built-in CSRF protection (Django, Rails, and Next.js Server Actions, which compare the Origin and Host headers) do much of this for you. FastAPI does not, because it is often used for token-based APIs. If you use cookies with FastAPI, you own this.
:::

### How to test for it

1. *Inventory.* List every endpoint that changes state and accepts cookie authentication. Flag any that are GET.
2. *Build an attacker page on your machine.* Serve this from a *different site* than your app. Note that `localhost:8001` and `localhost:8000` count as the same site (ports do not matter for SameSite), so use `127.0.0.1:8001` against an app on `localhost:8000`, or a second hostname in `/etc/hosts`.

```text
<!-- csrf-test.html, served from http://127.0.0.1:8001 -->
<form id="f" action="http://localhost:8000/account/email" method="POST">
  <input name="email" value="csrf-test@example.test">
</form>
<script>document.getElementById("f").submit();</script>
```

Log in to your local app, open the page, and check whether the email changed. Repeat after each layer of the fix.
3. *Replay in a proxy.* In [Burp Suite or OWASP ZAP](/offensive/burp-zap/), take a real state-changing request, remove the token, change the token, and change the `Origin`. Each variant should get a 403.
4. *Write regression tests.*

```python
# tests/test_csrf.py
def test_rejects_foreign_origin(logged_in_client):
    r = logged_in_client.post("/account/email", data={"email": "x@example.test"},
                              headers={"Origin": "https://evil.example"})
    assert r.status_code == 403

def test_rejects_missing_token(logged_in_client):
    r = logged_in_client.post("/account/email", data={"email": "x@example.test"},
                              headers={"Origin": "https://app.cliniclite.example"})
    assert r.status_code == 403
```

## Common mistakes

- *Changing state on GET.* Links, image tags and Lax cookies all allow cross-site GETs. Anything that changes data must be POST, PUT, PATCH or DELETE.
- *Relying on SameSite alone.* Sibling subdomains are same-site, and defaults differ across clients. Keep a token or Origin check as well.
- *Thinking CORS prevents CSRF.* CORS limits reading responses. A form POST is sent and processed before CORS has anything to say.
- *Using a predictable or global token.* A token that is the same for every user, or derived from something guessable, offers no protection. Use a random secret or an HMAC tied to the session; see [randomness and tokens](/crypto/randomness-tokens/).
- *Checking the token only when present.* Code that says "if a token was sent, verify it" lets attackers simply omit it. Missing must mean rejected.
- *Forgetting login CSRF.* An attacker can forge a login into *their* account, so the victim uploads documents into an account the attacker controls. Protect the login form too.

## Try it yourself

1. Build the vulnerable FastAPI app above with a fake user, and run the attacker page from `127.0.0.1:8001`. Watch the attack succeed with `SameSite=None`, fail with `Lax`, and see the GET endpoint still succeed under `Lax` via a plain link.
2. Add the Origin middleware, then the token, and re-run the attack after each change. Read the request headers in devtools to see `Origin` and `Sec-Fetch-Site` for yourself.
3. Complete the PortSwigger Web Security Academy CSRF labs, including the ones on bypassing SameSite restrictions.
4. Read [browser security](/systems/browser-security/) and explain to a teammate the difference between "same-site" and "same-origin".

## Key terms

- [**Cross-site request forgery (CSRF)**](/start-here/glossary/#cross-site-request-forgery-csrf): forcing a logged-in browser to send an unwanted request.
- [**CSRF token**](/start-here/glossary/#csrf-token): an unguessable value required on state-changing requests.
- [**SameSite**](/start-here/glossary/#samesite): cookie attribute limiting when cookies go on cross-site requests.
- [**Cookie**](/start-here/glossary/#cookie): small value the browser stores and sends back automatically.
- [**Session**](/start-here/glossary/#session): the server's memory that a browser is logged in.
- [**Origin**](/start-here/glossary/#origin): scheme, host and port identifying a site.
- [**Same-origin policy**](/start-here/glossary/#same-origin-policy): stops one site reading another's data.
- [**CORS**](/start-here/glossary/#cors): a controlled way to relax the same-origin policy.
- [**HMAC**](/start-here/glossary/#hmac): a keyed hash proving a value came from you.
- [**JWT**](/start-here/glossary/#jwt): a signed token format often used as a bearer token.

## Go deeper

- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP Top 10 (2021): A01 Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/)
- [PortSwigger Web Security Academy: CSRF](https://portswigger.net/web-security/csrf)
- [MDN: Set-Cookie header and SameSite](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie)
- [CWE-352: Cross-Site Request Forgery](https://cwe.mitre.org/data/definitions/352.html)
- [RFC 6454: The Web Origin Concept](https://datatracker.ietf.org/doc/html/rfc6454)
