---
title: "HTTP in depth: methods, headers, cookies and status codes"
description: Read raw HTTP requests and responses like an attacker does, and learn what methods, headers, cookies, status codes and the same-origin policy mean for security.
sidebar:
  order: 3
---

Your Next.js frontend and FastAPI backend talk in HTTP, and so does every attacker who pokes at them. This page shows HTTP as raw text so you can see exactly what a client controls.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Imagine the ClinicLite front desk takes requests on paper forms slid under a door. The form has a box for "patient name", a box for "request type", and a little sticker that says "I'm Dr. Rao, trust me". The receptionist cannot see who slid the form. Anything written on it, including the sticker, could have been written by anyone.

HTTP is that paper form. Every part of a request, including the method, URL, headers, cookies and body, is chosen by the client. A browser fills it in politely; an attacker uses `curl` or Burp Suite and writes whatever they like. The single most important security lesson about HTTP is this: *the server must treat every byte of the request as untrusted input*. Hidden form fields, disabled buttons and client-side checks change nothing about what can arrive.

## How it works

### A raw request

HTTP/1.1 is plain text. HTTP/2 and HTTP/3 encode the same ideas in binary frames, but the meaning is identical, so the text form is the best way to learn it.

```http
POST /api/messages HTTP/1.1
Host: api.cliniclite.example
Content-Type: application/json
Cookie: session=7f3c9a1e8b2d4f60
Origin: https://app.cliniclite.example
Content-Length: 52

{"appointment_id": 4812, "text": "Running 5 min late"}
```

The first line is the *request line*: a method, a path and the protocol version. Then come *headers*, one `Name: value` per line. A blank line ends the headers, and the *body* follows.

### Methods

The [**HTTP method**](/start-here/glossary/#http-method) says what the client wants to do. `GET` reads, `POST` creates or triggers an action, `PUT` replaces, `PATCH` partly updates, `DELETE` removes, and `OPTIONS` asks what is allowed (browsers use it for CORS preflights). By convention `GET` must be *safe*: it should never change data. Breaking that rule matters for security because browsers, link previewers and crawlers fire `GET` requests freely, and cross-site `GET`s carry cookies in more situations than `POST`s do.

### Headers that matter for security

- `Host` names the site. Servers that build links or password-reset URLs from it can be tricked if they trust it blindly.
- `Cookie` carries the browser's stored [**cookies**](/start-here/glossary/#cookie) for this site, usually including the [**session**](/start-here/glossary/#session) ID.
- `Authorization` carries a bearer [**token**](/start-here/glossary/#token), such as a JWT, for API clients.
- `Origin` and `Referer` say which page started the request. Browsers set them, so they are useful for defending against cross-site requests, but non-browser clients can send anything.
- `Content-Type` tells the server how to parse the body.
- `X-Forwarded-For` is added by proxies to record the client IP. A client can send its own fake one, so only trust the value your own load balancer appends.

### A raw response

```http
HTTP/1.1 201 Created
Content-Type: application/json
Set-Cookie: session=7f3c9a1e8b2d4f60; Path=/; Secure; HttpOnly; SameSite=Lax
Cache-Control: no-store
Strict-Transport-Security: max-age=31536000; includeSubDomains

{"id": 99102, "status": "sent"}
```

The *status line* holds a [**status code**](/start-here/glossary/#status-code). Response headers tell the browser how to behave: `Set-Cookie` stores a cookie, `Cache-Control: no-store` stops patient data from being kept in shared caches, and `Strict-Transport-Security` forces HTTPS (see [TLS and HTTPS](/systems/tls-https/)).

### Status codes

Codes are grouped by first digit: `2xx` success, `3xx` redirect, `4xx` client error, `5xx` server error. The ones you will reason about most:

| Code | Meaning | Security note |
| --- | --- | --- |
| 200 / 201 | OK / Created | |
| 301 / 302 / 307 | Redirect | Open redirects send users to attacker sites |
| 401 | Not authenticated | "Who are you?" |
| 403 | Authenticated, not allowed | "I know who you are, and no" |
| 404 | Not found | Often returned instead of 403 to hide what exists |
| 429 | Too many requests | Sign of [rate limiting](/web/rate-limiting/) |
| 500 | Server error | Should never leak stack traces |

### Cookies and state

HTTP is *stateless*: each request stands alone. Cookies add memory. The server sends `Set-Cookie`, and the browser automatically attaches that cookie to later requests to the same site. Automatic is the key word. It is convenient, and it is the root of [**cross-site request forgery (CSRF)**](/start-here/glossary/#cross-site-request-forgery-csrf), because the browser attaches cookies even when another site triggered the request. Cookie attributes that limit this are covered on the [browser security page](/systems/browser-security/).

### The same-origin policy

An [**origin**](/start-here/glossary/#origin) is the triple *scheme + host + port*: `https://app.cliniclite.example:443`. The [**same-origin policy**](/start-here/glossary/#same-origin-policy) is the browser rule that JavaScript on one origin may *send* many kinds of requests to another origin but may not *read the response* unless that origin allows it.

```text
  https://evil.example (attacker page)          https://api.cliniclite.example
  +-------------------------------+             +-----------------------------+
  | fetch(".../api/lab-results",  | --request-> |  returns patient JSON       |
  |   {credentials:"include"})    |             |                             |
  |                               | <-response- |  (no CORS allow headers)    |
  |  JS tries to read body:       |             +-----------------------------+
  |  BLOCKED by the browser       |
  +-------------------------------+
```

Notice the request still arrived, with cookies attached. The policy protects *confidentiality of the response*, not the server from receiving the request. That gap is why CSRF defenses exist, and why [**CORS**](/start-here/glossary/#cors), the mechanism for relaxing the policy, is so easy to get wrong.

## A worked example

ClinicLite has an endpoint to fetch one lab result. The first version trusts the request too much.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI, Header

app = FastAPI()

@app.get("/api/lab-results/{result_id}")
def get_result(result_id: int, x_user_role: str = Header(default="patient")):
    result = db_get_lab_result(result_id)
    if x_user_role == "clinician":
        return result                      # trusts a header the client sets
    return {"id": result.id, "status": result.status, "value": result.value}

@app.get("/api/lab-results/{result_id}/release")
def release_result(result_id: int):
    db_mark_released(result_id)            # state change on GET
    return {"released": True}
```

Two classic HTTP mistakes. Anyone can send `X-User-Role: clinician` with `curl`. And a state-changing action behind `GET` can be triggered by an image tag on another site, or by a link preview bot. There is also no check that the caller may see *this* result at all, which is an [**IDOR**](/start-here/glossary/#idor).

```python
# FIXED
from fastapi import Depends, FastAPI, HTTPException, status

app = FastAPI()

@app.get("/api/lab-results/{result_id}")
def get_result(result_id: int, user: User = Depends(current_user)):
    result = db_get_lab_result(result_id)
    if result is None or not can_view_result(user, result):
        raise HTTPException(status.HTTP_404_NOT_FOUND)   # do not reveal it exists
    return result

@app.post("/api/lab-results/{result_id}/release")
def release_result(result_id: int, user: User = Depends(current_user)):
    if not user.is_clinician_for(result_id):
        raise HTTPException(status.HTTP_403_FORBIDDEN)
    db_mark_released(result_id)
    return {"released": True}
```

Here `current_user` is a dependency that reads the session cookie or bearer token and loads the user from the server side. Identity and role come from data the server controls, never from a header the client invents. The release action uses `POST`, so browsers will not fire it from a plain link. See [broken access control](/web/broken-access-control/) for the authorization side.

## Common mistakes

- *Trusting client-set headers for identity.* `X-User-Id`, `X-Role` or `X-Forwarded-For` are just text. Derive identity from a verified session or token.
- *Changing state on `GET`.* Crawlers, prefetchers and `<img>` tags will happily call it. Use `POST`, `PUT`, `PATCH` or `DELETE`.
- *Putting secrets in URLs.* Query strings end up in browser history, server logs and `Referer` headers. Send tokens in headers or bodies.
- *Detailed error bodies.* A 500 with a stack trace reveals file paths, library versions and SQL. See [error handling](/api/error-handling/).
- *Caching private responses.* Without `Cache-Control: no-store` (or `private`), a CDN or shared proxy may serve one patient's data to another.
- *Thinking the same-origin policy blocks requests.* It blocks reading responses. The request, and its side effects, still happen.

## Try it yourself

Use your own local app, or OWASP Juice Shop running in Docker (`docker run --rm -p 3000:3000 bkimminich/juice-shop`).

1. Send a raw request and read every line:
   ```sh
   curl -v http://localhost:3000/rest/products/search?q=apple
   ```
2. Send headers a browser never would, and see if your own API reacts:
   ```sh
   curl -v -H 'X-User-Role: clinician' -H 'X-Forwarded-For: 10.0.0.1' http://localhost:8000/api/me
   ```
3. Try the "wrong" method on each endpoint (`curl -X DELETE`, `curl -X PUT`) and note which status codes come back. A `405 Method Not Allowed` is good; a `200` on something unexpected is worth investigating.
4. Open your browser's DevTools Network tab, log in to your local app, and find the `Set-Cookie` response header and the `Cookie` request header that follows.
5. In the DevTools console on `http://localhost:3000`, run `fetch("http://localhost:8000/api/me").then(r => r.text())` against a second local app with no CORS headers, and read the error the browser prints.

## Key terms

- [**HTTP method**](/start-here/glossary/#http-method): the verb of a request, such as GET or POST.
- [**Status code**](/start-here/glossary/#status-code): the three-digit result of an HTTP request.
- [**Cookie**](/start-here/glossary/#cookie): a small value a site stores in the browser and gets back on each request.
- [**Session**](/start-here/glossary/#session): server-side memory of a logged-in user, usually keyed by a cookie.
- [**Token**](/start-here/glossary/#token): a string a client presents to prove identity or permission.
- [**Origin**](/start-here/glossary/#origin): scheme, host and port that together identify a website.
- [**Same-origin policy**](/start-here/glossary/#same-origin-policy): the browser rule stopping one origin from reading another's responses.
- [**CORS**](/start-here/glossary/#cors): headers a server sends to let other origins read its responses.
- [**Cross-site request forgery (CSRF)**](/start-here/glossary/#cross-site-request-forgery-csrf): tricking a browser into sending an authenticated request.
- [**IDOR**](/start-here/glossary/#idor): reaching someone else's object by changing an ID the server does not check.

## Go deeper

- [MDN: HTTP messages](https://developer.mozilla.org/en-US/docs/Web/HTTP/Messages)
- [MDN: HTTP response status codes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Status)
- [MDN: Same-origin policy](https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy)
- [RFC 9110: HTTP Semantics](https://datatracker.ietf.org/doc/html/rfc9110)
- [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
