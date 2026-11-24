---
title: Security misconfiguration and security headers
description: Debug mode, default credentials, verbose errors, open buckets and missing security headers, with FastAPI and Next.js fixes.
sidebar:
  order: 7
---

Many breaches need no clever exploit at all: a setting was left on, a password was never changed, or a header was never sent. This page covers the most common misconfigurations in a FastAPI and Next.js stack and the browser security headers that close whole classes of attack.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Think of a new clinic building. The locks are excellent, but the contractor left the master key under the doormat, the back door propped open for deliveries, and the floor plan taped to the front window. Nobody needs to pick a lock. Misconfiguration is exactly this: good components, unsafe settings.

In the OWASP Top 10 (2021), this is A05 Security Misconfiguration. Typical [**CWE**](/start-here/glossary/#cwe) ids are CWE-16 (configuration), CWE-489 (active debug code), CWE-1392 (use of default credentials), CWE-209 (error messages containing sensitive information), CWE-548 (directory listing) and CWE-1021 (improper restriction of rendered UI layers, that is, clickjacking). For ClinicLite, one misconfigured staging bucket full of real lab reports is a breach of [**PHI**](/start-here/glossary/#phi), regardless of how well the code is written.

The good news: misconfiguration is the cheapest category to fix. Most fixes are a few lines of config, and they can be checked automatically in CI.

## How it works

Misconfigurations come from three places. Defaults that are convenient for development (debug on, permissive CORS, sample accounts). Drift, where someone changes a setting by hand to fix an outage and never changes it back. And omissions, where a protective setting exists but is off unless you turn it on. Following [**secure defaults**](/start-here/glossary/#secure-defaults) means making the safe setting the one you get without trying.

The usual suspects:

- Debug mode. FastAPI with `debug=True`, or a Python traceback page, shows stack traces, file paths and sometimes local variables to anyone who triggers an error.
- Default credentials. A Postgres `postgres/postgres`, a Grafana `admin/admin`, a FHIR server admin console with its sample password.
- Verbose errors. A 500 response that includes the SQL query and table names gives an attacker a map. See [error handling](/api/error-handling/).
- Open buckets. Object storage set to public-read "just for a demo".
- Directory listing. A static file server that shows the list of every file in a folder when there is no index page.
- Exposed admin tooling. FastAPI's `/docs` and `/openapi.json` on production, `/metrics`, or a database UI reachable from the internet.

Then there are [**security headers**](/start-here/glossary/#security-header): HTTP response headers that tell the browser to turn on protections. The browser does the enforcing; you only have to ask.

```text
 ClinicLite server                          Patient's browser
 +----------------------+   response   +------------------------------------------+
 | Strict-Transport-    | -----------> | "Only ever talk to this host over HTTPS" |
 |   Security           |              |                                          |
 | Content-Security-    | -----------> | "Only run scripts from these sources;    |
 |   Policy             |              |  only these sites may frame me"          |
 | X-Content-Type-      | -----------> | "Do not guess file types"                |
 |   Options: nosniff   |              |                                          |
 | Referrer-Policy      | -----------> | "Do not leak full URLs to other sites"   |
 | Permissions-Policy   | -----------> | "No camera/geolocation unless I say so"  |
 +----------------------+              +------------------------------------------+
```

What each one does:

- `Strict-Transport-Security` (HSTS). [**HSTS**](/start-here/glossary/#hsts) tells the browser to use HTTPS for this host for the next `max-age` seconds, even if the user types `http://`. This blocks downgrade attacks on hostile Wi-Fi. See [TLS and HTTPS](/systems/tls-https/).
- `Content-Security-Policy` (CSP). A [**Content Security Policy**](/start-here/glossary/#content-security-policy-csp) lists where scripts, styles, images and connections may come from, so injected script fails to run. Its `frame-ancestors` directive controls who may embed your page in an iframe, which stops [**clickjacking**](/start-here/glossary/#clickjacking) (tricking a user into clicking a hidden framed page). It replaces the older `X-Frame-Options`. Details are on [the XSS page](/web/xss/).
- `X-Content-Type-Options: nosniff` stops [**MIME sniffing**](/start-here/glossary/#mime-sniffing). See [file upload](/web/file-upload/).
- `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`) stops full URLs, which might contain a patient id or a reset token, leaking to third-party sites in the `Referer` header.
- `Permissions-Policy` switches off browser features you do not use. ClinicLite needs camera and microphone for video visits, but only on its own origin, and never geolocation.

## A worked example

### FastAPI: the vulnerable setup

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

app = FastAPI(debug=True)   # tracebacks in responses; /docs exposed by default

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)
# html=True serves index.html; a misconfigured nginx in front often adds autoindex too
app.mount("/static", StaticFiles(directory="static", html=True), name="static")

@app.exception_handler(Exception)
async def show_everything(request: Request, exc: Exception):
    return JSONResponse(status_code=500, content={"error": repr(exc)})
```

Debug is on, so FastAPI's interactive docs at `/docs` and `/openapi.json` publish every endpoint. Any error returns `repr(exc)`, which can include SQL fragments or file paths. [**CORS**](/start-here/glossary/#cors) allows every origin. No security headers are sent at all.

### FastAPI: the fixed setup

```python
# FIXED
import logging
import os
import uuid
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

IS_PROD = os.environ.get("APP_ENV") == "production"
log = logging.getLogger("cliniclite")

app = FastAPI(
    debug=False,
    docs_url=None if IS_PROD else "/docs",
    redoc_url=None,
    openapi_url=None if IS_PROD else "/openapi.json",
)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["api.cliniclite.example"])
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.cliniclite.example"],
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
    allow_credentials=True,
)

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
}

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response

@app.exception_handler(Exception)
async def safe_errors(request: Request, exc: Exception):
    error_id = str(uuid.uuid4())
    log.exception("unhandled error id=%s path=%s", error_id, request.url.path)
    return JSONResponse(status_code=500,
                        content={"error": "internal_error", "id": error_id})
```

The API only returns JSON, so its CSP can be very strict (`default-src 'none'`). Errors are logged in full on the server with an id, and the client gets only the id, which support can look up. `Cache-Control: no-store` keeps PHI out of shared caches. Static files belong on a CDN or object store with listing disabled, not on the API.

### Next.js: headers in next.config.js

The Next.js front end renders HTML, so it needs a CSP that allows its own scripts. Next.js lets you set headers for every route with `headers()`:

```ts
// FIXED  (next.config.js shown as next.config.ts, Next.js 15)
import type { NextConfig } from "next";

const csp = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https://files.cliniclite-usercontent.example",
  "connect-src 'self' https://api.cliniclite.example wss://video.cliniclite.example",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

const nextConfig: NextConfig = {
  poweredByHeader: false,          // drop "X-Powered-By: Next.js"
  productionBrowserSourceMaps: false,
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "Strict-Transport-Security", value: "max-age=63072000; includeSubDomains; preload" },
          { key: "Content-Security-Policy", value: csp },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "Permissions-Policy", value: "camera=(self), microphone=(self), geolocation=()" },
        ],
      },
    ];
  },
};

export default nextConfig;
```

A static `script-src 'self'` works only if you avoid inline scripts. Next.js inlines some bootstrapping scripts, so many apps move to a nonce-based CSP generated in middleware; the Next.js docs have a guide for this. Start with `Content-Security-Policy-Report-Only` to see what would break before enforcing.

### How to test for it

- Headers: `curl -sI https://localhost:3000/ | grep -iE "strict|content-security|nosniff|referrer|permissions"`. Every header above should appear. Mozilla's open-source scanner and OWASP ZAP's passive scan both flag missing headers.
- Debug and docs: request `/docs`, `/openapi.json`, `/redoc` and `/metrics` against a production-mode build. Expect 404.
- Errors: send malformed JSON or a wrong type to an endpoint and trigger a server error. The response should contain only a generic message and an id, no stack trace.
- Default credentials: list every component you deploy (database, admin UIs, FHIR server, message broker) and try its documented default login against your own staging. None should work.
- Buckets: with the cloud CLI, check public access block settings on every bucket, and try an unauthenticated `curl` of a known object key. Expect 403.
- Directory listing: request a static folder path without a filename. Expect 403 or 404, never a file list.
- Framing: create a local HTML file with `<iframe src="https://localhost:3000">`. The browser console should report it was blocked by `frame-ancestors`.

## Common mistakes

- Different config in prod than you tested. If staging has `debug=False` set by hand and prod reads a missing env var that defaults to `True`, you ship debug. Make the safe value the default in code. See [environment separation](/cloud/environment-separation/).
- Setting HSTS `preload` too early. Preload is close to permanent. Only add it once every subdomain serves HTTPS.
- A CSP full of `'unsafe-inline'` and `*`. That policy looks like protection but blocks almost nothing. Tighten step by step with report-only mode.
- Headers only on HTML. Error pages, redirects and file downloads need headers too. Apply them in middleware or at the load balancer, not per route.
- Wildcard CORS with credentials. Reflecting any `Origin` while allowing cookies lets any site read your API as the user. Use an explicit allow-list.
- Infrastructure fixed by hand. A bucket made private in the console is public again on the next Terraform apply. Fix it in [infrastructure as code](/cloud/infrastructure-as-code/) and scan it.

## Try it yourself

1. Run OWASP Juice Shop locally (`docker run -p 3000:3000 bkimminich/juice-shop`). Inspect its response headers, find its exposed directory listing challenge, and note which headers are missing.
2. Point OWASP ZAP's baseline scan at your own local ClinicLite build and read the header findings. See [Burp Suite and ZAP](/offensive/burp-zap/).
3. Add the FastAPI middleware above to a local app and write a pytest test that asserts each header is present on a 200, a 404 and a 500 response.

## Key terms

- [**Security header**](/start-here/glossary/#security-header): a response header that switches on a browser protection.
- [**HSTS**](/start-here/glossary/#hsts): forces HTTPS for a host for a set time.
- [**Content Security Policy (CSP)**](/start-here/glossary/#content-security-policy-csp): an allow-list for scripts, styles and framing.
- [**Clickjacking**](/start-here/glossary/#clickjacking): tricking a user into clicking a hidden, framed page.
- [**MIME sniffing**](/start-here/glossary/#mime-sniffing): the browser guessing a file's type.
- [**CORS**](/start-here/glossary/#cors): rules for which other origins may read your responses.
- [**Secure defaults**](/start-here/glossary/#secure-defaults): the safe setting is the one you get without effort.
- [**CWE**](/start-here/glossary/#cwe): MITRE's catalogue of weakness types.

## Go deeper

- [OWASP Top 10 (2021): A05 Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [OWASP HTTP Security Response Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy)
- [MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security)
- [Next.js docs: headers](https://nextjs.org/docs/app/api-reference/config/next-config-js/headers)
- [FastAPI: Middleware](https://fastapi.tiangolo.com/tutorial/middleware/)
- [CWE-16: Configuration](https://cwe.mitre.org/data/definitions/16.html)
