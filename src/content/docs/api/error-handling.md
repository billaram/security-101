---
title: Error handling and information leakage
description: Return generic, consistent API errors with correlation IDs and RFC 9457 problem details, and keep stack traces and SQL errors in your server logs.
sidebar:
  order: 3
---

When something goes wrong in ClinicLite's API, two audiences want to know why: your engineers and a curious attacker. This page shows how to give engineers every detail through logs while giving callers a short, consistent message that reveals nothing useful.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Picture a bank teller who, when refusing a withdrawal, says "Sorry, the vault on floor two is on a different timer, and the manager's code didn't work today." The refusal was correct, but the explanation just mapped the building for anyone in the queue.

Verbose API errors are that teller. A Python stack trace reveals file paths, library versions and the shape of your code. A raw Postgres error reveals table and column names, which makes [**SQL injection**](/start-here/glossary/#sql-injection) far easier to exploit. Different messages for "no such patient" and "not your patient" let an attacker confirm which patient IDs exist. This whole category is called [**information leakage**](/start-here/glossary/#information-leakage).

In healthcare, even existence is sensitive. Confirming that a person has a record at an addiction clinic leaks [**PHI**](/start-here/glossary/#phi) without returning a single field.

## How it works

The pattern is to split every error into two parts: a public part sent to the caller, and a private part written to the server log. A [**correlation ID**](/start-here/glossary/#correlation-id) (a random ID attached to each request) ties the two together, so a support ticket that says "error 7f3c..." lets an engineer find the full detail in seconds.

```text
                     +-------------------------------+
 request  ---------> |  FastAPI handler raises       |
                     |  IntegrityError / KeyError    |
                     +---------------+---------------+
                                     |
                     +---------------v---------------+
                     |  exception handler            |
                     +-------+---------------+-------+
                             |               |
           public response   |               |   private log line
   +-------------------------v----+   +------v-------------------------------+
   | 500 application/problem+json |   | correlation_id=7f3c... user=412      |
   | "Something went wrong"       |   | stack trace, SQL, params (redacted)  |
   | correlation_id: 7f3c...      |   +--------------------------------------+
   +------------------------------+
```

### A standard error shape: RFC 9457

[**Problem details**](/start-here/glossary/#problem-details) is a standard JSON format for HTTP API errors, defined in RFC 9457 (2023), which replaced RFC 7807. It uses the media type `application/problem+json` and a few standard fields: `type` (a URI naming the error kind), `title`, `status`, `detail` and `instance`. You may add your own fields, such as `correlation_id`. Using one shape everywhere means the frontend handles errors consistently and no endpoint invents its own chatty format.

### 403 versus 404

A 403 Forbidden says "this exists, but you may not have it". A 404 Not Found says "nothing here". If ClinicLite returns 403 for another clinic's appointment and 404 for a missing one, an attacker can walk through IDs and learn which exist. This is a form of [**enumeration**](/start-here/glossary/#enumeration).

The rule for object lookups: if the caller is not allowed to know the object exists, return 404 for both cases. Use 403 when the caller already knows the resource exists and simply lacks the right, such as a patient calling an admin-only route. See [broken access control](/web/broken-access-control/).

### What to log, and what not to

The server-side log line should have the correlation ID, the route, the authenticated user ID, the exception type and the stack trace. It should not contain passwords, tokens or full PHI. Your log store is another copy of your data; see [logging without leaking](/data/logging-without-leaking/).

## A worked example

### Leaky by default

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import JSONResponse

app = FastAPI(debug=True)  # debug mode returns full tracebacks on crashes

@app.exception_handler(Exception)
async def show_everything(request, exc: Exception):
    return JSONResponse(status_code=500, content={"error": repr(exc)})

@app.get("/appointments/{appt_id}")
async def get_appointment(appt_id: int, user=Depends(current_user)):
    appt = await repo.get_appointment(appt_id)
    if appt is None:
        raise HTTPException(404, "Appointment does not exist")
    if appt.clinic_id != user.clinic_id:
        raise HTTPException(403, f"Appointment belongs to clinic {appt.clinic_id}")
    return appt
```

A database failure now returns something like `{"error": "UndefinedColumn('column \"ssn_last4\" of relation \"patients\" does not exist')"}`, and the 403 message both confirms existence and names another tenant.

### Generic errors, detailed logs

```python
# FIXED
import logging
import uuid
from contextvars import ContextVar

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("cliniclite.api")
correlation_id: ContextVar[str] = ContextVar("correlation_id", default="-")
app = FastAPI(debug=False)

PROBLEM = "application/problem+json"

def problem(status: int, title: str, **extra) -> JSONResponse:
    return JSONResponse(
        status_code=status,
        media_type=PROBLEM,
        content={
            "type": "about:blank",
            "title": title,
            "status": status,
            "correlation_id": correlation_id.get(),
            **extra,
        },
        headers={"X-Correlation-ID": correlation_id.get()},
    )

@app.middleware("http")
async def add_correlation_id(request: Request, call_next):
    correlation_id.set(uuid.uuid4().hex)
    return await call_next(request)

@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    titles = {401: "Unauthorized", 403: "Forbidden", 404: "Not found"}
    return problem(exc.status_code, titles.get(exc.status_code, "Request failed"))

@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # field names and messages help honest clients; do not echo the input values
    fields = [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]
    log.info("validation failed cid=%s fields=%s", correlation_id.get(), fields)
    return problem(422, "Invalid request", errors=fields)

@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception(
        "unhandled error cid=%s path=%s", correlation_id.get(), request.url.path
    )
    return problem(500, "Something went wrong")

@app.get("/appointments/{appt_id}")
async def get_appointment(appt_id: int, user=Depends(current_user)):
    appt = await repo.get_appointment_for_clinic(appt_id, user.clinic_id)
    if appt is None:
        raise HTTPException(404)   # same answer for "missing" and "not yours"
    return appt
```

The caller now sees:

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/problem+json
X-Correlation-ID: 7f3c2a91d0b84e5f9a6c1e2d3b4a5f60

{"type": "about:blank", "title": "Something went wrong", "status": 500,
 "correlation_id": "7f3c2a91d0b84e5f9a6c1e2d3b4a5f60"}
```

The log has the full stack trace under the same ID. Note that the lookup itself is scoped to the caller's clinic, so "not yours" and "missing" really are the same code path. That also avoids a timing difference between the two.

:::note[Unhandled exceptions and middleware]
In Starlette, an `Exception` handler runs at the outermost layer, so its response may skip headers added by inner middleware. Test that the correlation ID header actually appears on 500 responses in your setup.
:::

## Common mistakes

- *Shipping with debug on.* `FastAPI(debug=True)`, `NODE_ENV=development` or a framework's debug toolbar in production turns every crash into a source code tour. Make the safe value the default and require an explicit flag for local development. That is [**secure defaults**](/start-here/glossary/#secure-defaults).
- *Echoing input in errors.* "Invalid email: <script>..." reflects attacker content back and can become [XSS](/web/xss/). Name the field, not its value.
- *Leaking through status codes and timing.* Even with identical messages, 403 versus 404, or a fast failure versus a slow one, can reveal existence.
- *Different login errors.* "No account with that email" versus "Wrong password" is a free account enumeration API. Use one message and see [rate limiting](/web/rate-limiting/).
- *Swallowing errors silently.* Returning a generic message and logging nothing leaves you blind during an incident. Generic outside, detailed inside.
- *Logging secrets with the detail.* Dumping the whole request on error puts bearer tokens and PHI into your log platform.
- *Failing open.* If the permission check itself throws, the request must be denied, not allowed. That is the [**fail safe**](/start-here/glossary/#fail-safe) principle; see [security principles](/foundations/security-principles/).

## Try it yourself

1. Run the vulnerable app locally. Point it at a Postgres database with a missing column and call the endpoint with `curl -i`. Read what leaks.
2. Apply the fixed handlers. Call the same endpoint and confirm the response contains only the title and correlation ID. Find that ID in your server log.
3. Create two clinics and an appointment in each. As a user in clinic A, request an appointment ID from clinic B and an ID that does not exist. Compare status, body, headers and response time; they should be indistinguishable.
4. In OWASP Juice Shop (locally via Docker), trigger an error page and list everything it reveals about the stack.

## Key terms

- [**Information leakage**](/start-here/glossary/#information-leakage): revealing internal details an attacker can use.
- [**Correlation ID**](/start-here/glossary/#correlation-id): a random per-request ID linking a public error to private logs.
- [**Problem details**](/start-here/glossary/#problem-details): the RFC 9457 standard JSON format for HTTP API errors.
- [**Enumeration**](/start-here/glossary/#enumeration): discovering which accounts or records exist by probing.
- [**SQL injection**](/start-here/glossary/#sql-injection): input that changes the meaning of a database query.
- [**PHI**](/start-here/glossary/#phi): health information tied to an identifiable person.
- [**Secure defaults**](/start-here/glossary/#secure-defaults): settings that are safe without extra configuration.
- [**Fail safe**](/start-here/glossary/#fail-safe): when something breaks, the system denies rather than allows.

## Go deeper

- [RFC 9457: Problem Details for HTTP APIs](https://datatracker.ietf.org/doc/html/rfc9457)
- [OWASP Error Handling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [FastAPI: handling errors](https://fastapi.tiangolo.com/tutorial/handling-errors/)
- [CWE-209: Generation of Error Message Containing Sensitive Information](https://cwe.mitre.org/data/definitions/209.html)
- [MDN: HTTP response status codes](https://developer.mozilla.org/en-US/docs/Web/HTTP/Status)
