---
title: "Logging without leaking: redaction, audit logs and debug logs"
description: How ClinicLite's logs end up full of tokens and PHI, how to redact with structlog and Python logging filters, and why audit logs and debug logs need different rules.
sidebar:
  order: 4
---

Logs are the quiet back door of most data leaks. This page shows how secrets and patient data sneak into ClinicLite's logs, how to stop them with redaction in code, and why the audit trail needs to be treated as a separate, protected record.

## Why it matters

Imagine a clinic that shreds every paper chart properly but has a receptionist who photocopies each one "in case something goes wrong", then leaves the copies in an unlocked box in the corridor. That box is your log pipeline. It receives a copy of everything, is read by many more people than your database, is shipped to third-party tools, and is kept for months.

In a FastAPI app, the usual culprits are innocent: a middleware that logs request bodies to debug a mobile bug, an exception handler that dumps local variables, an HTTP client that logs full URLs. Within weeks your log platform holds bearer [**tokens**](/start-here/glossary/#token), passwords from failed logins, and [**PHI**](/start-here/glossary/#phi) such as lab values and message text. Anyone with log access (most engineers, the logging vendor, an attacker who phishes one of them) can now read patient data and replay sessions. MITRE even has a weakness ID for it: CWE-532, sensitive information in log files. This page is about what *not* to log; for what security events you *should* log, see [logging and monitoring](/detection/logging-monitoring/).

## How it works

### Two kinds of log, two sets of rules

A [**debug log**](/start-here/glossary/#debug-log) (also called an application or operational log) helps engineers understand what the code did: timings, errors, which branch ran. An [**audit log**](/start-here/glossary/#audit-log) is a record of *who did what to which data, and when*, kept for accountability. They look similar on screen and are often mixed into one stream. They should not be.

| | Debug / application log | Audit log |
|---|---|---|
| Purpose | Troubleshooting, performance | Accountability, investigations, compliance |
| Audience | Engineers, on-call | Security, compliance, privacy officer, sometimes the patient |
| Content | Events and errors; *no* PHI or secrets | Actor, action, resource ID, time, source, outcome; minimal PHI by design |
| Retention | Short: days to a few weeks | Long: often six years in US healthcare (see below) |
| Integrity | Best effort; loss is annoying | Must be tamper-evident; loss is an incident |
| Access | Broad engineering access | Narrow, read-only, itself audited |
| Storage | Log platform, cheap and searchable | Append-only store, separate account or bucket with write-once settings |

On retention: the [HIPAA Security Rule](/healthcare/hipaa-security-rule/) (45 CFR Part 164 Subpart C, as of 2025) requires audit controls but does not name a log retention period. Many organisations keep audit logs six years to match HIPAA's documentation retention requirement. Treat that as a common practice to confirm with counsel, not as a quoted rule. Other jurisdictions, such as India under the DPDP Act 2023 and DPDP Rules 2025, have their own expectations.

### Where redaction fits

[**Redaction**](/start-here/glossary/#redaction) means removing or masking sensitive values before they are written. It belongs *inside the app*, at the moment a log record is created, because once a value reaches stdout, the cluster's log agent and your vendor already have it.

```text
  handler code                     redaction layer                  outputs
 +-------------+   event dict   +---------------------+   JSON   +----------------+
 | log.info(   | -------------> | structlog processor | -------> | stdout -> log  |
 |  "login",   |                | - drop known keys   |          | agent -> vendor|
 |  email=..., |                | - mask token shapes |          +----------------+
 |  token=...) |                | - allowlist fields  |
 +-------------+                +---------------------+
                                 ^
 third-party libs (uvicorn,      | logging.Filter on the HANDLER
 httpx, sqlalchemy) -------------+ catches stdlib records too
```

There are two strategies, and you want both. A *denylist* removes known-bad keys (`password`, `authorization`) and patterns (JWT-shaped strings). An *allowlist* only lets known-safe fields through. Denylists fail open when someone invents a new field name; allowlists fail closed. Use the allowlist for request logging, and the denylist as a backstop everywhere.

[**Structured logging**](/start-here/glossary/#structured-logging) makes all of this possible. When log records are key-value dictionaries instead of free-form strings, code can inspect and scrub each field reliably.

## A worked example

### The leaky version

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import logging
from fastapi import FastAPI, Request

logging.basicConfig(level=logging.DEBUG)
log = logging.getLogger("cliniclite")
app = FastAPI()

@app.middleware("http")
async def log_everything(request: Request, call_next):
    body = await request.body()
    # Headers include "authorization: Bearer eyJ..." and cookies.
    log.debug("request %s %s headers=%s body=%s",
              request.method, request.url, dict(request.headers), body.decode())
    return await call_next(request)

@app.post("/login")
async def login(form: LoginForm):
    user = authenticate(form.email, form.password)
    if user is None:
        log.warning("failed login email=%s password=%s", form.email, form.password)
    ...
```

This writes every bearer token, session cookie, message body and lab upload to the logs. The failed-login line is especially bad: people often type a password for a *different* site, or their real password with one typo.

### The fixed version: structlog with a redaction processor

```python
# FIXED
import logging
import re
import sys
import time

import structlog
from fastapi import FastAPI, Request

SENSITIVE_KEYS = {
    "authorization", "cookie", "set-cookie", "password", "token", "access_token",
    "refresh_token", "api_key", "secret", "ssn", "mrn", "dob", "email", "phone", "body",
}
JWT_RE = re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]*")
BEARER_RE = re.compile(r"(?i)bearer\s+[\w.~+/-]+=*")

def scrub(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if str(k).lower() in SENSITIVE_KEYS else scrub(v)
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v) for v in value]
    if isinstance(value, str):
        return BEARER_RE.sub("Bearer [REDACTED]", JWT_RE.sub("[JWT]", value))
    return value

def redact_processor(logger, method_name, event_dict):
    return scrub(event_dict)

structlog.configure(
    processors=[
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.format_exc_info,
        redact_processor,                     # last step before rendering
        structlog.processors.JSONRenderer(),
    ],
)
log = structlog.get_logger()

# Stdlib loggers (uvicorn, httpx, sqlalchemy) bypass structlog, so filter them too.
class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = scrub(record.getMessage())
        record.args = None
        return True  # keep the record, just cleaned

handler = logging.StreamHandler(sys.stdout)
handler.addFilter(RedactFilter())  # on the HANDLER, so records from child loggers pass through it
logging.basicConfig(level=logging.INFO, handlers=[handler])

app = FastAPI()

@app.middleware("http")
async def access_log(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    route = request.scope.get("route")
    # Allowlist: only these fields, never headers or bodies.
    log.info(
        "http_request",
        method=request.method,
        route=getattr(route, "path", "unmatched"),  # "/patients/{patient_id}", not the real ID
        status=response.status_code,
        duration_ms=round((time.perf_counter() - start) * 1000, 1),
        request_id=request.headers.get("x-request-id"),
    )
    return response

@app.post("/login")
async def login(form: LoginForm):
    user = authenticate(form.email, form.password)
    if user is None:
        log.warning("login_failed", reason="bad_credentials")  # no email, no password
    ...
```

Three design choices do most of the work. The access log records the *route template*, so patient IDs and search terms in the path never appear. The filter sits on the handler, because Python only runs a logger's own filters for records created on that exact logger, while handler filters see everything. And the failed-login event carries no identifier at all; the [rate limiting page](/web/rate-limiting/) shows how to track attempts with a hashed key instead.

### A separate audit trail

Audit events go to their own table (or stream), not to the debug logger.

```sql
CREATE TABLE app.audit_events (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  actor_id    uuid NOT NULL,
  clinic_id   uuid NOT NULL,
  action      text NOT NULL,          -- 'lab_result.read', 'message.send', 'export.create'
  resource    text NOT NULL,          -- 'LabResult/7f3c...'
  outcome     text NOT NULL,          -- 'allowed' | 'denied'
  source_ip   inet
);
-- The app may only append. No edits, no deletes.
REVOKE ALL ON app.audit_events FROM cliniclite_app;
GRANT INSERT ON app.audit_events TO cliniclite_app;
GRANT USAGE ON SEQUENCE app.audit_events_id_seq TO cliniclite_app;
```

Then ship rows regularly to write-once storage in a separate cloud account (for example S3 Object Lock), so even an attacker with full database access cannot quietly erase their tracks. That separation supports [**non-repudiation**](/start-here/glossary/#non-repudiation): a user cannot credibly deny an action the record shows. For FHIR resources, the equivalent record is an `AuditEvent`, covered in [FHIR security](/healthcare/fhir-security/).

## Common mistakes

- *Logging whole requests "temporarily".* Temporary debug logging is the most common way PHI reaches logs, and it usually ships to production. Log route, status and IDs, never bodies or headers.
- *Logging full URLs.* Query strings carry search terms, tokens in password-reset links, and OAuth codes. Log the route template, or strip the query string.
- *Relying only on a denylist.* A developer adds `patient_note` and it sails straight through. Pair the denylist with allowlisted access logs and code review.
- *Sending exception locals to error trackers.* Tools that capture local variables will capture `form.password`. Turn that off, or configure their scrubbing hooks with the same key list.
- *Mixing audit events into debug logs.* Debug logs get sampled, dropped and expired after two weeks. An investigation six months later finds nothing. Keep audit events in their own durable, append-only store.
- *Forgetting that logs are data.* Logs need [classification](/data/data-classification/), access control and [retention limits](/data/retention-deletion-backups/) like any database. The [**SIEM**](/start-here/glossary/#siem) holds a copy too.

## Try it yourself

1. In a local FastAPI app, add the vulnerable middleware and send `curl -H "Authorization: Bearer eyJhbGciOi.test.sig" -d '{"password":"hunter2"}' localhost:8000/login`. Look at what was printed.
2. Replace it with the structlog setup above and repeat. Confirm no token or password appears.
3. Add `logging.getLogger("httpx").info("GET https://api.example.test/?token=eyJx.y.z")` and check the handler filter masks it.
4. Grep a day of your real staging logs for `eyJ`, `Bearer`, `password`, `@` and ten-digit numbers. Every hit is a finding.
5. Create the `audit_events` table, connect as the app role, and confirm `DELETE FROM app.audit_events` fails.

## Key terms

- [**Debug log**](/start-here/glossary/#debug-log): operational records that help engineers troubleshoot; short-lived and broadly readable.
- [**Audit log**](/start-here/glossary/#audit-log): a durable, tamper-evident record of who did what to which data and when.
- [**Redaction**](/start-here/glossary/#redaction): removing or masking sensitive values before data is stored or shared.
- [**Structured logging**](/start-here/glossary/#structured-logging): writing logs as key-value records instead of free text, so code can process them.
- [**Token**](/start-here/glossary/#token): a value that proves identity or grants access, such as a bearer token.
- [**PHI**](/start-here/glossary/#phi): identifiable health information that must be protected.
- [**Non-repudiation**](/start-here/glossary/#non-repudiation): evidence strong enough that someone cannot deny an action.
- [**SIEM**](/start-here/glossary/#siem): a system that collects and analyses security logs from many sources.

## Go deeper

- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [CWE-532: Insertion of Sensitive Information into Log File](https://cwe.mitre.org/data/definitions/532.html)
- [NIST SP 800-92: Guide to Computer Security Log Management](https://csrc.nist.gov/pubs/sp/800/92/final)
- [HHS: HIPAA Security Rule guidance](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [OWASP Top 10 (2021) A09: Security Logging and Monitoring Failures](https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/)
