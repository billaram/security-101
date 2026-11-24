---
title: Logging, monitoring and alerting
description: What a healthcare app should log for security, how to shape those logs as structured events, and how to turn them into alerts people actually act on.
sidebar:
  order: 1
---

Prevention fails eventually, so you also need a way to notice when it has. This page covers which events ClinicLite should record for security, how to write them so machines can search them, and how to alert on them without drowning your team in noise.

## Why it matters

Imagine a clinic with excellent locks but no visitor book and no cameras. One morning a patient's paper chart is missing. Who took it? When? Was it the only one? Nobody can say, because nothing was written down. The locks failed once, and the clinic has no way to learn how, or how badly.

Software is the same. Attackers who get in usually leave traces: a burst of failed logins, a clinician account suddenly reading thousands of records, an admin role granted at 3 a.m. If your app does not record those moments, you cannot detect the attack, you cannot scope the damage, and you cannot prove to a regulator what happened. For a health app holding [**PHI**](/start-here/glossary/#phi) (protected health information), the [HIPAA Security Rule](/healthcare/hipaa-security-rule/) explicitly expects audit controls that record activity in systems containing that data.

Logging is the visitor book. Monitoring is someone reading it. Alerting is the bell that rings when the book shows something that needs a human right now. You need all three, and the third is where most teams get it wrong.

## How it works

### What to log for security

A [**security event**](/start-here/glossary/#security-event) is a record that something security-relevant happened: who did what, to which thing, from where, and whether it worked. The OWASP Logging Cheat Sheet gives a long list. For ClinicLite, start with these five families:

- *Authentication events.* Every login success and failure, logout, password reset, [**MFA**](/start-here/glossary/#mfa) enrolment or removal, and passkey registration. These are the first signal of [**credential stuffing**](/start-here/glossary/#credential-stuffing).
- *Authorization failures.* Every time a user is refused access (a 403). A patient trying to read another patient's lab result is either a bug or an attack, and both need eyes. See [broken access control](/web/broken-access-control/).
- *Admin and privilege actions.* Role changes, new clinic tenants, API key creation, feature flags, export jobs, and changes to security settings.
- *PHI access.* Who viewed or exported which patient's record. This is your [**audit log**](/start-here/glossary/#audit-log): an append-only history kept for accountability, separate from debug output.
- *Security control signals.* Rate-limit trips, input validation rejections in bulk, webhook signature failures, and LLM requests blocked by your egress filter.

What *not* to log matters as much. Never write passwords, session tokens, full card numbers, or the clinical content itself. Log the patient ID that was accessed, not the diagnosis. The [logging without leaking](/data/logging-without-leaking/) page covers redaction in depth.

### Structured, not prose

A line like `User 42 logged in from somewhere` is fine for a human and useless at scale. [**Structured logging**](/start-here/glossary/#structured-logging) means each event is a set of named fields, usually one JSON object per line. Your log platform can then answer "all failed logins for tenant 7 in the last hour, grouped by source IP" without fragile text searches.

Pick one schema and use it everywhere. Borrowing field names from the Elastic Common Schema (ECS) or OpenTelemetry semantic conventions saves you from inventing your own and makes later [**SIEM**](/start-here/glossary/#siem) work easier.

```text
 FastAPI pods          log shipper            log store / SIEM         humans
+-------------+      +--------------+      +-------------------+     +----------+
| app emits   | ---> | Fluent Bit / | ---> | index, retain,    | --> | on-call  |
| JSON events |      | OTel agent   |      | query, alert rule |     | pager    |
| to stdout   |      | (per node)   |      | (write-once copy) |     | ticket   |
+-------------+      +--------------+      +-------------------+     +----------+
       ^                                            |
       |  never: secrets, tokens, clinical text     +--> dashboards (monitoring)
```

Two properties matter for the store. First, [**integrity**](/start-here/glossary/#integrity): an attacker who gets admin access will try to delete the evidence, so ship logs off the box quickly and keep a copy the app cannot modify. Second, retention: keep security logs long enough to investigate slow attacks (many teams keep 90 days hot and a year or more in cold storage; HIPAA documentation retention is six years, which many teams apply to audit logs too).

### From monitoring to alerting

Monitoring is looking at trends on dashboards. Alerting is a rule that pages a person. Every alert should answer yes to three questions: is it likely real, does it need action now, and does the person receiving it know what to do? If not, it belongs on a dashboard or in a daily report.

The enemy here is [**alert fatigue**](/start-here/glossary/#alert-fatigue): when people get so many low-value alerts that they start ignoring all of them, including the real one. Teams that page on every single failed login learn to mute the channel within a week.

## A worked example

Here is how ClinicLite logs a login and a PHI read in FastAPI.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import logging
from fastapi import FastAPI, Request

log = logging.getLogger("cliniclite")
app = FastAPI()

@app.post("/login")
async def login(request: Request):
    body = await request.json()
    log.info(f"login attempt {body}")          # logs the plaintext password
    user = authenticate(body["email"], body["password"])
    if not user:
        log.info("login failed")               # no who, no where, no tenant
        return {"ok": False}
    log.info(f"user {user.email} got token {user.token}")  # leaks a live token
    return {"ok": True}
```

Three problems: the password and token land in logs that dozens of people and tools can read; the failure line has no user, IP or tenant, so you cannot correlate it; and it is free text, so every query is a regex.

The fix defines one event helper, a middleware that attaches request context, and calls at the security-relevant points.

```python
# FIXED
import json, logging, sys, time, uuid
from contextvars import ContextVar
from datetime import datetime, timezone
from fastapi import FastAPI, Request

request_ctx: ContextVar[dict] = ContextVar("request_ctx", default={})

handler = logging.StreamHandler(sys.stdout)
handler.setFormatter(logging.Formatter("%(message)s"))
sec_log = logging.getLogger("cliniclite.security")
sec_log.addHandler(handler)
sec_log.setLevel(logging.INFO)
sec_log.propagate = False

def security_event(action: str, outcome: str, **fields) -> None:
    """Emit one structured security event. Never pass secrets or clinical text."""
    event = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "event": {"category": "security", "action": action, "outcome": outcome},
        **request_ctx.get(),
        **fields,
    }
    sec_log.info(json.dumps(event, default=str))

app = FastAPI()

@app.middleware("http")
async def security_context(request: Request, call_next):
    ctx = {
        "request_id": request.headers.get("x-request-id", str(uuid.uuid4())),
        "source": {"ip": request.client.host if request.client else None},
        "user_agent": request.headers.get("user-agent", "")[:200],
        "http": {"method": request.method, "path": request.url.path},
    }
    token = request_ctx.set(ctx)
    start = time.monotonic()
    try:
        response = await call_next(request)
        if response.status_code in (401, 403):
            security_event("access_denied", "failure",
                           http_status=response.status_code,
                           duration_ms=round((time.monotonic() - start) * 1000))
        return response
    finally:
        request_ctx.reset(token)

@app.post("/login")
async def login(request: Request):
    body = await request.json()
    user = authenticate(body["email"], body["password"])
    if not user:
        security_event("login", "failure", user={"email_hash": hash_email(body["email"])},
                       reason="bad_credentials")
        return {"ok": False}
    security_event("login", "success",
                   user={"id": user.id, "email_hash": hash_email(body["email"])},
                   tenant={"id": user.clinic_id},
                   mfa=user.mfa_used)
    return {"ok": True}
```

PHI reads get their own event from the data layer, so every route that touches a record is covered:

```python
security_event("phi_read", "success", user={"id": actor.id}, tenant={"id": actor.clinic_id},
               resource={"type": "Observation", "id": obs.id, "patient_id": obs.patient_id})
```

One output line looks like this:

```json
{"@timestamp": "2026-11-20T14:03:11.204Z",
 "event": {"category": "security", "action": "login", "outcome": "failure"},
 "request_id": "6f1c...", "source": {"ip": "203.0.113.24"},
 "http": {"method": "POST", "path": "/login"},
 "user": {"email_hash": "b3a9..."}, "reason": "bad_credentials"}
```

The email is hashed with a keyed [**HMAC**](/start-here/glossary/#hmac) so you can count failures per account without storing addresses in plain text.

### Alert thresholds for ClinicLite

| Signal | Threshold (starting point) | Action |
| --- | --- | --- |
| Failed logins, one account | 10 in 5 min | Ticket; account is rate-limited automatically |
| Failed logins, one IP, many accounts | 50 accounts in 10 min | Page: likely credential stuffing |
| Failures then success, same account | 10 failures then success within 15 min | Page |
| PHI reads by one user | 5x their 30-day daily average | Page during business hours |
| Admin role granted | any | Notify security channel, review next day |
| Audit log pipeline silent | no events for 10 min | Page: you are blind |

Tune these after two weeks of real data. The last row is easy to forget: a sudden silence is often a broken shipper, and sometimes an attacker turning logging off.

## Common mistakes

- *Logging secrets.* Request bodies, headers and ORM debug output often contain passwords, tokens and PHI. Log selected fields, never whole objects.
- *Free-text events.* If two developers write "login failed" and "auth failure", your queries miss half the data. Use one helper and a fixed list of action names.
- *Logs stored only on the pod.* Kubernetes deletes container logs when the pod goes. Ship them off-node within seconds.
- *No tenant or user ID.* An event without an actor cannot be investigated. Always include who, from where, and which tenant.
- *Paging on everything.* Alert fatigue makes the whole system useless. Page only on high-confidence, urgent signals and send the rest to dashboards.
- *Never testing the alert.* An alert rule that has never fired may not work. Trigger each one deliberately in staging.
- *Mixing audit and debug logs.* Debug logs are verbose and short-lived; audit logs are curated and kept for years. Keep them in separate streams with separate access.

## Try it yourself

1. Add the `security_event` helper and middleware to a local FastAPI app (or a toy ClinicLite) and run it with `uvicorn`.
2. Send ten bad logins with `for i in $(seq 10); do curl -s -XPOST localhost:8000/login -H 'content-type: application/json' -d '{"email":"a@b.test","password":"x"}'; done`.
3. Pipe the output into `jq` and answer: how many failures per `email_hash`? Which IP? `uvicorn main:app 2>&1 | jq -c 'select(.event.action=="login")'`
4. Grep the output for the word "password". It should never appear.
5. Write down three alert rules from the table above in plain English, and for each one, who gets it and what they do first.

## Key terms

- [**Security event**](/start-here/glossary/#security-event): a structured record of a security-relevant action and its outcome.
- [**Structured logging**](/start-here/glossary/#structured-logging): writing logs as named fields (usually JSON) instead of prose.
- [**Audit log**](/start-here/glossary/#audit-log): an append-only record of who accessed or changed what, kept for accountability.
- [**Alert fatigue**](/start-here/glossary/#alert-fatigue): when too many low-value alerts cause people to ignore all alerts.
- [**PHI**](/start-here/glossary/#phi): health information that can be tied to a person.
- [**SIEM**](/start-here/glossary/#siem): a system that collects, normalises and correlates logs to detect attacks.
- [**Integrity**](/start-here/glossary/#integrity): assurance that data, including logs, has not been altered.
- [**HMAC**](/start-here/glossary/#hmac): a keyed hash used here to pseudonymise identifiers in logs.
- [**MFA**](/start-here/glossary/#mfa): requiring a second factor beyond a password.
- [**Credential stuffing**](/start-here/glossary/#credential-stuffing): trying leaked username and password pairs at scale.

## Go deeper

- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [OWASP Logging Vocabulary Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html)
- [NIST SP 800-92, Guide to Computer Security Log Management](https://csrc.nist.gov/pubs/sp/800/92/final)
- [HHS: HIPAA Security Rule guidance](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [Kubernetes: logging architecture](https://kubernetes.io/docs/concepts/cluster-administration/logging/)
- [FastAPI: middleware](https://fastapi.tiangolo.com/tutorial/middleware/)

Next, [SIEM and detection engineering](/detection/siem-detection-engineering/) turns these events into detections.
