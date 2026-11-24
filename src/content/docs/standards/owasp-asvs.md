---
title: OWASP ASVS as a checklist
description: What the OWASP Application Security Verification Standard (ASVS 5.0, 2025) is, how its three levels work, and how to track ClinicLite against it.
sidebar:
  order: 1
---

Most of this site teaches one class of bug at a time. The OWASP ASVS is the opposite: a single list of everything a well-built web application should do, written so you can tick items off. This page explains how the standard is organised, which level fits a healthcare app, and how to turn it into a living checklist for ClinicLite.

## Why it matters

Imagine buying a used car. You could poke around and hope you spot the problems, or you could use the 150-point inspection sheet a good mechanic uses. The sheet does not make you a mechanic, but it stops you forgetting the brakes because you were busy admiring the paint.

Security work without a checklist looks like the first approach. You fix the bug a friend mentioned, add the header a blog post recommended, and never notice that password reset tokens never expire. The [**OWASP**](/start-here/glossary/#owasp) [**ASVS**](/start-here/glossary/#asvs) (Application Security Verification Standard) is the inspection sheet. It lists testable requirements for authentication, sessions, [**access control**](/start-here/glossary/#access-control), cryptography, logging, file handling and more.

For a founder it is useful in three ways. It tells you what "done" looks like for a feature. It gives a [**penetration test**](/start-here/glossary/#penetration-test) firm a shared scope ("test against ASVS Level 2"). And when a hospital's security team sends you a questionnaire, you can answer from a tracked list instead of from memory.

## How it works

### Versions and structure

ASVS 5.0 was released in 2025 and replaced 4.0.3, which had been the stable version since 2021. Version 5.0 reorganised the whole document: chapters were split, merged and renumbered, and many requirements were rewritten. Each requirement has an identifier of the form chapter.section.requirement.

:::caution[Cite chapters, not numbers, unless you checked]
Requirement numbering changed between 4.0.3 and 5.0. For example, authentication was chapter V2 in 4.0.3 and is a later chapter in 5.0. If you quote an exact ID, include the version (for example `v5.0.0-` followed by the number) and check it against the current document. Otherwise, refer to the chapter by name.
:::

In 5.0 the chapters cover, by name: Encoding and Sanitization; Validation and Business Logic; Web Frontend Security; API and Web Service; File Handling; Authentication; Session Management; Authorization; Self-contained Tokens; OAuth and OIDC; Cryptography; Secure Communication; Configuration; Data Protection; Secure Coding and Architecture; Security Logging and Error Handling; and WebRTC. Notice how closely that maps to the levels of this site.

### The three levels

Every requirement is tagged with the lowest level at which it applies. Levels are cumulative: Level 2 includes everything in Level 1, and Level 3 includes everything in Level 2.

| Level | Meant for | Rough idea |
|---|---|---|
| 1 | Any app, and the first step for teams new to ASVS | The critical basics every app needs: injection defences, sound login, safe sessions |
| 2 | Most apps that handle sensitive data | The standard target for business and personal data, including health data |
| 3 | The highest-value systems | Deeper assurance: stronger crypto, more logging, architecture requirements, tighter controls |

How do you choose? Start from what an attacker gains and what a breach would cost, which is the [**risk**](/start-here/glossary/#risk) conversation from [threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/). An internal lunch-ordering tool can stop at Level 1. ClinicLite stores [**PHI**](/start-here/glossary/#phi) (protected health information) for many clinics, so Level 2 is the floor. The most sensitive flows, such as login, clinician authorization and lab results, are good candidates for Level 3.

You do not have to pick one level for the whole product. Many teams target Level 2 overall and add selected Level 3 requirements where the [**threat model**](/start-here/glossary/#threat-model) says the stakes are highest.

### From standard to checklist

```text
 +-------------+     +-------------------+     +------------------+     +-----------+
 | ASVS chapter| --> | pick requirements | --> | tracking sheet   | --> | evidence  |
 | (by level)  |     | for your target   |     | owner + status   |     | test, PR, |
 +-------------+     +-------------------+     +------------------+     | config    |
                                                                         +-----------+
```

Each row of your sheet should answer four questions: which requirement, does it apply, who owns it, and how do we *know* it is met. "How we know" is the part people skip. A good answer is an automated test, a config file in the repo, or a pentest finding that was closed. "Alice said so" is not evidence.

## A worked example

### A tracking table for ClinicLite

Here is a small slice of ClinicLite's tracker. It is grouped by requirement area (chapter name), because exact requirement IDs belong in the full spreadsheet, next to the version they came from.

| Area (ASVS 5.0 chapter) | What we check | Target level | Status | Owner | Evidence |
|---|---|---|---|---|---|
| Authentication | Passwords hashed with Argon2id; MFA for clinicians | 2 | Done | Backend lead | `test_auth_hashing.py`, IdP MFA policy |
| Session Management | Session cookies are `Secure`, `HttpOnly`, `SameSite`; idle timeout | 2 | In progress | Backend lead | Cookie test (below) |
| Authorization | Every object read checks tenant and patient ownership | 3 | Done | Backend lead | `test_bola_*.py`, Postgres RLS policies |
| Self-contained Tokens | JWT `alg`, `iss`, `aud`, `exp` verified; keys rotate | 2 | Done | Platform | `verify_jwt()` unit tests |
| Validation and Business Logic | Pydantic models forbid extra fields | 2 | Done | Backend lead | `model_config` in schemas |
| File Handling | Uploads type-checked, stored outside web root | 2 | Not started | Frontend lead | None yet |
| Data Protection | PHI never sent to logs; LLM prompts de-identified | 3 | In progress | AI lead | Redaction tests |
| Security Logging and Error Handling | Audit log of PHI access; no stack traces to users | 2 | Done | Platform | Log schema, error handler test |

Rows marked "Not started" are not failures. They are the plan. A tracker full of honest gaps is far more useful than one where everything is green.

### Turning a row into a test

Take the Session Management row. The requirement area says session cookies must be protected against theft by scripts and against cross-site sending. Here is what the code looked like before.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI, Response

app = FastAPI()

@app.post("/login")
def login(response: Response):
    session_id = create_session()  # assume this is fine
    # No Secure, no HttpOnly, no SameSite, lives "forever"
    response.set_cookie("session", session_id, max_age=60 * 60 * 24 * 365)
    return {"ok": True}
```

Any [**cross-site scripting (XSS)**](/start-here/glossary/#cross-site-scripting-xss) bug could read this cookie, and it would be sent over plain HTTP if a link ever pointed there. The fix sets the attributes and pins them with a test, so the evidence column has something real in it.

```python
# FIXED
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient

app = FastAPI()

@app.post("/login")
def login(response: Response):
    session_id = create_session()
    response.set_cookie(
        "session",
        session_id,
        max_age=60 * 30,      # 30-minute session, refreshed on activity
        secure=True,          # HTTPS only
        httponly=True,        # invisible to JavaScript
        samesite="lax",       # not sent on most cross-site requests
    )
    return {"ok": True}

def test_session_cookie_flags():
    client = TestClient(app)
    r = client.post("/login")
    cookie = r.headers["set-cookie"].lower()
    assert "secure" in cookie
    assert "httponly" in cookie
    assert "samesite=lax" in cookie
```

The test is the evidence. When someone later "simplifies" the login handler, CI fails and the ASVS row stays honest. The cookie attributes themselves are explained in [browser security](/systems/browser-security/) and [sessions and tokens](/identity/sessions-tokens-jwt/).

## Common mistakes

- *Treating ASVS as a one-off audit.* Teams fill in the sheet once for a customer and never open it again. Re-check it at least every quarter and whenever a major feature ships.
- *Quoting IDs without a version.* "We meet 2.1.1" means different things in 4.0.3 and 5.0. Always write the version, or cite the chapter name.
- *Marking items done without evidence.* A status with no link to a test, config or report is an opinion. Auditors and pentesters will ask for the link.
- *Choosing Level 1 because Level 2 is long.* The level comes from the data you hold, not from your patience. Health data means Level 2 at least.
- *Trying to do every requirement at once.* Start with the chapters that match your biggest risks (for ClinicLite: authentication, authorization, data protection) and expand from there.
- *Confusing ASVS with the OWASP Top 10.* The Top 10 (2021) is an awareness list of common risk categories. ASVS is the detailed, testable standard. You verify against ASVS, not the Top 10.

## Try it yourself

1. Download the current ASVS release from the OWASP project page. Read the introduction on levels before the requirements.
2. Create a spreadsheet with the columns from the table above. Fill in only two chapters: Authentication and Authorization.
3. For your own app (or a local ClinicLite-style toy), mark each Level 1 and Level 2 requirement in those chapters as Done, Partial, Not started or Not applicable.
4. For every "Done", write the evidence. If you cannot point at a test or a config, change the status to Partial.
5. Run OWASP Juice Shop locally (`docker run --rm -p 3000:3000 bkimminich/juice-shop`) and see how many Authentication requirements it fails. It is deliberately vulnerable, so it should fail many.

## Key terms

- [**ASVS**](/start-here/glossary/#asvs): OWASP's testable list of security requirements for web apps, in three levels.
- [**OWASP**](/start-here/glossary/#owasp): the open community behind ASVS, the Top 10 and the Cheat Sheets.
- [**Access control**](/start-here/glossary/#access-control): rules for who may do what to which resource.
- [**Penetration test**](/start-here/glossary/#penetration-test): an authorized, simulated attack to find real weaknesses.
- [**Risk**](/start-here/glossary/#risk): how likely a bad thing is, times how much it hurts.
- [**PHI**](/start-here/glossary/#phi): health information linked to an identifiable person.
- [**Threat model**](/start-here/glossary/#threat-model): a structured look at what can go wrong and what you will do about it.
- [**Cross-site scripting (XSS)**](/start-here/glossary/#cross-site-scripting-xss): injecting script into pages other users view.

## Go deeper

- [OWASP ASVS project page](https://owasp.org/www-project-application-security-verification-standard/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
