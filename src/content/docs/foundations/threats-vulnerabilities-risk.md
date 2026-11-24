---
title: Threats, vulnerabilities and risk
description: The difference between a threat, a vulnerability, risk and impact, with a 5x5 risk matrix and a worked risk-scoring example for ClinicLite.
sidebar:
  order: 2
---

Security people use "threat", "vulnerability" and "risk" as three different words, and mixing them up leads to bad priorities. This page separates them, gives you a simple risk matrix, and scores three real-feeling ClinicLite risks.

## Why it matters

Think about your house. A burglar in the neighbourhood is a *threat*. A ground-floor window that does not latch is a *vulnerability*. What you could lose (the laptop, the passport) is the *impact*. And the *risk* is your honest estimate of "how likely is it that the burglar uses that window, and how bad would it be?"

You cannot fix everything at once, at home or in software. A founder with a two-person team and a launch next month needs a way to decide: fix the window latch first, or buy the alarm? Risk is that tool. It turns a scary, endless list of "what could go wrong" into a ranked list you can work through.

## How it works

### The four words

- A [**threat**](/start-here/glossary/#threat) is anything that could cause harm: a person (an attacker, a careless employee) or an event (a cloud region outage, a flood). Threats exist whether or not you have weaknesses.
- A [**vulnerability**](/start-here/glossary/#vulnerability) is a weakness that a threat could use: a missing authorization check, an unpatched library, an admin account without MFA.
- An [**exploit**](/start-here/glossary/#exploit) is the actual technique or code that uses a vulnerability.
- [**Impact**](/start-here/glossary/#impact) is how bad the outcome is if it happens: records leaked, patients harmed, fines, downtime, trust lost.

[**Risk**](/start-here/glossary/#risk) combines them. In the simplest form:

```text
   Threat  +  Vulnerability   -->  Likelihood that something bad happens
                                        |
                                        v
                          Risk  =  Likelihood  x  Impact
```

[**Likelihood**](/start-here/glossary/#likelihood) is how probable it is that a threat actually exploits the weakness in a given period. It goes up when the weakness is easy to find, easy to exploit and reachable from the internet; it goes down when exploiting it needs insider access or rare skill.

A vulnerability with no realistic threat is low risk. A scary threat with no matching vulnerability is also low risk. Risk lives where they meet.

### A 5x5 risk matrix

A [**risk matrix**](/start-here/glossary/#risk-matrix) is the most common way small teams score risks. You rate likelihood and impact from 1 to 5, multiply, and read off a band.

| Likelihood \ Impact | 1 Negligible | 2 Minor | 3 Moderate | 4 Major | 5 Severe |
| --- | --- | --- | --- | --- | --- |
| 5 Almost certain | 5 Medium | 10 High | 15 High | 20 Critical | 25 Critical |
| 4 Likely | 4 Low | 8 Medium | 12 High | 16 Critical | 20 Critical |
| 3 Possible | 3 Low | 6 Medium | 9 Medium | 12 High | 15 High |
| 2 Unlikely | 2 Low | 4 Low | 6 Medium | 8 Medium | 10 High |
| 1 Rare | 1 Low | 2 Low | 3 Low | 4 Low | 5 Medium |

Use simple, agreed definitions so two people score the same way. For ClinicLite:

| Score | Likelihood (in the next 12 months) | Impact |
| --- | --- | --- |
| 1 | Rare: needs insider plus rare skill | Negligible: no data exposed, no downtime that users notice |
| 2 | Unlikely: needs valid account plus unusual effort | Minor: one user inconvenienced, quickly fixed |
| 3 | Possible: needs a valid account; technique well known | Moderate: a few patients' non-sensitive data, or hours of downtime |
| 4 | Likely: reachable from the internet, found by common scanners | Major: PHI of many patients, or a full day down |
| 5 | Almost certain: being actively tried against apps like yours | Severe: cross-clinic PHI breach, patient harm, regulator involvement |

Bands tell you what to do: *Critical* means stop and fix now; *High* means fix this sprint or next; *Medium* means schedule it; *Low* means accept and note it.

### Treating a risk

Once scored, every risk gets one of four treatments:

- *Mitigate*: add a control that lowers likelihood or impact (the usual choice).
- *Avoid*: remove the feature or data that creates the risk.
- *Transfer*: shift some of the cost, for example via insurance or a vendor contract. You cannot transfer accountability to patients or regulators.
- *Accept*: consciously live with it, written down, with an owner and a review date.

What remains after mitigation is [**residual risk**](/start-here/glossary/#residual-risk). Writing risks, scores, owners and treatments in one place gives you a [**risk register**](/start-here/glossary/#risk-register), which is the backbone of every security program described in [Building a security program](/standards/startup-security-program/).

## A worked example

ClinicLite's team holds a one-hour session and lists three candidate risks. Here is the scoring, recorded as a small YAML risk register in the repo.

```yaml
# risk-register.yaml (ClinicLite, reviewed quarterly)
- id: R1
  title: Patient reads another patient's lab results by changing an ID
  threat: Logged-in patient (curious or malicious)
  vulnerability: Missing ownership check on GET /lab-results/{id}
  likelihood: 4   # any patient can try; sequential IDs; widely known bug class
  impact: 5       # cross-patient, possibly cross-clinic PHI exposure
  score: 20       # Critical
  treatment: mitigate
  owner: backend-lead
- id: R2
  title: PHI written to application logs and sent to the log vendor
  threat: Anyone with log access; log vendor breach
  vulnerability: Request bodies logged at INFO level in the visit-summary service
  likelihood: 3   # needs log access, but many people and systems have it
  impact: 4       # many patients' PHI, plus a vendor without a contract for PHI
  score: 12       # High
  treatment: mitigate
  owner: platform-lead
- id: R3
  title: Cloud region outage takes video visits offline
  threat: Provider outage (not a person)
  vulnerability: Single-region deployment
  likelihood: 2   # rare, but it happens
  impact: 3       # hours of downtime; visits rescheduled
  score: 6        # Medium
  treatment: accept   # revisit after Series A; documented status page plan
  owner: cto
```

The ranking is now clear: R1 first, then R2, and R3 is consciously accepted. R1 is the classic access-control bug shown on the [security mindset page](/start-here/security-mindset/). Let us fix R2 here, because it is the kind of risk teams forget.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import logging

from fastapi import FastAPI, Request

app = FastAPI()
log = logging.getLogger("visit_summary")

@app.middleware("http")
async def log_requests(request: Request, call_next):
    body = await request.body()
    log.info("request %s %s body=%s", request.method, request.url.path, body.decode())
    return await call_next(request)
```

Every visit transcript sent to the summary endpoint lands in the logs, then in the log vendor, then in every developer's search results.

```python
# FIXED
import logging
import time

from fastapi import FastAPI, Request

app = FastAPI()
log = logging.getLogger("visit_summary")

@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.monotonic()
    response = await call_next(request)
    # Log metadata only: never bodies, query strings or headers that may carry PHI or tokens.
    log.info(
        "request method=%s path=%s status=%s duration_ms=%d",
        request.method,
        request.scope.get("route").path if request.scope.get("route") else "unmatched",
        response.status_code,
        int((time.monotonic() - start) * 1000),
    )
    return response
```

Logging the route template (`/visits/{visit_id}/summary`) instead of the raw path also keeps IDs out of logs. After the fix, the team re-scores R2: likelihood drops to 1 (nothing sensitive to find), impact stays 4, residual score 4, *Low*. The [logging without leaking page](/data/logging-without-leaking/) covers redaction in depth.

## Common mistakes

- *Calling every scanner finding a "risk".* A finding is a vulnerability. Its risk depends on whether it is reachable and what it exposes. Score it before you panic.
- *Scoring impact only as "data leaked".* In healthcare, integrity and availability failures can harm patients directly. A wrong dose is worse than a leaked email address.
- *Precise-looking numbers.* A score of 12 versus 15 is a conversation starter, not a measurement. Use the matrix to rank and discuss, not to pretend to accuracy.
- *Accepting risk silently.* "We know about it" is not acceptance. Write it down with an owner and a date, or it will be forgotten until it hurts.
- *Never re-scoring.* New features, new customers and new attackers change likelihood. Review the register at least quarterly and after big changes.

## Try it yourself

1. Create a `risk-register.yaml` for your own app (or for ClinicLite) with at least five risks. Include one that is not caused by a person, such as an outage or an expired TLS certificate.
2. Score each one with the definitions table above. Ask a teammate to score them independently, then compare where you disagree; those disagreements are the valuable part.
3. Pick the top risk and write the smallest mitigation that reduces likelihood or impact by at least one point. Re-score it.
4. Write a short Python script that loads the YAML, recomputes `likelihood * impact`, and fails if any stored `score` is wrong or any *Critical* item has no owner. Run it in CI.

## Key terms

- [**Threat**](/start-here/glossary/#threat): something or someone that could cause harm.
- [**Vulnerability**](/start-here/glossary/#vulnerability): a weakness a threat could use.
- [**Exploit**](/start-here/glossary/#exploit): a technique or code that uses a vulnerability.
- [**Likelihood**](/start-here/glossary/#likelihood): how probable it is that a risk happens.
- [**Impact**](/start-here/glossary/#impact): how bad it is if it does.
- [**Risk**](/start-here/glossary/#risk): likelihood combined with impact.
- [**Risk matrix**](/start-here/glossary/#risk-matrix): a grid for scoring and banding risks.
- [**Risk register**](/start-here/glossary/#risk-register): the list of risks, scores, owners and treatments.
- [**Residual risk**](/start-here/glossary/#residual-risk): risk remaining after controls are applied.
- [**PHI**](/start-here/glossary/#phi): health information tied to an identifiable person.

## Go deeper

- [NIST SP 800-30 Rev. 1, Guide for Conducting Risk Assessments](https://csrc.nist.gov/pubs/sp/800/30/r1/final): the classic government method.
- [OWASP Risk Rating Methodology](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology): a likelihood x impact approach tuned for applications.
- [HHS: Guidance on Risk Analysis](https://www.hhs.gov/hipaa/for-professionals/security/guidance/guidance-risk-analysis/index.html): what HIPAA expects a risk analysis to cover.
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework): where risk assessment fits in a wider program (CSF 2.0, 2024).
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html): what to log and what never to log.
