---
title: SIEM and detection engineering basics
description: How a SIEM turns raw logs into alerts, and how to write, test and maintain detections as code, using a Sigma rule for brute force followed by a successful login.
sidebar:
  order: 2
---

Good logs are raw material. This page explains what a SIEM does with them, and how to write detections the way you write software: in version control, with tests, mapped to known attacker behaviour.

:::caution[Only test what you own]
The exercises on this page generate fake attack traffic. Run them only against your own local app or a lab you are authorized to use. Hammering someone else's login page is illegal in most countries.
:::

## Why it matters

Picture a hospital with a hundred security cameras, each recording to its own little box, and nobody watching. After an incident, someone pulls footage from each box by hand. That is what logs scattered across pods, Postgres, the FHIR server and your cloud account feel like during an attack.

Now picture a control room: every camera feeds one wall, timestamps line up, and a guard has a list of "if you see X, then Y, do Z". That control room is a [**SIEM**](/start-here/glossary/#siem) (security information and event management system). The list of rules is your set of detections, and writing good ones is [**detection engineering**](/start-here/glossary/#detection-engineering).

For a small team like ClinicLite's, the SIEM might be a managed product (Microsoft Sentinel, Google Security Operations, Elastic Security, Splunk, Datadog Cloud SIEM) or even a log platform with alert rules. The ideas on this page apply to all of them.

## How it works

### Collect, normalise, correlate

A SIEM does three jobs.

*Collect.* It ingests logs from every source: your FastAPI [security events](/detection/logging-monitoring/), Postgres audit logs, Kubernetes audit logs, cloud control-plane logs (AWS CloudTrail, GCP Cloud Audit Logs), your identity provider and your WAF.

*Normalise.* Every source names things differently. FastAPI says `source.ip`, CloudTrail says `sourceIPAddress`, nginx puts it first on the line. [**Log normalisation**](/start-here/glossary/#log-normalisation) maps them all onto one schema so a single query covers everything. If you designed your app events with standard field names, this step is nearly free for them.

*Correlate.* A [**correlation rule**](/start-here/glossary/#correlation-rule) links several events that are boring alone but alarming together: ten failed logins, then a success, then a bulk export, all for the same account within twenty minutes.

```text
 sources                 normalise              correlate              respond
+-----------+
| FastAPI   |--+
+-----------+  |      +----------------+      +------------------+    +-----------+
| Postgres  |--+----> | one schema:    | ---> | rules over time  | -> | alert,    |
+-----------+  |      | user.id,       |      | windows, grouped |    | ticket,   |
| K8s audit |--+      | source.ip,     |      | by user / IP     |    | runbook   |
+-----------+  |      | event.action   |      +------------------+    +-----------+
| CloudTrail|--+      +----------------+               |
+-----------+                                  false positive? tune rule
```

### Sigma: one rule format for many SIEMs

[**Sigma**](/start-here/glossary/#sigma-rule) is an open, YAML-based format for writing detections once and converting them into the query language of your SIEM (Splunk SPL, Elastic queries, Sentinel KQL and others) with the `sigma-cli` tool. A Sigma rule says which log source it applies to, what fields to match, and how serious a hit is. Sigma 2.0 added *correlation rules*, which count or sequence the matches of other rules.

### Detection as code

[**Detection as code**](/start-here/glossary/#detection-as-code) means treating detections like application code: stored in git, reviewed in pull requests, tested in CI against sample events, and deployed automatically. It fixes the classic problem of rules edited by hand in a web console, which nobody can review, roll back or explain six months later.

### False positives and false negatives

A [**false positive**](/start-here/glossary/#false-positive) is an alert on harmless activity, such as a clinician who forgot their password after a holiday. A false negative is an attack the rule missed. You cannot drive both to zero. Tighten a rule and you miss attacks; loosen it and you get [**alert fatigue**](/start-here/glossary/#alert-fatigue). The craft is in finding thresholds and context (known office IPs, the user's normal hours) that keep the signal high.

### Mapping to ATT&CK

[**MITRE ATT&CK**](/start-here/glossary/#mitre-attck) is a public catalogue of attacker techniques, each with an ID. Tagging every detection with the techniques it covers lets you see coverage as a map: which behaviours you would catch, and which you are blind to. (See [threat actors](/foundations/threat-actors/) for the bigger picture.)

| ClinicLite detection | ATT&CK technique |
| --- | --- |
| Many failures then success | T1110 Brute Force (incl. .003 Password Spraying, .004 Credential Stuffing) |
| Login from new country plus MFA reset | T1078 Valid Accounts, T1556 Modify Authentication Process |
| Admin role granted outside change window | T1098 Account Manipulation |
| Bulk PHI reads by one user | T1213 Data from Information Repositories |
| Cloud audit logging disabled | T1562.008 Disable or Modify Cloud Logs |

## A worked example

Goal: alert when one ClinicLite account sees many failed logins and then a successful one. That pattern suggests a guessed or stuffed password that worked.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE
title: Login failed
status: stable
logsource:
  product: cliniclite
detection:
  keywords:
    - "login failed"
  condition: keywords
level: critical
```

This rule is weak in three ways. It matches free text, so it breaks the day someone rewords the log message. It fires on every single failure, so on-call gets hundreds of "critical" pages a day and stops reading them. And it never looks at what happened *next*, which is the part that matters.

```yaml
# FIXED
title: ClinicLite login failure
id: 0b6f3c3e-8f0a-4d5e-9a51-2a4f7c1d9e10
name: cliniclite_login_failure
status: experimental
logsource:
  product: cliniclite
  service: auth
detection:
  selection:
    event.action: login
    event.outcome: failure
  condition: selection
level: informational
---
title: ClinicLite login success
id: 7d2e9a14-3b6c-4f8e-b0d2-5c1a9e7f3b42
name: cliniclite_login_success
status: experimental
logsource:
  product: cliniclite
  service: auth
detection:
  selection:
    event.action: login
    event.outcome: success
  condition: selection
level: informational
---
title: Burst of failed logins for one account
id: 4a8c1f62-9e3d-4b7a-8c05-6f2d1e9b7a33
name: cliniclite_failed_login_burst
status: experimental
correlation:
  type: event_count
  rules:
    - cliniclite_login_failure
  group-by:
    - user.email_hash
  timespan: 15m
  condition:
    gte: 10
level: medium
---
title: Many failed logins followed by success
id: e5b7d3a9-1c4f-4e2b-9d68-3a7f0c2e8b51
status: experimental
description: Ten or more failures then a success for the same account within 15 minutes.
correlation:
  type: temporal_ordered
  rules:
    - cliniclite_failed_login_burst
    - cliniclite_login_success
  group-by:
    - user.email_hash
  timespan: 15m
falsepositives:
  - A clinician who forgot their password and then remembered it
level: high
tags:
  - attack.credential-access
  - attack.t1110
  - attack.t1110.004
```

The first two rules match single events on structured fields. The third counts failures per account. The fourth fires only when the burst is followed by a success for the same `user.email_hash`, which both ClinicLite login events carry. Convert it with `sigma convert -t <your-backend>` after installing the backend plugin for your SIEM.

### Testing the detection

Detections deserve unit tests. Keep sample events in your repo, positive cases that must fire and negative ones that must not. Here is a portable Python version of the same logic, tested with pytest, which you can run in CI alongside `sigma check`:

```python
# detections/test_bruteforce.py
from datetime import datetime, timedelta

def fires(events, threshold=10, window=timedelta(minutes=15)) -> set[str]:
    """Return accounts with >= threshold failures followed by a success in the window."""
    hits, failures = set(), {}
    for e in sorted(events, key=lambda e: e["ts"]):
        if e["action"] != "login":
            continue
        acct = e["email_hash"]
        recent = [t for t in failures.get(acct, []) if e["ts"] - t <= window]
        if e["outcome"] == "failure":
            failures[acct] = recent + [e["ts"]]
        elif e["outcome"] == "success" and len(recent) >= threshold:
            hits.add(acct)
    return hits

T0 = datetime(2026, 11, 20, 14, 0)

def ev(acct, outcome, minute):
    return {"action": "login", "outcome": outcome, "email_hash": acct,
            "ts": T0 + timedelta(minutes=minute, seconds=30 if outcome == "success" else 0)}

def test_burst_then_success_fires():
    events = [ev("a1", "failure", i) for i in range(10)] + [ev("a1", "success", 10)]
    assert fires(events) == {"a1"}

def test_forgetful_user_does_not_fire():
    events = [ev("a2", "failure", 0), ev("a2", "failure", 1), ev("a2", "success", 2)]
    assert fires(events) == set()

def test_failures_outside_window_do_not_fire():
    events = [ev("a3", "failure", i * 5) for i in range(10)] + [ev("a3", "success", 50)]
    assert fires(events) == set()
```

The second test encodes a known false positive as a permanent guarantee. Whenever someone tunes the threshold, CI tells them whether they broke it. Wire this into the same pipeline described in [security testing in CI](/sdlc/security-in-ci/).

### Tuning after launch

Track each rule's alert volume and the share that turned out to be real. A rule that fired 40 times last month with zero true positives needs a higher threshold, an allow-list (such as the clinic's office IP range), or demotion from page to ticket. Write the reason for each change in the pull request so the history explains itself.

## Common mistakes

- *Matching on message text.* Strings change with every refactor. Match on structured fields like `event.action` and `event.outcome`.
- *Everything is "critical".* If every rule pages, none of them do. Reserve high severity for patterns that need a human within minutes.
- *No owner for each rule.* Detections rot when nobody is responsible. Every rule should name an owner and a runbook link.
- *Untested rules.* A rule that silently matches nothing gives false comfort. Keep positive and negative test events for every rule.
- *Ignoring the cloud control plane.* Attackers with stolen cloud keys never touch your app. Ingest CloudTrail or Cloud Audit Logs and the Kubernetes audit log, not just application logs.
- *Clock skew and missing time zones.* Correlation across sources needs UTC timestamps everywhere, or sequences come out in the wrong order.
- *Collecting everything, detecting nothing.* SIEM pricing is often by volume. Ingest what your detections and investigations need, and archive the rest cheaply.

## Try it yourself

1. Install the tooling: `pip install sigma-cli pytest`.
2. Save the fixed rule set as `rules/bruteforce.yml` and run `sigma check rules/` to validate it.
3. Save the Python test file and run `pytest detections/`. Add a fourth test of your own: two different accounts, each with five failures, should not fire.
4. Using the [logging](/detection/logging-monitoring/) setup on your own local app, generate twelve failed logins and one success, collect the JSON lines with `jq`, and feed them to `fires()`.
5. Browse the ATT&CK Credential Access tactic and pick one technique ClinicLite has no detection for. Write a one-paragraph detection idea for it.

## Key terms

- [**SIEM**](/start-here/glossary/#siem): central system that collects, normalises and correlates security logs.
- [**Detection engineering**](/start-here/glossary/#detection-engineering): the practice of designing, testing and maintaining detection rules.
- [**Log normalisation**](/start-here/glossary/#log-normalisation): mapping different log formats onto one shared schema.
- [**Correlation rule**](/start-here/glossary/#correlation-rule): a detection that links multiple events over time.
- [**Sigma rule**](/start-here/glossary/#sigma-rule): a vendor-neutral YAML detection that converts to many SIEM query languages.
- [**Detection as code**](/start-here/glossary/#detection-as-code): managing detections in git with review, tests and automated deploys.
- [**False positive**](/start-here/glossary/#false-positive): an alert on activity that turned out to be harmless.
- [**Alert fatigue**](/start-here/glossary/#alert-fatigue): ignoring alerts because there are too many low-value ones.
- [**MITRE ATT&CK**](/start-here/glossary/#mitre-attck): a public catalogue of attacker tactics and techniques.

## Go deeper

- [MITRE ATT&CK](https://attack.mitre.org/)
- [ATT&CK T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [NIST SP 800-92, Guide to Computer Security Log Management](https://csrc.nist.gov/pubs/sp/800/92/final)
- [Microsoft Sentinel documentation](https://learn.microsoft.com/en-us/azure/sentinel/)
- [AWS CloudTrail User Guide](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html)

When a detection fires for real, you move to [incident response](/detection/incident-response/). For how attackers and defenders practise against these rules together, see [red, blue and purple teams](/offensive/red-blue-purple/).
