---
title: A security program for a small startup
description: A first 90 days security plan for a small healthcare startup, in three 30-day phases, with owners, artifacts, a minimal policy set and low-cost tools.
sidebar:
  order: 4
---

You have read about dozens of controls. This page turns them into a plan a five-person team can actually run in its first 90 days, using ClinicLite as the example: who owns what, which documents to write, and which tools are worth the money.

## Why it matters

Picture moving a small clinic into a new building. You would not start by buying an expensive alarm system. You would first find out which doors exist, get the keys back from the builders, lock the medicine cabinet, and then write down who opens up in the morning. Order matters more than budget.

A [**security program**](/start-here/glossary/#security-program) is that idea applied to a company: an owned, repeatable set of activities that keeps [**risk**](/start-here/glossary/#risk) at a level you have chosen on purpose. Without one, security happens in bursts, usually right after a scare or right before a big customer's questionnaire. With one, you can answer "what are you doing about security?" with a list, a calendar and evidence.

Startups often believe a program needs a dedicated security hire. It does not. In the first 90 days it needs one accountable owner (often the CTO), a few hours a week, and the discipline to write things down.

## How it works

A small program has four moving parts:

```text
   +------------+     +-------------+     +-------------+     +-------------+
   | KNOW       | --> | PROTECT     | --> | DETECT AND  | --> | PROVE       |
   | inventory, |     | MFA, least  |     | RESPOND     |     | policies,   |
   | data, risk |     | privilege,  |     | logs, alert |     | evidence,   |
   | register   |     | patching    |     | runbook     |     | reviews     |
   +------------+     +-------------+     +-------------+     +------+------+
         ^                                                           |
         +-------------------- review every quarter -----------------+
```

The first artifact is an [**asset inventory**](/start-here/glossary/#asset-inventory): every system, account and vendor you depend on, with an owner and the data each one touches. The second is a [**risk register**](/start-here/glossary/#risk-register): a short list of the worst things that could happen, how likely they are, and what you are doing about each. Everything else, from MFA to logging, is chosen because a risk register row asked for it.

The plan below follows NIST CSF 2.0's functions loosely (Govern and Identify first, then Protect, then Detect, Respond and Recover) and lines up with CIS Controls v8.1 Implementation Group 1. See [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/) and [CIS Benchmarks](/standards/cis-benchmarks/).

### Days 1-30: know and lock the doors

| Task | Owner | Artifact |
|---|---|---|
| Name a security owner; agree a weekly 30-minute slot | CEO | One line in the team handbook |
| Build the asset inventory: cloud accounts, GitHub, IdP, SaaS, vendors | CTO | `inventory.yaml` in a private repo |
| Classify data: PHI, PII, secrets, public | CTO | Table from [data classification](/data/data-classification/) |
| Enforce SSO and [**MFA**](/start-here/glossary/#mfa) on email, GitHub, cloud and the IdP | CTO | IdP policy screenshot or export |
| Password manager for all staff; no shared logins | CTO | Vendor admin page |
| Lock the cloud root or owner account; remove static admin keys | Platform engineer | Note in inventory |
| Turn on secret scanning and dependency alerts in GitHub | Platform engineer | Repo settings |
| Sign BAAs with vendors that touch PHI | CEO | Signed agreements folder |

### Days 31-60: reduce the blast radius

| Task | Owner | Artifact |
|---|---|---|
| Write a one-page [**threat model**](/start-here/glossary/#threat-model) for ClinicLite with STRIDE | CTO + backend lead | `threat-model.md` |
| Least-privilege review of cloud IAM and database roles | Platform engineer | Before/after role list |
| Add SAST, SCA and image scanning to CI | Platform engineer | CI config |
| Branch protection and required review on `main` | CTO | Ruleset settings |
| Separate prod from dev and staging accounts | Platform engineer | Account diagram |
| Encrypted, tested backups with one restore drill | Platform engineer | Restore drill notes |
| Start the ASVS tracker for authentication and authorization | Backend lead | Tracker from [OWASP ASVS](/standards/owasp-asvs/) |

### Days 61-90: notice, respond, prove

| Task | Owner | Artifact |
|---|---|---|
| Central logs for auth events, PHI access and admin actions; 3-5 alerts | Platform engineer | Alert list |
| [**Incident response**](/start-here/glossary/#incident-response) runbook and one [**tabletop exercise**](/start-here/glossary/#tabletop-exercise) | CTO | Runbook + exercise notes |
| Write the minimal policy set (below) | CTO | Policies folder, approved by CEO |
| First quarterly access review | CTO | Signed review |
| `security.txt` and a disclosure inbox | CTO | Published file |
| Decide on external pentest and SOC 2 timing | CEO + CTO | Decision note |

### A minimal policy set

Policies are short documents that say what the company does, so new hires and auditors can read it. Start with these, one or two pages each, written to match reality:

1. Information security policy: who owns security, how risk is decided.
2. Acceptable use: laptops (disk encryption, screen lock, updates), accounts, no PHI in personal tools.
3. Access control: SSO and MFA everywhere, least privilege, joiner and leaver steps, quarterly review.
4. Data classification and retention: what PHI is, where it may live, how long you keep it.
5. Secure development: code review, CI checks, secrets handling, dependency updates.
6. Incident response: how to report, who leads, when to notify customers and regulators.
7. Vendor management: BAAs, security review before a new vendor touches PHI.
8. Backup and disaster recovery: what is backed up, how often you test restores.

### Budget-conscious tooling

| Need | Free or cheap option |
|---|---|
| Identity and MFA | Your existing Google Workspace or Microsoft 365 IdP; passkeys or security keys for admins |
| Secrets | Cloud secret manager; a team password manager |
| Code scanning | GitHub secret scanning and Dependabot; Semgrep; Trivy for images; gitleaks |
| Cloud posture | Prowler; your cloud's built-in security service |
| Kubernetes | kube-bench; Pod Security Admission; Kyverno |
| Logging | Cloud audit logs plus your existing log platform |
| Compliance automation | Only when SOC 2 is close; spreadsheets work before that |

## A worked example

The inventory is the foundation, so it is worth showing a bad one and a good one. Here is what ClinicLite's first attempt looked like.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE
# inventory.yaml
- name: AWS
- name: GitHub
- name: Video vendor
  login: shared admin@cliniclite.example account, password in Slack
- name: Old staging DB
```

Nothing has an owner, nobody knows which systems hold PHI, a shared login is in chat, and an "old" database probably still has real patient data in it. When someone leaves, there is no way to know what to revoke. Here is the improved version, plus a small check that runs in CI so the inventory cannot quietly decay.

```yaml
# FIXED
# inventory.yaml
- name: aws-prod
  owner: platform-lead
  data: [phi, pii, secrets]
  sso: true
  mfa: true
  baa: true
- name: github
  owner: cto
  data: [secrets]
  sso: true
  mfa: true
  baa: false
- name: video-vendor
  owner: product-lead
  data: [phi]
  sso: true
  mfa: true
  baa: true
# old staging DB: deleted after restore test on day 45; see change ticket
```

```python
# FIXED
# check_inventory.py: fail CI if an inventory entry is incomplete or risky
import sys
import yaml  # pip install pyyaml

REQUIRED = {"name", "owner", "data", "sso", "mfa", "baa"}

def problems(entry: dict) -> list[str]:
    out = [f"missing {k}" for k in REQUIRED - entry.keys()]
    if entry.get("mfa") is not True:
        out.append("MFA not enforced")
    if "phi" in entry.get("data", []) and entry.get("baa") is not True:
        out.append("holds PHI without a BAA")
    return out

with open("inventory.yaml") as f:
    entries = yaml.safe_load(f) or []

failed = False
for e in entries:
    for p in problems(e):
        print(f"{e.get('name', '?')}: {p}")
        failed = True
sys.exit(1 if failed else 0)
```

The script is deliberately small. Its job is to make the inventory a living document, the same way tests keep code honest.

## Common mistakes

- *Buying tools before knowing assets.* A scanner cannot protect an account nobody remembers. Inventory first, tools second.
- *Policies copied from a template.* A downloaded 40-page policy that nobody follows creates audit exceptions and false confidence. Short and true beats long and aspirational.
- *No named owner.* "Everyone owns security" means nobody does. One person is accountable, even if many people do the work.
- *Skipping offboarding.* Departed staff and contractors with live access are a common root cause of incidents. Tie the leaver checklist to the inventory.
- *Never testing backups or the runbook.* Untested restores and untested runbooks fail when needed. Schedule one drill of each per quarter.
- *Waiting for SOC 2 to start.* The audit only measures what you were already doing. Start the 90-day plan now and the audit becomes a formality later.

## Try it yourself

1. Write `inventory.yaml` for your own project with at least five entries and run the check script against it.
2. Write a risk register with your top five risks: one line each, with [**likelihood**](/start-here/glossary/#likelihood), impact and the control that addresses it.
3. Pick one policy from the minimal set and write it in under one page. Ask a teammate to find a sentence that is not true today.
4. Run a 30-minute tabletop: "A laptop with a database dump was stolen from a café." Use the [incident response](/detection/incident-response/) template.

## Key terms

- [**Security program**](/start-here/glossary/#security-program): the owned, repeatable activities that manage a company's security risk.
- [**Asset inventory**](/start-here/glossary/#asset-inventory): a list of every system, account and vendor, with owner and data.
- [**Risk register**](/start-here/glossary/#risk-register): the list of top risks, their ratings and treatments.
- [**Risk**](/start-here/glossary/#risk): how likely a harm is, combined with how bad it would be.
- [**Likelihood**](/start-here/glossary/#likelihood): how probable it is that a threat actually happens.
- [**MFA**](/start-here/glossary/#mfa): login that needs two different kinds of proof.
- [**Threat model**](/start-here/glossary/#threat-model): a structured look at what can go wrong.
- [**Incident response**](/start-here/glossary/#incident-response): the plan for detecting, containing and recovering from incidents.
- [**Tabletop exercise**](/start-here/glossary/#tabletop-exercise): a talk-through rehearsal of an incident.

## Go deeper

- [CIS Controls (Implementation Group 1)](https://www.cisecurity.org/controls)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [NIST Small Business Cybersecurity Corner](https://www.nist.gov/itl/smallbusinesscyber)
- [HHS: HIPAA Security Rule guidance](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)
