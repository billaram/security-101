---
title: Threat actors and attack models
description: Who attacks healthcare apps and why, plus the Lockheed Martin Cyber Kill Chain and MITRE ATT&CK as maps for reasoning about attacks on ClinicLite.
sidebar:
  order: 5
---

Defending well means knowing who is likely to come after you and how attacks usually unfold. This page introduces the common kinds of attackers, then two maps that security teams use to describe an attack step by step.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone else's system without permission is illegal in most countries. We describe attacker behaviour so you can recognise and interrupt it, not to give anyone a playbook.
:::

## Why it matters

A bank and a corner shop both need locks, but they do not face the same criminals. The shop worries about shoplifters and the odd break-in. The bank plans for organised crews who case the building for weeks. Each spends money according to who is realistically coming.

Your app is the same. ClinicLite holds health records, prescriptions and payment details, and serves clinics that cannot afford downtime. That makes it interesting to people who sell stolen records, people who run ransomware, curious or disgruntled insiders, and automated bots that try every password leak on every login page.

Knowing these attackers, and the steps they usually take, lets you put controls where they will actually interrupt an attack instead of where it is easiest to add one. It also gives you a shared language with auditors, insurers and future security hires.

## How it works

### Threat actors and motives

A [**threat actor**](/start-here/glossary/#threat-actor) is a person or group that might attack you. The useful questions are *what do they want* and *what can they do*.

| Actor | Typical motive | Typical capability | What they want from ClinicLite |
| --- | --- | --- | --- |
| Opportunistic bots and script users | Easy money, bragging | Low; automated scanning, leaked password lists | Any exposed admin panel, default password, known unpatched bug |
| Organised cybercriminals | Money | Medium to high; buy access and tools | PHI to sell, [**ransomware**](/start-here/glossary/#ransomware) payouts from clinics that need to stay open |
| Insiders (staff, contractors) | Curiosity, grudges, payment | High access, low effort | A celebrity's records, an ex-partner's address, bulk exports |
| Hacktivists | Publicity for a cause | Low to medium | Defacement, downtime, embarrassing leaks |
| Competitors | Advantage | Low to medium | Customer lists, pricing, scraping |
| Nation-state groups | Intelligence, disruption | Very high | Rarely a small startup directly; sometimes its larger customers or suppliers |

For a young health startup, the realistic top three are bots, criminals and insiders. An [**insider threat**](/start-here/glossary/#insider-threat) deserves special attention in healthcare, because the people with legitimate access are also the ones best placed to misuse it. Nation-states make headlines but are rarely your first problem.

Attackers also increasingly use a [**supply chain attack**](/start-here/glossary/#supply-chain-attack): compromising a library, a vendor or a CI tool you depend on, so they reach you through something you trust.

### The Cyber Kill Chain

Lockheed Martin's Cyber Kill Chain (2011) describes an intrusion as seven stages. The insight behind any [**kill chain**](/start-here/glossary/#kill-chain) is that the attacker must succeed at *every* stage, so the defender can win by breaking *any* one link.

```text
  1 Reconnaissance --> 2 Weaponization --> 3 Delivery --> 4 Exploitation
                                                                 |
                                                                 v
  7 Actions on objectives <-- 6 Command and control <-- 5 Installation
```

1. *Reconnaissance*: learn about the target (staff names, tech stack, exposed hosts).
2. *Weaponization*: prepare the tool, such as a malicious document or a working exploit.
3. *Delivery*: get it to the target, for example via [**phishing**](/start-here/glossary/#phishing) email or a request to an exposed endpoint.
4. *Exploitation*: trigger the weakness.
5. *Installation*: gain a foothold that survives a reboot or password change.
6. *Command and control (C2)*: a channel for the attacker to send instructions.
7. *Actions on objectives*: the actual goal, such as exfiltrating records or encrypting systems.

The model was built for malware-based intrusions and fits web-app attacks loosely. Its lasting value is the "break any link" mindset.

### MITRE ATT&CK

[**MITRE ATT&CK**](/start-here/glossary/#mitre-attck) is a free, public knowledge base of real attacker behaviour. It is organised as a matrix: columns are [**tactics**](/start-here/glossary/#tactic) (the attacker's goal at that step, the "why"), and cells are techniques (how they achieve it). The Enterprise matrix has 14 tactics:

| Tactic | The attacker is trying to... |
| --- | --- |
| Reconnaissance | gather information to plan the attack |
| Resource Development | set up infrastructure, accounts or tools |
| Initial Access | get into your environment |
| Execution | run their code |
| Persistence | keep their foothold |
| Privilege Escalation | gain higher permissions |
| Defense Evasion | avoid being detected |
| Credential Access | steal passwords, keys or tokens |
| Discovery | learn what is in your environment |
| Lateral Movement | move to other systems |
| Collection | gather the data they want |
| Command and Control | talk to compromised systems |
| Exfiltration | get data out |
| Impact | disrupt, destroy or encrypt |

ATT&CK is a map, not a checklist. You use it to ask "for each tactic, would we notice, and what would stop it?", and it gives detection teams a shared vocabulary ([SIEM and detection engineering](/detection/siem-detection-engineering/)).

## A worked example

Here is a structured analysis of one plausible attack on ClinicLite, mapped to both models, followed by a control that breaks it early.

### The scenario

Criminals take a leaked list of email and password pairs from an unrelated breach and replay them against ClinicLite's clinician login. This is [**credential stuffing**](/start-here/glossary/#credential-stuffing). One clinician reused a password. The attacker logs in, browses patients, and exports records.

| Step | Kill Chain stage | ATT&CK tactic | What happens | Control that breaks the link |
| --- | --- | --- | --- | --- |
| 1 | Reconnaissance | Reconnaissance | Finds the clinician login URL and staff emails from the clinic's website | Little to do; assume the login is known |
| 2 | Weaponization | Resource Development | Buys a combo list, rents proxies | Out of your control |
| 3 | Delivery | Initial Access (Valid Accounts) | Thousands of login attempts from many IPs | Rate limits, breached-password checks, bot detection |
| 4 | Exploitation | Credential Access | One reused password works | [**MFA**](/start-here/glossary/#mfa) or passkeys for all clinicians |
| 5 | Installation | Persistence | Adds their own phone as a second MFA device | Alert and re-verify on MFA changes |
| 6 | Command and control | (not applicable to a web session) | Uses the normal web session | Session limits, device binding |
| 7 | Actions on objectives | Collection, Exfiltration | Pages through patient lists, downloads PDFs | Per-user export limits, alerts on unusual volume, [**audit log**](/start-here/glossary/#audit-log) review |

The earliest cheap win is step 3. Here is the login endpoint before and after.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()

class Login(BaseModel):
    email: str
    password: str

@app.post("/auth/login")
def login(body: Login):
    user = find_user(body.email)
    if user is None:
        raise HTTPException(status_code=404, detail="No such user")   # confirms valid emails
    if not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Wrong password")
    return issue_session(user)
```

Unlimited attempts, and different errors that tell the attacker which emails are real.

```python
# FIXED
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, EmailStr
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)
app = FastAPI()
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

class Login(BaseModel):
    email: EmailStr
    password: str

@app.post("/auth/login")
@limiter.limit("5/minute")          # per client IP; add a per-account limit in your auth store too
def login(request: Request, body: Login):
    user = find_user(body.email)
    ok = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if user is None or not ok:
        record_failed_login(body.email, request.client.host if request.client else None)
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if user.mfa_enabled:
        return start_mfa_challenge(user)
    return issue_session(user)
```

A single generic error removes the email oracle. Verifying against a dummy hash keeps response times similar for unknown emails. The rate limit slows the flood, and `record_failed_login` feeds the alerting in [Logging and monitoring](/detection/logging-monitoring/). IP limits alone will not stop a large proxy network, which is why step 4 (MFA) is the real fix; see [Passwords, MFA and passkeys](/identity/passwords-mfa-passkeys/) and [Rate limiting](/web/rate-limiting/).

## Common mistakes

- *Planning only for the movie hacker.* Teams buy advanced tools against nation-states while bots walk in through a reused password. Start with the likely actors.
- *Forgetting insiders.* Most healthcare privacy incidents involve someone with legitimate access looking where they should not. Log and review access to records, not just failed logins.
- *Treating ATT&CK as a checklist to "complete".* Nobody covers every technique. Use it to find your blind spots for the actors you care about.
- *Focusing only on the first stage.* You will not stop every initial access. Make later stages (bulk export, privilege changes) loud and slow too.
- *Using attacker knowledge without permission.* Understanding techniques is legitimate; trying them on systems you do not own is not, however good the intention.

## Try it yourself

1. Pick ClinicLite or your own app and write a second scenario, such as "an insider exports a celebrity's records" or "a malicious npm package steals an API key in CI". Map it to the kill chain and ATT&CK tactics in a table like the one above.
2. For each row, write one control that would break that link and one signal that would detect it.
3. Browse the [ATT&CK Enterprise matrix](https://attack.mitre.org/matrices/enterprise/) and find the "Valid Accounts" technique. Read its mitigations and detections, and compare them with your table.
4. In a local FastAPI app, add the `slowapi` limit above and hit it with a loop: `for i in $(seq 1 10); do curl -s -o /dev/null -w "%{http_code}\n" -X POST localhost:8000/auth/login -H 'content-type: application/json' -d '{"email":"a@example.com","password":"x"}'; done`. Confirm you see 401s, then 429s.

## Key terms

- [**Threat actor**](/start-here/glossary/#threat-actor): a person or group that might attack you.
- [**Insider threat**](/start-here/glossary/#insider-threat): risk from people who already have legitimate access.
- [**Ransomware**](/start-here/glossary/#ransomware): malware that encrypts or steals data and demands payment.
- [**Kill chain**](/start-here/glossary/#kill-chain): a model of an attack as stages that must all succeed.
- [**MITRE ATT&CK**](/start-here/glossary/#mitre-attck): a public catalogue of real attacker tactics and techniques.
- [**Tactic**](/start-here/glossary/#tactic): in ATT&CK, the attacker's goal at a step.
- [**Credential stuffing**](/start-here/glossary/#credential-stuffing): replaying leaked passwords against another site.
- [**Phishing**](/start-here/glossary/#phishing): tricking people into revealing secrets or running malware.
- [**Supply chain attack**](/start-here/glossary/#supply-chain-attack): attacking you through something you depend on.
- [**MFA**](/start-here/glossary/#mfa): requiring a second factor beyond a password.

## Go deeper

- [MITRE ATT&CK](https://attack.mitre.org/): the full knowledge base, with tactics, techniques, mitigations and groups.
- [ATT&CK Enterprise tactics](https://attack.mitre.org/tactics/enterprise/): one page per tactic.
- [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html): layered defenses for the worked scenario.
- [HHS: HIPAA Security Rule guidance](https://www.hhs.gov/hipaa/for-professionals/security/index.html): the US regulator's security resources for healthcare organisations.
- [NIST IR 8374, Ransomware Risk Management](https://csrc.nist.gov/pubs/ir/8374/final): a CSF-based profile for the most damaging criminal model.
