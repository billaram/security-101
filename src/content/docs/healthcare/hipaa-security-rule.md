---
title: HIPAA Security Rule basics
description: The US HIPAA Security Rule in plain English - who it applies to, the administrative, physical and technical safeguards, and how ClinicLite maps to them.
sidebar:
  order: 2
---

If ClinicLite serves patients in the United States, the HIPAA Security Rule decides a large part of your security program. This page explains who it applies to, what it actually asks for, and how to map your engineering work onto it.

:::note[Not legal advice]
This page is an engineer's overview of the HIPAA Security Rule (45 CFR Part 164 Subpart C, as of 2025). It is not legal advice. Whether and how HIPAA applies to your company depends on your contracts and facts, so confirm with a healthcare privacy lawyer.
:::

## Why it matters

Think of HIPAA as a building code for health data. A building code does not tell you which bricks to buy. It says "every floor needs two exits" and "wiring must be protected", and then an inspector checks that you thought about it and wrote down your choices. The Security Rule works the same way: it sets outcomes and asks you to justify how you meet them.

[**HIPAA**](/start-here/glossary/#hipaa) is the Health Insurance Portability and Accountability Act of 1996, a US law. Its rules are written by the Department of Health and Human Services (HHS). The Privacy Rule covers who may use and share health data. The Security Rule, the subject of this page, covers how electronic health data must be protected. The Breach Notification Rule covers what to do when it leaks.

For a startup, HIPAA shows up first in sales. A clinic will not sign with ClinicLite until you sign their contract promising to follow the Security Rule. Getting it wrong can mean HHS penalties, but more often it means lost deals and a messy incident.

## How it works

### Who it applies to

HIPAA applies to two kinds of organisations.

A [**covered entity**](/start-here/glossary/#covered-entity) is a healthcare provider that bills electronically, a health plan (insurer), or a healthcare clearinghouse. A clinic that uses ClinicLite is a covered entity.

A [**business associate**](/start-here/glossary/#business-associate) is a company that creates, receives, stores or transmits protected health information on behalf of a covered entity. ClinicLite, hosting a clinic's patient data, is a business associate. So is your cloud provider, and any subcontractor that touches the data, such as a transcription service or an LLM vendor that sees visit notes.

The link between them is a [**business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa): a contract in which the business associate promises to safeguard the data, report breaches, and pass the same duties to its own subcontractors. If ClinicLite sends visit transcripts to an LLM provider, you need a BAA with that provider, or you must not send them [**PHI**](/start-here/glossary/#phi). The [LLM data leakage page](/ai/data-leakage-llm/) covers that boundary.

```text
  +-----------------+   BAA   +-----------------+   BAA   +----------------------+
  | Clinic          | ------> | ClinicLite      | ------> | Cloud host, LLM API, |
  | (covered entity)|         | (business assoc)|         | email vendor ...     |
  +-----------------+         +-----------------+         | (subcontractor BAs)  |
                                                          +----------------------+
  Duties flow down the chain. Breach reports flow back up.
```

The Security Rule protects ePHI: PHI in electronic form. Its core duty is to ensure the [**confidentiality**](/start-here/glossary/#confidentiality), [**integrity**](/start-here/glossary/#integrity) and [**availability**](/start-here/glossary/#availability) of the ePHI you hold.

### Risk analysis comes first

Everything in the rule rests on a [**risk analysis**](/start-here/glossary/#risk-analysis): an accurate and thorough assessment of the risks to the ePHI you handle. You list where ePHI lives and flows, what could go wrong, how likely and how bad each threat is, and what controls you have. Then you manage those risks down to a reasonable level and keep the document current.

In HHS enforcement, a missing or stale risk analysis is one of the most common findings. A [STRIDE threat model](/sdlc/threat-modeling-stride/) of ClinicLite plus a risk register is an excellent start.

### Required vs addressable

Each standard has implementation specifications. Some are *required*: you must do them. Others are [**addressable**](/start-here/glossary/#addressable-implementation-specification). Addressable does not mean optional. It means you assess whether the specification is reasonable and appropriate for you; if yes, you implement it; if not, you document why and implement an equivalent alternative where reasonable. Encryption is addressable under the current rule, yet for a cloud telehealth app it is very hard to justify not doing it.

### The three families of safeguards

The rule groups its standards into three families (sections 164.308, 164.310 and 164.312), plus organisational requirements (164.314) and documentation (164.316).

Administrative safeguards (164.308) are about people and process:

- Security management process: risk analysis (R), risk management (R), sanction policy (R), information system activity review (R).
- Assigned security responsibility: one named security official.
- Workforce security and information access management: who gets access, and how it is approved and removed.
- Security awareness and training, including password management and malware protection.
- Security incident procedures: identify, respond to, and document incidents. See [incident response](/detection/incident-response/).
- Contingency plan: data backup plan (R), disaster recovery plan (R), emergency mode operation (R), testing and criticality analysis (addressable).
- Evaluation: periodic review that your controls still work.
- Business associate contracts.

Physical safeguards (164.310) are about places and devices: facility access controls, workstation use and security, and device and media controls such as disposal and re-use of drives. In the cloud, your provider handles the data centre under the [**shared responsibility model**](/start-here/glossary/#shared-responsibility-model), but your team's laptops are still yours.

Technical safeguards (164.312) are the ones engineers build:

- Access control: unique user identification (R), emergency access procedure (R), automatic logoff (A), encryption and decryption (A).
- Audit controls (R): record and examine activity in systems containing ePHI.
- Integrity (A for the specific mechanism): protect ePHI from improper change or destruction.
- Person or entity authentication (R): verify that whoever seeks access is who they claim.
- Transmission security: integrity controls (A) and encryption (A) for data in transit.

(R = required, A = addressable.)

### The 2025 proposed update

On 6 January 2025, HHS published a Notice of Proposed Rulemaking to update the Security Rule. Among other changes, it proposed removing the required/addressable distinction, and explicitly expecting encryption of ePHI at rest and in transit, [**MFA**](/start-here/glossary/#mfa), a technology asset inventory and network map, and regular vulnerability scanning and penetration testing. At the time of writing this is a *proposal*, not the law. Check HHS for its current status before relying on it. The good news is that building to the proposal now is simply good security.

## A worked example

Two technical safeguards that engineers often miss are audit controls and automatic logoff. Here is a ClinicLite endpoint that returns a patient's chart.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI, Depends
from app.auth import current_user          # decodes a JWT with a 30-day expiry
from app.db import fetch_chart

app = FastAPI()

@app.get("/patients/{patient_id}/chart")
async def get_chart(patient_id: int, user=Depends(current_user)):
    # No check that this clinician belongs to the patient's clinic,
    # no record of the access, and the session lives for a month.
    return await fetch_chart(patient_id)
```

Any logged-in user can read any chart (an [**IDOR**](/start-here/glossary/#idor)), nothing is recorded, and a laptop left open in a clinic stays logged in for weeks. That fails access control, audit controls and automatic logoff at once.

```python
# FIXED
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, Request
from app.auth import current_user          # short-lived access token (15 min) + idle timeout
from app.db import fetch_chart, clinician_can_access, write_audit

app = FastAPI()

@app.get("/patients/{patient_id}/chart")
async def get_chart(patient_id: int, request: Request, user=Depends(current_user)):
    allowed = await clinician_can_access(user.id, user.clinic_id, patient_id)
    await write_audit(
        at=datetime.now(timezone.utc),
        actor_id=user.id,
        clinic_id=user.clinic_id,
        action="chart.read",
        patient_id=patient_id,
        outcome="allowed" if allowed else "denied",
        source_ip=request.client.host if request.client else None,
    )
    if not allowed:
        raise HTTPException(status_code=404)   # do not reveal the patient exists
    return await fetch_chart(patient_id)
```

The audit row is written for both allowed and denied attempts, because a burst of denials is itself a signal. Short-lived tokens plus an idle timeout in the Next.js frontend give you automatic logoff. See [authorization models](/identity/authorization-models/) for `clinician_can_access`, and [logging without leaking](/data/logging-without-leaking/) for keeping PHI out of debug logs.

## Mapping ClinicLite to the safeguards

Auditors and clinic security questionnaires love a table like this. Keep yours in the repo and update it when controls change.

| ClinicLite control | Safeguard | Section |
| --- | --- | --- |
| Threat model and risk register, reviewed quarterly | Risk analysis and risk management | 164.308(a)(1) |
| Named security lead in the org chart | Assigned security responsibility | 164.308(a)(2) |
| Joiner/mover/leaver checklist, SSO deprovisioning | Workforce security, access management | 164.308(a)(3)-(4) |
| Phishing and secure-coding training at onboarding | Security awareness and training | 164.308(a)(5) |
| Incident runbook and on-call rota | Security incident procedures | 164.308(a)(6) |
| Encrypted, immutable backups with restore drills | Contingency plan | 164.308(a)(7) |
| Annual external pentest and control review | Evaluation | 164.308(a)(8) |
| BAAs with cloud, email, LLM vendors | Business associate contracts | 164.308(b), 164.314 |
| Managed, encrypted laptops with screen lock | Workstation and device controls | 164.310(b)-(d) |
| Unique accounts, no shared logins, break-glass role | Access control | 164.312(a) |
| `audit_log` table and FHIR AuditEvent | Audit controls | 164.312(b) |
| Signed lab result payloads, no UPDATE grants on results | Integrity | 164.312(c) |
| IdP login with MFA or passkeys | Person or entity authentication | 164.312(d) |
| TLS 1.2+ everywhere, including inside the cluster | Transmission security | 164.312(e) |
| Written policies in the repo, kept six years | Policies and documentation | 164.316 |

## Common mistakes

- Thinking "HIPAA compliant" is a certificate. There is no official HIPAA certification. Vendors that sell one are selling an assessment. What matters is your risk analysis, safeguards and documentation.
- Treating addressable as optional. Skipping an addressable specification without a written rationale and alternative is a finding.
- Forgetting subcontractor BAAs. Error trackers, email services, analytics tools and LLM APIs can all receive PHI by accident. Either sign a BAA or make sure PHI never reaches them.
- A one-time risk analysis. The rule expects it to be kept current. A new feature like an LLM visit summary changes your risks.
- Audit logs that are written but never reviewed. The standard is "record and examine". Schedule the examining.
- Confusing [**compliance**](/start-here/glossary/#compliance) with security. You can tick every box and still be breached. Use HIPAA as a floor, not a ceiling (see [security vs compliance vs privacy](/foundations/security-compliance-privacy/)).

## Try it yourself

1. Draw ClinicLite's ePHI data flow: every place ePHI is stored, processed or transmitted, including logs, backups, email and third-party APIs. Mark each vendor with "BAA: yes/no".
2. Copy the mapping table above and fill in your own app's controls. Every empty cell is a gap to add to your risk register.
3. Run the fixed FastAPI endpoint locally. Request a chart you are allowed to see and one you are not, then query the audit table and confirm both attempts are recorded with the right outcome.
4. Optional: download the free HHS Security Risk Assessment Tool and walk through it for a toy version of your app.

## Key terms

- [**HIPAA**](/start-here/glossary/#hipaa): US health privacy and security law (1996) with rules written by HHS.
- [**Covered entity**](/start-here/glossary/#covered-entity): a provider, health plan or clearinghouse that HIPAA applies to directly.
- [**Business associate**](/start-here/glossary/#business-associate): a vendor that handles PHI on behalf of a covered entity.
- [**Business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa): the contract binding a business associate to HIPAA duties.
- [**PHI**](/start-here/glossary/#phi): health information that identifies a person.
- [**Risk analysis**](/start-here/glossary/#risk-analysis): the documented assessment of risks to ePHI that the rule is built on.
- [**Addressable implementation specification**](/start-here/glossary/#addressable-implementation-specification): a HIPAA item you must assess, then implement or justify an alternative.
- [**Integrity**](/start-here/glossary/#integrity): data is not changed or destroyed improperly.
- [**MFA**](/start-here/glossary/#mfa): login requiring two or more independent factors.
- [**IDOR**](/start-here/glossary/#idor): accessing another user's record by changing an ID.
- [**Shared responsibility model**](/start-here/glossary/#shared-responsibility-model): which security duties the cloud provider owns and which you own.
- [**Compliance**](/start-here/glossary/#compliance): meeting the requirements of a law, standard or contract.

## Go deeper

- [HHS: The HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [HHS: Guidance on risk analysis](https://www.hhs.gov/hipaa/for-professionals/security/guidance/guidance-risk-analysis/index.html)
- [HHS: Sample business associate agreement provisions](https://www.hhs.gov/hipaa/for-professionals/covered-entities/sample-business-associate-agreement-provisions/index.html)
- [NIST SP 800-66 Rev. 2 (2024): Implementing the HIPAA Security Rule](https://csrc.nist.gov/pubs/sp/800/66/r2/final)
- [HHS: Breach Notification Rule](https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html)
