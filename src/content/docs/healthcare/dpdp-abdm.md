---
title: India's DPDP Act and ABDM basics
description: An overview of India's Digital Personal Data Protection Act 2023, the DPDP Rules 2025, and the Ayushman Bharat Digital Mission for health apps.
sidebar:
  order: 3
---

If ClinicLite serves patients in India, two frameworks matter: the Digital Personal Data Protection Act 2023 for all personal data, and the Ayushman Bharat Digital Mission (ABDM) for connecting to India's national digital health ecosystem. This page gives a high-level map of both, using only official sources.

:::note[Not legal advice]
This is an engineer's overview of India's DPDP Act 2023 and DPDP Rules 2025, and of ABDM, as of late 2025. It is not legal advice. The Rules phase in obligations over time and ABDM specifications evolve, so read the official texts on meity.gov.in and abdm.gov.in and confirm details with Indian counsel.
:::

## Why it matters

Think of the DPDP Act as the rules for a locker room. You may only hold someone's belongings if they asked you to, for a reason they agreed to, and you must hand them back or throw them away when asked. If a locker is broken into, you must tell the building manager and the owner. ABDM is a separate thing: it is like a city-wide courier network that lets a patient send their records from one clinic to another, but only after the patient signs a delivery slip.

For a founder, the practical stakes are simple. The DPDP Act applies to digital personal data processed in India, and to processing outside India when it relates to offering goods or services to people in India. Penalties set in the Act's schedule go up to 250 crore rupees for some failures, such as not taking reasonable security safeguards. And if you want clinics in India to use ClinicLite with ABDM, you must integrate with its consent flow rather than build your own record-sharing.

## How it works

### The DPDP Act 2023 in four roles

The [**DPDP Act**](/start-here/glossary/#dpdp-act) (Digital Personal Data Protection Act, 2023) received assent in August 2023. The DPDP Rules 2025 were notified in November 2025 and bring the Act into force in phases, with many core obligations applying after a transition period. Check the notified Rules for exact dates.

The Act uses its own vocabulary:

- A [**data principal**](/start-here/glossary/#data-principal) is the person the data is about: the patient. For a child (under 18) or a person with a disability who has a lawful guardian, the parent or guardian acts for them.
- A [**data fiduciary**](/start-here/glossary/#data-fiduciary) decides why and how personal data is processed. It carries most of the duties. A clinic using ClinicLite is typically a data fiduciary; ClinicLite may be one too for data it uses for its own purposes.
- A data processor processes data on behalf of a fiduciary. ClinicLite hosting a clinic's records under contract acts as a processor for that data.
- The [**Data Protection Board of India**](/start-here/glossary/#data-protection-board-of-india) is the body that handles complaints, breach reports and penalties.

### Consent and notice

The main lawful basis is [**consent**](/start-here/glossary/#consent). Under the Act, consent must be free, specific, informed, unconditional and unambiguous, given by a clear affirmative action, and limited to the data needed for the stated purpose. It must be preceded by a notice in plain language that says what data is collected and why, and how to withdraw consent and complain. Withdrawing must be as easy as giving consent. The Act also lists certain "legitimate uses" that do not need consent, such as some medical emergencies; read them carefully rather than assuming they cover you.

A [**consent manager**](/start-here/glossary/#consent-manager) is a company registered with the Board that lets a data principal give, manage, review and withdraw consent through one interoperable platform. The Rules set out how consent managers are registered and what they must do.

### Bigger fiduciaries, bigger duties

The government can notify a data fiduciary as a [**significant data fiduciary**](/start-here/glossary/#significant-data-fiduciary) based on factors such as the volume and sensitivity of data and the risk to data principals. A significant data fiduciary must appoint a Data Protection Officer based in India, appoint an independent data auditor, and carry out periodic data protection impact assessments and audits. A large health platform is the kind of organisation that could be notified.

### Security and breach notification

Every data fiduciary must take reasonable security safeguards to prevent a personal data breach, and must make sure its processors do too. The Rules describe baseline measures such as encryption or masking, access control, logging and monitoring, and keeping logs for a set period.

If a breach happens, the fiduciary must notify the Board and each affected data principal. The Rules describe an initial intimation without delay and a more detailed report to the Board within 72 hours of becoming aware (or a longer period the Board allows). This is why your [incident response runbook](/detection/incident-response/) needs an India branch.

### ABDM: the national health data network

The Ayushman Bharat Digital Mission, run by the National Health Authority (NHA), builds shared digital rails for health in India. It does not store everyone's records in one database. Records stay with the facilities that created them and move only when the patient consents.

The key building blocks:

- [**ABHA number**](/start-here/glossary/#abha-number): the Ayushman Bharat Health Account, a 14-digit health ID a person can create, plus a memorable ABHA address. It identifies the patient across the network.
- Registries: the Health Facility Registry and the Healthcare Professionals Registry identify verified clinics and clinicians.
- A [**health information provider (HIP)**](/start-here/glossary/#health-information-provider-hip) holds records and shares them: a clinic, lab or hospital.
- A [**health information user (HIU)**](/start-here/glossary/#health-information-user-hiu) requests records with consent: for example another clinic treating the patient.
- A [**consent artefact**](/start-here/glossary/#consent-artefact): a machine-readable, digitally signed record of a patient's consent, saying who may receive which kinds of records, for what purpose, covering which dates, and until when.
- The Health Data Management Policy published under ABDM sets privacy and security expectations for ecosystem participants. Read the current version on abdm.gov.in.

```text
  Patient (ABHA app)
        |  2. approves request
        v
  +----------------------+  3. consent artefact   +--------------------------+
  | Consent manager      | ---------------------> | HIP: ClinicLite clinic A |
  | (ABDM gateway / CM)  |                        | (holds the lab report)   |
  +----------------------+                        +--------------------------+
        ^                                                    |
        | 1. consent request                                 | 4. encrypted records,
        |    (purpose, HI types, dates)                      |    only what the
  +----------------------+                                   |    artefact allows
  | HIU: clinic B        | <---------------------------------+
  +----------------------+
```

As a HIP, ClinicLite must check that the artefact is valid, unexpired and covers the requested record types and dates, and share nothing beyond it. As a HIU, ClinicLite must use the data only for the stated purpose and stop when consent expires or is revoked.

## A worked example

A common startup shortcut is a single "I agree" checkbox that covers everything.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sql
-- VULNERABLE
-- One boolean, pre-ticked in the signup form, covering care, marketing and AI training.
ALTER TABLE patients ADD COLUMN agreed_to_terms boolean NOT NULL DEFAULT true;
```

That fails nearly every consent condition. It is pre-ticked (not a clear affirmative action), bundled (not specific), unrecorded (which notice did they see?) and cannot be withdrawn per purpose. It also gives you no evidence for the Board.

```sql
-- FIXED
CREATE TABLE consent_records (
  id             bigserial PRIMARY KEY,
  patient_id     bigint      NOT NULL REFERENCES patients(id),
  purpose        text        NOT NULL CHECK (purpose IN
                   ('care_delivery', 'visit_summary_ai', 'product_research', 'marketing')),
  notice_version text        NOT NULL,          -- which notice text the patient saw
  language       text        NOT NULL,          -- notices may be shown in several languages
  given_at       timestamptz NOT NULL DEFAULT now(),
  given_by       bigint      NOT NULL,          -- patient or verified guardian user id
  withdrawn_at   timestamptz,
  UNIQUE (patient_id, purpose, given_at)
);
```

```python
# FIXED
from fastapi import HTTPException
from app.db import pool

async def require_consent(patient_id: int, purpose: str) -> None:
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """SELECT 1 FROM consent_records
               WHERE patient_id = $1 AND purpose = $2 AND withdrawn_at IS NULL
               ORDER BY given_at DESC LIMIT 1""",
            patient_id, purpose,
        )
    if row is None:
        raise HTTPException(status_code=403, detail="consent_required")

# Before generating an LLM visit summary:
#   await require_consent(patient_id, "visit_summary_ai")
```

Each purpose is opt-in, tied to the exact notice shown, and withdrawable on its own. The code checks consent at the point of use, so withdrawing really stops processing. Combine this with [data minimisation](/data/privacy-by-design/) and [retention rules](/data/retention-deletion-backups/) so withdrawn data is also erased when no longer needed.

## Common mistakes

- Assuming HIPAA compliance covers India. The two laws use different concepts and timelines. Map each one separately.
- Bundling consent. Tying care to marketing or AI training consent makes it conditional. Separate purposes, and do not make the service depend on optional ones.
- Ignoring children and guardians. The Act requires verifiable consent from a parent or guardian for children, and the Rules describe how. Your identity model needs proxies (see [patient identity binding](/healthcare/patient-identity-binding/)).
- Forgetting processors. Your cloud, email and LLM vendors process personal data for you. You stay responsible, so contracts and safeguards must flow down.
- Treating ABDM consent as a formality. Sharing records outside the artefact's types, dates or expiry is the exact failure the design is built to prevent. Enforce it in code.
- Relying on blogs for exact obligations. Dates and details in the Rules phase in over time. Use the official texts.

## Try it yourself

1. List every purpose for which ClinicLite processes personal data. For each, write the notice text a patient would see, and whether it needs consent.
2. Create the `consent_records` table in a local Postgres, insert a consent and a withdrawal, and confirm `require_consent` returns 403 after withdrawal.
3. Write a one-page breach playbook branch for India: who decides it is a personal data breach, who drafts the notice to the Board and to patients, and how you meet the 72-hour detailed report.
4. If you plan to integrate with ABDM, register on the official ABDM sandbox from abdm.gov.in and read the HIP integration guide before writing any code.

## Key terms

- [**DPDP Act**](/start-here/glossary/#dpdp-act): India's Digital Personal Data Protection Act, 2023.
- [**Data principal**](/start-here/glossary/#data-principal): the person the personal data is about.
- [**Data fiduciary**](/start-here/glossary/#data-fiduciary): the organisation that decides why and how personal data is processed.
- [**Consent**](/start-here/glossary/#consent): a person's free, specific, informed agreement to a stated use of their data.
- [**Consent manager**](/start-here/glossary/#consent-manager): a registered platform for giving and withdrawing consent.
- [**Significant data fiduciary**](/start-here/glossary/#significant-data-fiduciary): a fiduciary the government notifies for extra duties.
- [**Data Protection Board of India**](/start-here/glossary/#data-protection-board-of-india): the body that receives breach reports and enforces the Act.
- [**ABHA number**](/start-here/glossary/#abha-number): the 14-digit ABDM health account ID.
- [**Health information provider (HIP)**](/start-here/glossary/#health-information-provider-hip): a facility that holds and shares records in ABDM.
- [**Health information user (HIU)**](/start-here/glossary/#health-information-user-hiu): a party that requests records with consent.
- [**Consent artefact**](/start-here/glossary/#consent-artefact): the signed, machine-readable record of an ABDM consent.

## Go deeper

- [Ministry of Electronics and Information Technology (MeitY)](https://www.meity.gov.in/)
- [MeitY: Data protection framework](https://www.meity.gov.in/data-protection-framework)
- [Ayushman Bharat Digital Mission (ABDM)](https://abdm.gov.in/)
- [Data minimisation and privacy by design on this site](/data/privacy-by-design/)
