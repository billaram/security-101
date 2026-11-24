---
title: Privacy by design and data minimisation
description: Cavoukian's seven principles in brief, data minimisation, purpose limitation and pseudonymisation, and a before-and-after review of a ClinicLite analytics feature.
sidebar:
  order: 6
---

Most privacy problems are decided in the first design meeting, long before anyone writes a line of security code. This page gives you a small set of ideas, and a habit of reviewing every feature for "do we need this data at all?", that prevent whole classes of leaks.

## Why it matters

Imagine a front desk that photocopies every patient's ID card, insurance card and driving licence "because we might need it". Each copy has to be stored, locked, tracked and eventually shredded, and each one is something a thief can take. A desk that only writes down the name and appointment time has almost nothing to lose.

[**Privacy**](/start-here/glossary/#privacy) is about people keeping control over information about themselves, and it overlaps with security without being the same thing (see [security vs compliance vs privacy](/foundations/security-compliance-privacy/)). For ClinicLite, the cheapest privacy control is not encryption or access control. It is not collecting, copying or keeping data you do not need. Every column you skip is a column you never have to encrypt, redact from logs, delete on request, or explain to an auditor.

## How it works

### Cavoukian's seven principles

[**Privacy by design**](/start-here/glossary/#privacy-by-design) is a framework written by Ann Cavoukian, then Information and Privacy Commissioner of Ontario, in the 2000s. Its idea, now built into laws such as the EU GDPR, is that privacy should be a property of the system from the start, not a patch. The seven principles, in plain words:

1. *Proactive, not reactive.* Anticipate privacy harms in design reviews and [**threat models**](/start-here/glossary/#threat-model) rather than responding after a complaint.
2. *Privacy as the default.* A user who changes no settings gets the most private option. Sharing is opt-in.
3. *Privacy embedded into design.* It is part of the architecture, not a bolt-on module or a policy document.
4. *Full functionality: positive-sum, not zero-sum.* Look for designs that deliver the feature *and* privacy, instead of treating them as a trade.
5. *End-to-end security across the lifecycle.* Data is protected from collection to [deletion](/data/retention-deletion-backups/).
6. *Visibility and transparency.* Users and auditors can see what you collect and why, and verify it.
7. *Respect for user privacy.* Keep the individual's interests central: clear notices, sensible defaults, easy controls.

Principles are easy to agree with and hard to apply. The next three ideas turn them into engineering decisions.

### Data minimisation

[**Data minimisation**](/start-here/glossary/#data-minimisation) means collecting, storing and sharing only the data needed for a stated purpose, at the lowest precision that works. "Lowest precision" is the part people miss: an age band instead of a birth date, a city instead of a street address, a week instead of an exact timestamp.

Minimisation applies at every hop, not just the signup form. What goes into the analytics event? The SMS text? The LLM prompt (see [data leakage to LLM providers](/ai/data-leakage-llm/))? The support ticket?

### Purpose limitation

[**Purpose limitation**](/start-here/glossary/#purpose-limitation) means data collected for one purpose is not quietly reused for another. ClinicLite collects a patient's phone number to send appointment reminders. Using it for marketing, or sharing it with a pharmacy partner, is a new purpose that needs its own legal basis (often fresh consent). India's [**DPDP Act**](/start-here/glossary/#dpdp-act) 2023 builds its consent model around specified purposes, and HIPAA's "minimum necessary" standard expresses a similar idea for [**PHI**](/start-here/glossary/#phi).

In code, purpose limitation looks like separate tables, separate roles and separate API scopes per purpose, so reusing data requires a visible change rather than one extra `JOIN`.

### Pseudonymisation

[**Pseudonymisation**](/start-here/glossary/#pseudonymisation) replaces direct identifiers (name, email, MRN) with a consistent stand-in, such as a random ID or a keyed hash, and keeps the means of re-linking separately. Analysts can still count "how many visits did patient X have?" without knowing who X is.

Crucially, pseudonymised data is *still personal data*. Anyone with the key, or enough other columns, can re-identify people. It is a risk reduction, not [**de-identification**](/start-here/glossary/#de-identification); HIPAA de-identification has its own strict tests (see [data classification](/data/data-classification/)).

```text
   Identifiable                 Pseudonymised                      Aggregated
 +-----------------+   HMAC   +--------------------+   GROUP BY  +-------------------+
 | email           | -------> | pkey  9c1e4a...    | ----------> | specialty  week   |
 | name, DOB       |   + key  | age_band  30-39    |             | no_show_rate      |
 | street address  |   held   | region    "KA"     |             | (only if count    |
 | exact timestamp |   apart  | week      2026-W14 |             |  >= 20 patients)  |
 +-----------------+          +--------------------+             +-------------------+
  most risk                    still personal data                lowest risk
```

## A worked example

### The feature: a no-show dashboard

Clinic admins ask for a dashboard showing which appointment slots and specialties have the most no-shows, so they can adjust reminders. An engineer builds a nightly job that copies appointment data into an analytics schema read by a BI tool.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sql
-- VULNERABLE
CREATE TABLE analytics.appointment_facts AS
SELECT
  a.id                AS appointment_id,
  p.full_name,
  p.email,
  p.phone,
  p.date_of_birth,
  p.street_address,
  p.postal_code,
  a.reason,            -- free text: "follow-up for depression meds"
  a.starts_at,         -- exact timestamp
  c.specialty,
  a.status = 'no_show' AS no_show
FROM app.appointments a
JOIN app.patients p ON p.id = a.patient_id
JOIN app.clinicians c ON c.id = a.clinician_id;
```

Run the review questions on each column: *What decision does this column support? Could a less precise version support it equally well?* Name, email, phone, address and reason support no dashboard decision. Exact birth date and timestamp are far more precise than needed. The result is a second, less protected copy of Restricted PHI, readable by everyone with BI access.

The engineer also needs a stable patient key to count repeat no-shows, and reaches for a plain hash.

```python
# VULNERABLE
import hashlib

def patient_key(email: str) -> str:
    # Anyone with a list of emails can hash them and match. This is not anonymous.
    return hashlib.sha256(email.lower().encode()).hexdigest()
```

A [**hash function**](/start-here/glossary/#hash-function) with no secret is a lookup table waiting to happen: emails and phone numbers are guessable, so the "anonymous" key reverses in minutes.

### The minimised version

```sql
-- FIXED
CREATE TABLE analytics.appointment_facts (
  patient_pkey  text    NOT NULL,   -- HMAC of patient_id with a key the BI tool never sees
  clinic_id     uuid    NOT NULL,
  specialty     text    NOT NULL,
  age_band      text    NOT NULL,   -- '0-17', '18-29', ... '90+'
  slot_week     date    NOT NULL,   -- Monday of the ISO week
  slot_daypart  text    NOT NULL,   -- 'morning' | 'afternoon' | 'evening'
  reminder_sent boolean NOT NULL,
  no_show       boolean NOT NULL
);

-- Dashboards read only an aggregate view that suppresses small groups.
CREATE VIEW analytics.no_show_rates WITH (security_invoker = true) AS
SELECT clinic_id, specialty, slot_week, slot_daypart,
       count(*) AS appointments,
       avg(no_show::int)::numeric(4,3) AS no_show_rate
FROM analytics.appointment_facts
GROUP BY clinic_id, specialty, slot_week, slot_daypart
HAVING count(*) >= 20;

GRANT SELECT ON analytics.no_show_rates TO bi_reader;   -- not the facts table
```

```python
# FIXED
import hashlib
import hmac
import os

# 32 random bytes from your secrets manager; rotate per analytics dataset if needed.
PSEUDONYM_KEY = os.environ["ANALYTICS_PSEUDONYM_KEY"].encode()

def patient_pkey(patient_id: str) -> str:
    # Keyed: without the key, nobody can recompute or reverse it.
    return hmac.new(PSEUDONYM_KEY, patient_id.encode(), hashlib.sha256).hexdigest()

def age_band(age: int) -> str:
    if age >= 90:
        return "90+"  # HIPAA Safe Harbor groups ages over 89
    if age < 18:
        return "0-17"
    lo = 18 if age < 30 else (age // 10) * 10
    hi = 29 if lo == 18 else lo + 9
    return f"{lo}-{hi}"
```

The [**HMAC**](/start-here/glossary/#hmac) uses the internal patient UUID, not the email, so even the input is not an identifier anyone outside holds. Every column now answers a dashboard question, and the BI tool sees only groups of 20 or more.

### The review, as a checklist

| Column (before) | Decision it supports | After |
|---|---|---|
| `full_name`, `email`, `phone` | None | Dropped |
| `street_address`, `postal_code` | None (clinic location is already known) | Dropped |
| `date_of_birth` | Age-related no-show patterns | `age_band` |
| `starts_at` | Which slots get no-shows | `slot_week` + `slot_daypart` |
| `reason` | None, and it is free-text PHI | Dropped; `specialty` covers it |
| `appointment_id` | None | Dropped |
| (none) | Counting repeat no-shows | `patient_pkey` (HMAC) |
| (none) | Does the reminder work? | `reminder_sent` |

Notice that the minimised version added a column (`reminder_sent`) that makes the dashboard *more* useful. That is principle 4, positive-sum, in practice.

## Common mistakes

- *"We might need it later."* The most common reason for over-collection, and almost never true. Add a column when a feature needs it, with a [retention period](/data/retention-deletion-backups/).
- *Calling hashed data anonymous.* An unkeyed hash of an email or phone number can be reversed by hashing guesses. Use an HMAC with a protected key, and still treat the result as personal data.
- *Minimising the form but not the copies.* The signup form asks for little, but analytics, logs, error trackers and LLM prompts receive the full record. Review every outbound flow.
- *Free-text fields in analytics.* "Reason for visit" text carries diagnoses no matter what you call it. Use structured categories instead.
- *Small groups in aggregates.* A dashboard cell showing "1 no-show, age 90+, dermatology, Tuesday" identifies a person. Suppress groups below a threshold.
- *Privacy-hostile defaults.* Sharing visit summaries with family members or enabling recording by default violates principle 2. Make the private choice the default.

## Try it yourself

1. Pick one feature in your app that copies data somewhere (analytics, email, webhooks, an LLM call). List every field it sends.
2. For each field, write the decision it supports. Drop or coarsen every field without a good answer.
3. In a local Postgres, create the before and after tables above with some fake rows. Query the before table as a "BI user" and list what you can learn about individuals; repeat with the aggregate view.
4. Hash ten fake email addresses with plain SHA-256, then write a few lines of Python that recovers them from a candidate list. Repeat with the HMAC version and confirm it fails without the key.

## Key terms

- [**Privacy by design**](/start-here/glossary/#privacy-by-design): building privacy into a system's architecture and defaults from the start.
- [**Privacy**](/start-here/glossary/#privacy): people's control over how information about them is collected and used.
- [**Data minimisation**](/start-here/glossary/#data-minimisation): collecting and keeping only the data a purpose needs, at the lowest useful precision.
- [**Purpose limitation**](/start-here/glossary/#purpose-limitation): using data only for the purposes it was collected for.
- [**Pseudonymisation**](/start-here/glossary/#pseudonymisation): replacing identifiers with stand-ins while keeping the re-linking key separate.
- [**De-identification**](/start-here/glossary/#de-identification): removing identifiers so data can no longer be tied to a person.
- [**HMAC**](/start-here/glossary/#hmac): a keyed hash that only holders of the secret key can compute.
- [**Hash function**](/start-here/glossary/#hash-function): a one-way function that maps input to a fixed-size fingerprint.
- [**Threat model**](/start-here/glossary/#threat-model): a structured look at what can go wrong with a system and what to do about it.

## Go deeper

- [OWASP User Privacy Protection Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html)
- [OWASP Top 10 Privacy Risks project](https://owasp.org/www-project-top-10-privacy-risks/)
- [NIST Privacy Framework](https://www.nist.gov/privacy-framework)
- [HHS: Minimum necessary requirement](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/minimum-necessary-requirement/index.html)
- [HHS: De-identification guidance](https://www.hhs.gov/hipaa/for-professionals/special-topics/de-identification/index.html)
- [MeitY: Ministry of Electronics and Information Technology (DPDP Act and Rules)](https://www.meity.gov.in/)
