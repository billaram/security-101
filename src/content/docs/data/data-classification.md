---
title: "Data classification: PII, PHI and secrets"
description: How to sort ClinicLite's data into sensitivity levels (PII, PHI, secrets) and carry those labels into your code so the rules follow the data.
sidebar:
  order: 1
---

You cannot protect everything equally, and you should not try. This page shows how to sort your data by how much harm it does when it leaks, and how to write that sorting into your code so it is enforced rather than remembered.

## Why it matters

Think of a clinic's paper office. The appointment calendar sits on the front desk, the patient charts live in a locked cabinet, and the key to the drug cupboard hangs on the head nurse's belt. Nobody wrote a policy for each sheet of paper. They sorted things into a few piles and gave each pile a rule.

[**Data classification**](/start-here/glossary/#data-classification) is the same idea for software: you label each kind of data with a sensitivity level, and each level comes with rules for storage, access, logging, sharing and deletion. Without labels, every engineer makes a fresh judgement call every time they add a log line, an analytics event, or an LLM prompt. Some of those calls will be wrong.

For ClinicLite the stakes are concrete. A leaked list of clinic opening hours is embarrassing at worst. A leaked list of "patients who booked a visit for HIV follow-up" is a disaster for those patients, and in the US it is a reportable breach under [**HIPAA**](/start-here/glossary/#hipaa). A leaked database password is worse still, because it unlocks everything else.

## How it works

### The three families of sensitive data

#### PII

[**Personally identifiable information (PII)**](/start-here/glossary/#personally-identifiable-information-pii) is any information that can identify a specific person, alone or combined with other data. Name, email, phone, home address, date of birth, government ID numbers, and IP addresses all count. "Combined with other data" matters: a ZIP code, birth date and sex together identify most people in the US, even though each alone does not.

#### PHI

[**PHI**](/start-here/glossary/#phi) (protected health information) is a HIPAA term. Roughly, it is health information (a diagnosis, a lab result, an appointment with a cardiologist, a payment for care) that is linked to an identifiable person and held by a covered healthcare entity or its vendors. The health fact plus the identifier together make it PHI. A blood pressure reading with no way to tie it to anyone is not PHI; the same reading next to a patient's email is.

HIPAA's "Safe Harbor" method of [**de-identification**](/start-here/glossary/#de-identification) lists 18 kinds of identifier that must be removed before health data stops being PHI. At overview level they are:

1. Names
2. Geographic areas smaller than a state (street, city, county, most of the ZIP code)
3. All parts of dates (except the year) tied to the person, such as birth, admission, discharge or death dates, plus ages over 89
4. Phone numbers
5. Fax numbers
6. Email addresses
7. Social Security numbers
8. Medical record numbers
9. Health plan beneficiary numbers
10. Account numbers
11. Certificate and licence numbers
12. Vehicle identifiers, including licence plates
13. Device identifiers and serial numbers
14. Web URLs
15. IP addresses
16. Biometric identifiers such as fingerprints and voiceprints
17. Full-face photos and comparable images
18. Any other unique identifying number, characteristic or code

Notice how many of these a normal web app collects without thinking: IP addresses in access logs, URLs containing patient IDs, appointment dates. That is why "we don't store PHI in logs" is usually false until someone checks.

#### Secrets

A [**secret**](/start-here/glossary/#secret) is a value that grants access: database passwords, API keys, signing keys for [**JWTs**](/start-here/glossary/#jwt), webhook signing secrets, OAuth client secrets. Secrets are not personal data, but they are the most dangerous thing you hold, because one leaked secret can expose every row of PHI at once. The [secrets management page](/sdlc/secrets-management/) covers how to store them.

### A simple four-level scheme

Most startups need four levels, not twelve. Fewer levels means people actually use them.

| Level | What it is | ClinicLite examples | Core rules |
|---|---|---|---|
| Public | Meant to be seen by anyone | Clinic names, opening hours, marketing pages | No special handling |
| Internal | Harmless-ish business data | Feature flags, aggregate counts, clinician display names | Auth required; fine in logs |
| Confidential | PII, and business data that would hurt if leaked | Patient email, phone, address, clinician licence numbers | Encrypted at rest, never in debug logs, access by role |
| Restricted | PHI and secrets | Diagnoses, lab results, messages, visit notes, prescriptions, API keys | Everything above, plus audit every read, never sent to third parties without an agreement, field-level encryption where practical |

The rules column is the point. A label without rules is just decoration. When someone asks "can I send this field to our analytics tool?" the answer should come from the table, not from a meeting.

### Classifying ClinicLite's tables

Classification happens at the column level, because a single table often mixes levels. Here is a first pass over ClinicLite's main tables.

| Table.column | Level | Why |
|---|---|---|
| `clinics.name`, `clinics.hours` | Public | Published on the website |
| `clinics.stripe_customer_id` | Confidential | Business identifier, not useful alone |
| `patients.id` (random UUID) | Internal | Meaningless alone, but see below |
| `patients.full_name`, `email`, `phone`, `date_of_birth` | Confidential (PII) | Direct identifiers |
| `patients.mrn` | Restricted | Medical record number, a HIPAA identifier tied to care |
| `appointments.starts_at`, `clinician_id` | Restricted (PHI) | A date of care tied to a patient |
| `appointments.reason` | Restricted (PHI) | Free text, often contains diagnoses |
| `messages.body` | Restricted (PHI) | Free text between patient and clinician |
| `lab_results.*` | Restricted (PHI) | Health data |
| `visit_summaries.llm_output` | Restricted (PHI) | Generated from PHI, so it is PHI |
| `api_keys.hash` | Restricted (secret) | A hash, but still treat as sensitive |
| `audit_events.*` | Restricted | Records who looked at which patient |

Two lessons hide in this table. First, *derived data inherits the highest level of its inputs*: the LLM summary is PHI because the visit notes were. Second, *context raises the level*: `appointments.starts_at` is just a timestamp, but next to a patient ID in a dermatology clinic's table it reveals health information.

```text
  Raw input                  Derived output              Level of the output
 +-----------------+       +----------------------+
 | visit notes     | ----> | LLM visit summary    |  --> Restricted (PHI)
 | (PHI)           |       +----------------------+
 +-----------------+       +----------------------+
 | appointments    | ----> | "visits per clinic"  |  --> Internal, IF counts are
 | (PHI)           |       |  monthly aggregate   |      large enough not to
 +-----------------+       +----------------------+      single anyone out
```

## A worked example

The goal is that the label lives *next to the column definition*, so tools can read it. Here is the usual starting point.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI
from sqlalchemy import String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

class Base(DeclarativeBase):
    pass

class Patient(Base):
    __tablename__ = "patients"
    id: Mapped[str] = mapped_column(String, primary_key=True)
    full_name: Mapped[str] = mapped_column(String)
    email: Mapped[str] = mapped_column(String)
    mrn: Mapped[str] = mapped_column(String)
    allergies: Mapped[str] = mapped_column(Text)

app = FastAPI()

@app.get("/patients/{patient_id}")
def get_patient(patient_id: str):
    patient = load_patient(patient_id)
    analytics.track("patient_viewed", patient.__dict__)  # every column leaves the building
    return patient.__dict__                               # and goes to the browser
```

Nothing here says which fields are sensitive, so nothing can stop them flowing to analytics or the client. The next engineer who adds `ssn` will get the same treatment.

The fix has three parts: tag each column, enforce that every column has a tag, and let shared helpers use the tags.

```python
# FIXED
from enum import StrEnum
from sqlalchemy import String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

class Level(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"

def col(*args, level: Level, **kw):
    """mapped_column that requires a classification label."""
    info = kw.pop("info", {}) | {"classification": level}
    return mapped_column(*args, info=info, **kw)

class Base(DeclarativeBase):
    pass

class Patient(Base):
    __tablename__ = "patients"
    id: Mapped[str] = col(String, primary_key=True, level=Level.INTERNAL)
    full_name: Mapped[str] = col(String, level=Level.CONFIDENTIAL)
    email: Mapped[str] = col(String, level=Level.CONFIDENTIAL)
    mrn: Mapped[str] = col(String, level=Level.RESTRICTED)
    allergies: Mapped[str] = col(Text, level=Level.RESTRICTED)

def fields_at_or_below(model, max_level: Level) -> set[str]:
    order = list(Level)
    return {
        c.key for c in model.__table__.columns
        if order.index(c.info["classification"]) <= order.index(max_level)
    }

# Analytics may only ever see INTERNAL or lower.
ANALYTICS_SAFE = fields_at_or_below(Patient, Level.INTERNAL)  # {"id"}
```

Now a test in CI makes forgetting impossible:

```python
# FIXED
from app.models import Base

def test_every_column_is_classified():
    missing = [
        f"{t.name}.{c.name}"
        for t in Base.metadata.sorted_tables
        for c in t.columns
        if "classification" not in c.info
    ]
    assert not missing, f"Unclassified columns: {missing}"
```

You can also mirror the label into the database itself, so DBAs and data tools see it:

```sql
COMMENT ON COLUMN patients.mrn IS 'classification=restricted; phi=true';
```

The same labels then drive other pages on this site: what gets redacted in [logs](/data/logging-without-leaking/), which columns get [application-level encryption](/data/encryption-at-rest-in-transit/), and what must be stripped before an [LLM call](/ai/data-leakage-llm/).

## Common mistakes

- *Classifying tables instead of columns.* A "patients" table labelled Confidential hides the Restricted MRN inside it. Label at the column level and let the table take the highest level it contains.
- *Forgetting derived and copied data.* Exports, caches, search indexes, analytics events and LLM outputs carry the label of their source. A Redis cache of lab results is Restricted even though "it's just a cache".
- *Treating free-text fields as harmless.* Fields like `reason`, `notes` or `message.body` will contain diagnoses whatever the UI label says. Classify free text at the highest level it could plausibly hold.
- *Ignoring identifiers in URLs and logs.* `/patients/8f3a.../labs/hiv-panel` in an access log is PHI. Keep sensitive meaning out of URL paths and query strings.
- *Too many levels.* Seven levels with subtle differences means nobody picks the right one. Start with four and only split when a real rule differs.
- *Labels with no enforcement.* A spreadsheet of classifications goes stale in a month. Put the label in code and test for it.

## Try it yourself

1. List every table and column in your own app (or a local ClinicLite-style toy) with `psql -c '\d+'` or by reading your models.
2. Assign each column one of the four levels. Mark any free-text column and any column holding one of the 18 HIPAA identifiers.
3. Add the `col(..., level=...)` helper and the CI test above. Run the test and watch it list everything you have not tagged.
4. Search your codebase for places that serialise whole objects (`__dict__`, `model_dump()` with no `include`, `jsonable_encoder(obj)`) and check what level of data each one can emit.

## Key terms

- [**Data classification**](/start-here/glossary/#data-classification): labelling data by sensitivity so each label carries handling rules.
- [**PII**](/start-here/glossary/#personally-identifiable-information-pii): information that identifies a person, alone or in combination.
- [**PHI**](/start-here/glossary/#phi): identifiable health information held by a healthcare organisation or its vendors.
- [**De-identification**](/start-here/glossary/#de-identification): removing identifiers so data can no longer be tied to a person.
- [**Secret**](/start-here/glossary/#secret): a value such as a password or key that grants access to systems.
- [**HIPAA**](/start-here/glossary/#hipaa): the US law that governs how healthcare organisations protect health information.
- [**JWT**](/start-here/glossary/#jwt): a signed token format; its signing key is a secret.

## Go deeper

- [HHS: Guidance on de-identification of PHI (Safe Harbor and Expert Determination)](https://www.hhs.gov/hipaa/for-professionals/special-topics/de-identification/index.html)
- [NIST SP 800-122: Guide to Protecting the Confidentiality of PII](https://csrc.nist.gov/pubs/sp/800/122/final)
- [OWASP User Privacy Protection Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html)
- [PostgreSQL docs: COMMENT (labelling columns in the database)](https://www.postgresql.org/docs/current/sql-comment.html)
- [HHS: HIPAA for professionals](https://www.hhs.gov/hipaa/for-professionals/index.html)
