---
title: Patient-portal identity binding
description: How to safely connect a login to the right patient record, including proxies, minors, shared emails, duplicates and identity proofing.
sidebar:
  order: 5
---

Logging a user in tells you *who holds the account*. It does not tell you *which patient's chart they may see*. This page is about the step in between, binding a login to a patient record, which is one of the most dangerous and least discussed parts of a patient portal.

## Why it matters

Picture a pharmacy counter. Someone walks up and says "I am here for Priya Sharma's prescription, born 3 March 1985." A careless pharmacist hands over the bag. A careful one asks for the collection slip the clinic gave Priya, or checks ID, and notices if the person is Priya's mother collecting for her. Name and birth date are not secrets; half of Priya's friends know them.

ClinicLite has the same counter in software. [**Authentication**](/start-here/glossary/#authentication) through your identity provider proves someone controls an email or passkey. Then your code decides "this account belongs to FHIR `Patient/123`". If that decision is wrong, every later [**authorization**](/start-here/glossary/#authorization) check faithfully protects the wrong person's data. A perfectly coded access check on top of a wrong binding is still a full breach of someone's [**PHI**](/start-here/glossary/#phi).

## How it works

### Login and patient are different things

Keep three things separate in your model:

```text
  +-----------------+       +----------------------+       +---------------------+
  | User account    | 1..n  | Patient link         | n..1  | Patient record      |
  | (IdP subject,   |------>| relationship, level, |------>| (FHIR Patient/123,  |
  |  email, passkey)|       | proofing, valid dates|       |  at clinic 7)       |
  +-----------------+       +----------------------+       +---------------------+
        "who logged in"      "why they may see it"           "whose data"
```

The middle box, the [**patient link**](/start-here/glossary/#patient-link), is the binding. It is a first-class record with its own lifecycle: created by a verified process, limited by relationship, time-bound when needed, and revocable. A user may have several links (themselves, two children, an elderly parent). A patient may have several links (themselves and a guardian).

### The hard cases

Proxies and guardians. [**Proxy access**](/start-here/glossary/#proxy-access) is when one person acts for another: a parent for a child, an adult child for a parent with dementia, a legal guardian. The proxy should log in as *themselves* and act through a link marked `parent` or `guardian`, never by sharing the patient's login. That way the [**audit log**](/start-here/glossary/#audit-log) shows who really looked, and the link can be revoked without locking out the patient.

Minors. Children grow up. Many jurisdictions let adolescents receive some care (for example sexual health or mental health) confidentially, and a parent's proxy access usually narrows or ends at an age the clinic's policy sets. Model this with `valid_until` and an access level, and let the clinic configure the rules. Do not hard-code one country's law.

Shared emails. Families often share one email address. If your system treats "email" as "patient", the whole family collapses into one identity. Allow one login per person, and never auto-link records because an email matches.

Duplicate records. Clinics often have two records for the same person (a typo in the name, a new insurance card). An enterprise master patient index (EMPI) or a clinician later merges them, and in FHIR the old record may carry a `Patient.link` of type `replaced-by`. Your bindings must follow merges deliberately: flag affected links for review instead of silently moving access, because a wrong merge is also possible.

### Identity proofing

[**Identity proofing**](/start-here/glossary/#identity-proofing) is checking that a person is who they claim to be in the real world, before you give them an account tied to that identity. NIST SP 800-63A (Revision 4, finalized in 2025) describes three [**identity assurance levels (IAL)**](/start-here/glossary/#identity-assurance-level-ial):

- IAL1: basic proofing with limited evidence, suitable for low risk.
- IAL2: stronger evidence and verification, remote or in person, the typical target for access to health records.
- IAL3: in-person (or supervised remote) proofing by a trained agent, for the highest risk.

You rarely need to run a document-scanning service yourself. The clinic already proofed the patient at registration, often in person with an ID card. The safest pattern reuses that: the clinic issues an [**invite code**](/start-here/glossary/#invite-code) through a channel tied to its own verified record (handed over at the front desk, printed on a visit summary, or sent to the phone number on file). The patient redeems it after logging in. See [invitations and account linking](/identity/invitations-account-linking/) for the general pattern.

## A worked example

The first version of ClinicLite's "connect your records" screen asks for name and birth date and searches the FHIR server.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from datetime import date
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from app.auth import current_user
from app.fhir import fhir_search
from app.db import save_link

router = APIRouter()

class LinkRequest(BaseModel):
    family_name: str
    given_name: str
    birth_date: date

@router.post("/me/link-patient")
async def link_patient(body: LinkRequest, user=Depends(current_user)):
    bundle = await fhir_search("Patient", {
        "family": body.family_name, "given": body.given_name,
        "birthdate": body.birth_date.isoformat(),
    })
    if not bundle.get("entry"):
        raise HTTPException(404, "No matching patient")
    patient_id = bundle["entry"][0]["resource"]["id"]   # first match wins
    await save_link(user.id, patient_id)                # no relationship, no expiry, no proof
    return {"linked": patient_id}
```

Everything here is wrong. Name and birth date are known to relatives, colleagues and anyone who has seen a social media birthday post. Two people with the same name and birthday is common in a large population, and "first match wins" picks one at random. The FHIR search is fuzzy by default, so a near-match may be enough. There is no rate limit, so an attacker can try many names. The error message even confirms whether a patient exists. This is the patient-portal version of an [**IDOR**](/start-here/glossary/#idor).

Here is the fixed design. First the tables.

```sql
-- FIXED
CREATE TABLE patient_invites (
  id              bigserial PRIMARY KEY,
  clinic_id       bigint      NOT NULL,
  fhir_patient_id text        NOT NULL,
  relationship    text        NOT NULL CHECK (relationship IN ('self','parent','guardian','caregiver')),
  code_hash       text        NOT NULL UNIQUE,        -- HMAC of the code, never the code
  birth_date      date        NOT NULL,               -- second check, copied from the record
  created_by      bigint      NOT NULL,               -- staff member who issued it
  expires_at      timestamptz NOT NULL,
  used_at         timestamptz,
  used_by         uuid
);

CREATE TABLE patient_links (
  id              bigserial PRIMARY KEY,
  user_id         uuid        NOT NULL REFERENCES users(id),
  clinic_id       bigint      NOT NULL,
  fhir_patient_id text        NOT NULL,
  relationship    text        NOT NULL CHECK (relationship IN ('self','parent','guardian','caregiver')),
  access_level    text        NOT NULL CHECK (access_level IN ('full','limited')),
  proofing_method text        NOT NULL CHECK (proofing_method IN ('clinic_invite','in_person')),
  invite_id       bigint      REFERENCES patient_invites(id),
  valid_from      timestamptz NOT NULL DEFAULT now(),
  valid_until     timestamptz,                         -- e.g. proxy access for a minor
  revoked_at      timestamptz,
  revoked_reason  text
);

-- One active link per user and patient; at most one active "self" link per patient.
CREATE UNIQUE INDEX one_active_link ON patient_links (user_id, clinic_id, fhir_patient_id)
  WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX one_self_link ON patient_links (clinic_id, fhir_patient_id)
  WHERE relationship = 'self' AND revoked_at IS NULL;
```

Then the redeem endpoint.

```python
# FIXED
import hashlib
import hmac
import os
from datetime import date
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from app.auth import current_user
from app.db import pool
from app.limits import limit_attempts        # e.g. 5 attempts per user per hour

router = APIRouter()
INVITE_KEY = os.environ["INVITE_HMAC_KEY"].encode()

def hash_code(code: str) -> str:
    return hmac.new(INVITE_KEY, code.strip().upper().encode(), hashlib.sha256).hexdigest()

class Redeem(BaseModel):
    code: str = Field(min_length=10, max_length=32)
    birth_date: date

@router.post("/me/patient-links")
async def redeem_invite(body: Redeem, user=Depends(current_user)):
    await limit_attempts(f"invite:{user.id}", max_attempts=5, window_seconds=3600)
    async with pool.acquire() as conn, conn.transaction():
        inv = await conn.fetchrow(
            """SELECT * FROM patient_invites
               WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()
               FOR UPDATE""",
            hash_code(body.code),
        )
        if inv is None or inv["birth_date"] != body.birth_date:
            raise HTTPException(400, "This code is not valid. Ask your clinic for a new one.")
        await conn.execute(
            "UPDATE patient_invites SET used_at = now(), used_by = $2 WHERE id = $1",
            inv["id"], user.id,
        )
        await conn.execute(
            """INSERT INTO patient_links (user_id, clinic_id, fhir_patient_id, relationship,
                                          access_level, proofing_method, invite_id)
               VALUES ($1, $2, $3, $4, $5, 'clinic_invite', $6)""",
            user.id, inv["clinic_id"], inv["fhir_patient_id"], inv["relationship"],
            "full" if inv["relationship"] == "self" else "limited", inv["id"],
        )
    return {"status": "linked"}
```

The clinic, which already knows the patient, chooses the record and the relationship. The code is random (generate it with `secrets.token_urlsafe` or a similar source, see [randomness and tokens](/crypto/randomness-tokens/)), single use, short-lived, stored only as a hash, and checked together with the birth date. `FOR UPDATE` inside a transaction stops two people redeeming the same code at once (a [**race condition**](/start-here/glossary/#race-condition)). [**Rate limiting**](/start-here/glossary/#rate-limiting) and one generic error message stop guessing and enumeration. Every later request then authorizes through an active, unexpired `patient_links` row, ideally enforced with [row-level security](/data/database-security/).

## Common mistakes

- Matching on demographics. Name, birth date, postcode and even the last digits of a phone number are guessable or shared. Use them only as a secondary check alongside something the clinic issued.
- Using email as the patient key. Shared family emails and changed addresses make email a poor identity. Bind to the IdP subject and the clinic's record ID.
- One login shared by a family. It destroys the audit trail and makes revoking a parent's access impossible without locking out the teenager. Give every person their own login and model proxies as links.
- Links that never expire. Guardianship ends, children turn 18, carers change. Give proxy links an end date and a review process.
- Silently following record merges. A merged record may combine two people by mistake. Flag affected links and have staff confirm.
- Letting support staff link records over the phone without proof. Social engineering targets the help desk. Give staff the same invite flow and log who issued each code.

## Try it yourself

1. In a local Postgres, create the two tables above. Insert an invite, redeem it, and try to redeem it again. Then try inserting a second active `self` link for the same patient and watch the unique index stop you.
2. Run the vulnerable endpoint against a local HAPI FHIR server loaded with Synthea test patients. Create two fake patients with the same name and birth date and see which one "first match wins" picks.
3. Fire 20 wrong codes at the fixed endpoint from a local script and confirm the rate limit kicks in and the error message never changes.
4. Write the rules for a 14-year-old patient at your clinic: what does the parent see, what does the teen see, and what happens on their 18th birthday? Turn the answer into `access_level` and `valid_until` values.

## Key terms

- [**Authentication**](/start-here/glossary/#authentication): proving who is logging in.
- [**Authorization**](/start-here/glossary/#authorization): deciding what that person may access.
- [**PHI**](/start-here/glossary/#phi): health information that identifies a person.
- [**Patient link**](/start-here/glossary/#patient-link): the record binding a user account to a patient record, with a relationship and lifecycle.
- [**Proxy access**](/start-here/glossary/#proxy-access): one person acting on behalf of another patient through their own login.
- [**Audit log**](/start-here/glossary/#audit-log): a tamper-resistant record of who did what, and when.
- [**Identity proofing**](/start-here/glossary/#identity-proofing): verifying a person's real-world identity before binding an account to it.
- [**Identity assurance level (IAL)**](/start-here/glossary/#identity-assurance-level-ial): NIST's three levels of identity proofing strength.
- [**Invite code**](/start-here/glossary/#invite-code): a single-use secret, issued by the clinic, that proves the redeemer is the intended patient or proxy.
- [**IDOR**](/start-here/glossary/#idor): reaching someone else's record by changing an identifier.
- [**Race condition**](/start-here/glossary/#race-condition): a bug where the outcome depends on the timing of concurrent requests.
- [**Rate limiting**](/start-here/glossary/#rate-limiting): capping how often a caller may try an action.

## Go deeper

- [NIST SP 800-63-4 Digital Identity Guidelines (2025)](https://pages.nist.gov/800-63-4/)
- [NIST SP 800-63A: Identity proofing and enrollment](https://csrc.nist.gov/pubs/sp/800/63/a/4/final)
- [HL7 FHIR R4: Patient resource (link and merge semantics)](https://hl7.org/fhir/R4/patient.html)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Forgot Password Cheat Sheet (enumeration and generic errors)](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
