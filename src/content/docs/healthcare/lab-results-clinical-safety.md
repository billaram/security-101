---
title: Lab results and clinical safety
description: Releasing lab results to patients safely - release rules, information blocking, leaky notifications, result status workflows, integrity and clinical risk management.
sidebar:
  order: 6
---

Showing patients their lab results is one of the most valued features of a patient portal, and the place where security, law and clinical safety collide. This page shows how to build a release gate for ClinicLite that is secure, honest with patients, and safe.

:::note[Not legal advice]
The regulatory parts of this page are an engineer's overview, not legal advice. Rules on releasing results differ by country and, in the US, by state. Confirm your release policy with the clinics you serve and with a healthcare lawyer.
:::

## Why it matters

Imagine a postal worker who reads your letters aloud on the doorstep, delivers a draft of a letter before the sender has finished it, and sometimes swaps two envelopes. Each failure is different: one breaks privacy, one causes needless worry, one could lead someone to act on the wrong information. Lab results can fail in all three ways.

A result is not just data. A patient who sees "abnormal" at 2 a.m. with no context may panic. A patient whose result is quietly altered may receive the wrong treatment. A push notification that says "Your pregnancy test result is ready" on a shared tablet reveals [**PHI**](/start-here/glossary/#phi) to whoever picks it up. Here, [**integrity**](/start-here/glossary/#integrity) and [**confidentiality**](/start-here/glossary/#confidentiality) failures turn directly into patient harm.

## How it works

### The life of a result

Results move through statuses. In FHIR, `DiagnosticReport.status` and `Observation.status` use values such as `registered`, `partial`, `preliminary`, `final`, `amended`, `corrected`, `appended`, `cancelled` and `entered-in-error`.

```text
  lab instrument --> lab system --> HL7 v2 / FHIR feed --> ClinicLite ingest
                                                               |
                     registered -> preliminary -> final -------+--> release gate --> patient
                                                    |                    |
                                          amended / corrected            +--> notification
                                                    |                         (no details)
                                           entered-in-error --> retract from patient view
```

Each status needs a rule. Preliminary results may change and usually should not be shown to patients. An amended or corrected result must replace the old one everywhere, and the patient should be told something changed. An `entered-in-error` result must be removed from the patient's view, because it may belong to someone else.

### Release rules: two pressures

Clinics have long held some results, such as cancer biopsies or HIV tests, until a clinician could explain them. The goal is good: hard news should come with support.

In the US, that practice now meets the [**information blocking**](/start-here/glossary/#information-blocking) rules. The 21st Century Cures Act (2016) prohibits practices by healthcare providers, certified health IT developers and health information networks that are likely to interfere with access to electronic health information, unless an exception applies. The ONC Cures Act Final Rule (2020) defined those exceptions, and compliance began in April 2021. In broad terms:

- A blanket policy of delaying all results, or all results of a type, until a clinician reviews them is likely to be information blocking for a covered actor.
- The Preventing Harm exception can allow withholding in narrower cases, for example based on an individualized determination by a licensed clinician that access would be reasonably likely to endanger a person's life or physical safety. The conditions are specific; read them rather than assuming.
- A patient may ask, for their own records, to wait until a clinician has reviewed results. Honouring a patient's own documented request is treated differently from the clinic deciding for them.
- Some state laws require specific delays for certain tests, and practices required by law are handled separately.

Outside the US the balance differs, and clinics may legitimately hold sensitive results for review. So ClinicLite should not hard-code one answer. It should make the release policy configurable per clinic, default to prompt release of final results, and record *why* any result was held, by whom, and until when.

### Notifications leak

Push notifications appear on lock screens and smartwatches. Emails are read on shared family computers and forwarded. SMS is visible to anyone holding the phone. So a notification must contain no clinical content: no test name, no value, no "abnormal", and not even a specialty clinic name that reveals a condition. "You have a new update in ClinicLite" plus a link that requires login is enough. This is [**data minimisation**](/start-here/glossary/#data-minimisation) applied to messaging.

### Integrity of results

A result's value must arrive exactly as the lab sent it. Threats include a tampered integration feed, an insider editing a value, a parsing bug that drops a decimal point, and an LLM visit summary that paraphrases "3.5" as "35". Defences: authenticate the lab feed (mutual TLS or a signed [**webhook**](/start-here/glossary/#webhook)), store results append-only with versions, never let the app role `UPDATE` a result value, and show the original value next to any AI-generated text. The [webhooks page](/api/webhooks-idempotency/) shows signature checks.

### Clinical safety risk management

Software that affects care is subject to [**clinical risk management**](/start-here/glossary/#clinical-risk-management): finding ways the software could harm a patient (hazards), estimating how likely and severe they are, and controlling them. ISO 14971:2019 is the international standard for risk management of medical devices, which some health software legally is. In England, the NHS standards DCB0129 (for manufacturers of health IT) and DCB0160 (for organisations deploying it) require a named Clinical Safety Officer, a hazard log and a safety case.

Even where these do not legally apply to you, the method is useful. A security failure such as "attacker alters a potassium result" belongs in the hazard log next to "result displayed in wrong units", because both lead to the same harm. Your [threat model](/sdlc/threat-modeling-stride/) and your hazard log should reference each other.

## A worked example

Here is ClinicLite's first results endpoint and notification.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import APIRouter, Depends
from app.auth import current_user
from app.db import pool
from app.push import send_push

router = APIRouter()

@router.get("/me/results")
async def my_results(user=Depends(current_user)):
    # Every row, every status, including preliminary and entered-in-error.
    return await pool.fetch("SELECT * FROM lab_results WHERE patient_id = $1", user.patient_id)

async def on_result_received(result: dict) -> None:
    await send_push(
        result["patient_id"],
        f"Your {result['test_name']} result is {result['value']} ({result['flag']})",
    )
```

Patients see drafts and results entered in error. Rows include internal fields such as lab comments meant for clinicians. `user.patient_id` ignores proxies (see [patient identity binding](/healthcare/patient-identity-binding/)). And the push puts the test name and value on the lock screen.

The fix starts with data that can express the rules.

```sql
-- FIXED
CREATE TABLE lab_results (
  id            bigserial PRIMARY KEY,
  clinic_id     bigint      NOT NULL,
  patient_id    text        NOT NULL,      -- FHIR Patient id
  report_id     text        NOT NULL,      -- groups versions of one result
  version       int         NOT NULL,
  status        text        NOT NULL,      -- FHIR status codes
  code_display  text        NOT NULL,
  value         text        NOT NULL,
  unit          text,
  final_at      timestamptz,
  source_sig_ok boolean     NOT NULL,      -- lab payload signature verified at ingest
  received_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (report_id, version)
);

CREATE TABLE result_holds (
  report_id     text        PRIMARY KEY,
  reason        text        NOT NULL CHECK (reason IN ('preventing_harm', 'patient_request', 'required_by_law')),
  note          text        NOT NULL,      -- the documented, individual determination
  held_by       bigint      NOT NULL,      -- clinician user id
  held_until    timestamptz NOT NULL,      -- holds always expire
  created_at    timestamptz NOT NULL DEFAULT now()
);

-- The API role can add versions but never rewrite a value.
GRANT SELECT, INSERT ON lab_results TO cliniclite_api;
GRANT SELECT, INSERT, DELETE ON result_holds TO cliniclite_api;
```

Then the release gate.

```python
# FIXED
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from app.auth import current_user
from app.db import pool
from app.links import active_link        # returns the user's active patient_links row or None
from app.audit import write_audit
from app.push import send_push

router = APIRouter()
RELEASABLE = {"final", "amended", "corrected", "appended"}

LATEST_RELEASABLE = """
SELECT DISTINCT ON (r.report_id)
       r.report_id, r.version, r.status, r.code_display, r.value, r.unit, r.final_at
FROM lab_results r
LEFT JOIN result_holds h ON h.report_id = r.report_id AND h.held_until > $3
WHERE r.clinic_id = $1 AND r.patient_id = $2
  AND r.source_sig_ok
  AND h.report_id IS NULL
ORDER BY r.report_id, r.version DESC
"""

@router.get("/patients/{patient_id}/results")
async def patient_results(patient_id: str, user=Depends(current_user)):
    link = await active_link(user.id, patient_id)
    if link is None:
        raise HTTPException(status_code=404)
    now = datetime.now(timezone.utc)
    rows = await pool.fetch(LATEST_RELEASABLE, link.clinic_id, patient_id, now)
    # Only the newest version counts: if it is entered-in-error or preliminary, show nothing.
    released = [dict(r) for r in rows if r["status"] in RELEASABLE]
    await write_audit(actor=user.id, action="results.list", patient=patient_id,
                      count=len(released))
    return {"results": released}

async def on_result_final(patient_user_ids: list[str]) -> None:
    for uid in patient_user_ids:
        await send_push(uid, "You have a new update in ClinicLite. Sign in to view it.")
```

What changed. Access goes through an active patient link, so proxies work and strangers get 404. Only the newest version of each report is considered, and only if it is in a releasable status, so a correction replaces the old value and an `entered-in-error` retracts it. Holds need a documented reason, a named clinician and an expiry, which supports narrow exceptions without allowing silent blanket delays. Results whose source signature failed are never shown. The response lists explicit columns, so internal fields stay internal. The notification says nothing clinical.

## Common mistakes

- Releasing preliminary results. They can change, and patients act on what they see. Release on final statuses unless the clinic deliberately chooses otherwise.
- Holds with no expiry and no reason. They become silent blanket delays, which can be both a safety and an information-blocking problem. Every hold needs a reason, an owner and an end date.
- Clinical content in notifications. Lock screens, watches and shared email accounts are public. Keep the message generic.
- Forgetting amended results. Showing the old value after a correction, or not telling the patient, can lead to wrong decisions. Always show the latest version and flag that it changed.
- Letting the app overwrite values. If any code path can `UPDATE` a result value, a bug or an insider can change clinical data invisibly. Append new versions instead.
- Keeping security and clinical safety in separate silos. Tampering and display bugs cause the same harm. Put security hazards in the hazard log.

## Try it yourself

1. Create the two tables in a local Postgres. Insert a report with versions `preliminary`, then `final`, then `amended`, and check the gate returns only the amended value.
2. Add a fourth version with status `entered-in-error`, and confirm the result disappears from the patient view.
3. Add a hold that expires in five minutes, check the result is hidden, wait, and check it reappears without anyone doing anything.
4. Send yourself the vulnerable and the fixed push using a local notification test tool, and look at your lock screen. Which would you be comfortable with on a shared family tablet?
5. Start a hazard log for ClinicLite's results feature with at least three hazards, one of which is a security threat, each with a control and an owner.

## Key terms

- [**PHI**](/start-here/glossary/#phi): health information that identifies a person.
- [**Integrity**](/start-here/glossary/#integrity): data is not changed or destroyed improperly.
- [**Confidentiality**](/start-here/glossary/#confidentiality): only the right people can read the data.
- [**Information blocking**](/start-here/glossary/#information-blocking): under US law, practices likely to interfere with access to electronic health information without an exception.
- [**Data minimisation**](/start-here/glossary/#data-minimisation): collecting and revealing only the data a purpose needs.
- [**Webhook**](/start-here/glossary/#webhook): an HTTP callback one system sends another when an event happens.
- [**Clinical risk management**](/start-here/glossary/#clinical-risk-management): identifying and controlling ways software could harm patients.

## Go deeper

- [HL7 FHIR R4: DiagnosticReport resource](https://hl7.org/fhir/R4/diagnosticreport.html)
- [HL7 FHIR R4: Observation status codes](https://hl7.org/fhir/R4/valueset-observation-status.html)
- [HHS: Individuals' right to access their health information](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/access/index.html)
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)
- [NIST SP 800-66 Rev. 2 (2024): Implementing the HIPAA Security Rule](https://csrc.nist.gov/pubs/sp/800/66/r2/final)
