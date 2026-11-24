---
title: Data retention, deletion and backups
description: How long ClinicLite should keep each kind of data, the difference between soft and hard delete, crypto-shredding, what deletion means for backups, and how legal holds fit in.
sidebar:
  order: 5
---

Data you no longer hold cannot leak. This page covers how to decide how long to keep each kind of data, how to actually delete it (which is harder than `DELETE`), and how backups and legal holds complicate the picture.

## Why it matters

Think of a clinic's basement full of old filing boxes. Nobody remembers what is in them, nobody needs most of it, but nobody dares throw it out. Then a pipe bursts, or a contractor wanders in, and ten years of patient files are exposed. The safest box is the one that was shredded on schedule.

Software basements fill up faster. ClinicLite keeps old video-visit metadata, abandoned sign-ups, two-year-old debug logs, and every backup since launch. Each copy is something an attacker can steal, something a regulator can ask about, and something a patient might ask you to delete. Laws pull in both directions: privacy laws such as India's [**DPDP Act**](/start-here/glossary/#dpdp-act) 2023 push you to erase personal data once its purpose is served, while healthcare record laws require you to keep clinical records for years. A written schedule is how you obey both.

## How it works

### Retention schedules

A [**retention schedule**](/start-here/glossary/#retention-schedule) is a table that says, for each category of data: how long you keep it, why (the legal or business reason), what event starts the clock, and what happens at the end (delete, anonymise, archive). It is built from your [data classification](/data/data-classification/).

| Data category | Keep for | Clock starts | Reason | At the end |
|---|---|---|---|---|
| Clinical records (visit notes, labs, prescriptions, clinician messages) | Per jurisdiction; set with counsel | Last encounter (or age of majority for minors) | Medical records law | Hard delete or crypto-shred |
| Audit logs | Commonly 6 years | Event time | Accountability; HIPAA documentation practice | Delete |
| Debug / application logs | 14 days | Event time | Troubleshooting only | Auto-expire |
| Video visit recordings | Not recorded by default | n/a | Minimisation | n/a |
| Abandoned sign-ups (no visit ever booked) | 90 days | Last activity | No ongoing purpose | Hard delete |
| Database backups | 35 days | Backup time | Disaster recovery | Auto-expire |
| Marketing contacts | Until consent withdrawn, max 2 years idle | Last interaction | Consent | Delete |

The first row deserves care. In the US, HIPAA does not set how long medical records must be kept; state laws do, and they differ by state, by type of provider, and for minors. HIPAA itself requires certain compliance documentation (policies, risk analyses) to be kept six years. In India, retention periods for clinical records come from professional and clinical-establishment regulations and can vary by state, while the DPDP Act 2023 and DPDP Rules 2025 require erasure once the purpose is served *unless another law requires retention*. The honest engineering position is: make the period a configurable value per jurisdiction, and get the actual numbers from a healthcare lawyer.

### Soft delete and hard delete

A [**soft delete**](/start-here/glossary/#soft-delete) marks a row as deleted (`deleted_at = now()`) but leaves it in the table. It makes "undo" easy and protects against fat-finger mistakes. A [**hard delete**](/start-here/glossary/#hard-delete) actually removes the row with `DELETE`.

Soft delete is not deletion. The data is still in the database, in every query that forgets `WHERE deleted_at IS NULL`, in exports, and in backups. Use soft delete as a short grace period, then hard delete on schedule.

Even a hard delete leaves copies: the old row versions until `VACUUM`, write-ahead log archives, read replicas, caches, search indexes, analytics warehouses, log lines, vendor systems and backups. Deletion is a *map* of every place the data went, not a single statement.

```text
               DELETE FROM patients WHERE id = X
                              |
        +----------+----------+-----------+------------+-------------+
        v          v          v           v            v             v
   primary DB   replicas   WAL archive   backups    caches/search  vendors/LLM
   (gone after  (follow    (expires on   (expire on (must purge    (contract +
    VACUUM)     primary)    schedule)     schedule)  explicitly)    API delete)
```

### Crypto-shredding

[**Crypto-shredding**](/start-here/glossary/#crypto-shredding) deletes data by destroying the key that encrypts it. If each patient's Restricted fields are encrypted with their own data key (using [**envelope encryption**](/start-here/glossary/#envelope-encryption) from [key management](/crypto/key-management/)), then deleting that one key makes every copy of the ciphertext unreadable, including copies in backups you cannot edit.

The catch: the key must not survive somewhere else. If the per-patient keys live in the same database, they are in the same backups, and a restore brings them back. Keep the keys table in a separate store with a *shorter* backup retention than the data, or accept that deletion becomes complete only when the last backup holding the key expires. Crypto-shredding also only covers fields you encrypted; plaintext columns need ordinary deletion.

### Backups and deletion

You almost never edit backups to remove one patient; it is risky and often impossible with snapshot-based [**backups**](/start-here/glossary/#backup). The standard approach is:

1. Give backups a short, fixed expiry (for example 35 days), so deleted data ages out.
2. Record every completed deletion in a *deletion ledger*: the IDs (not the data) and the time.
3. After any restore, replay the ledger before the system goes live, so deleted patients do not come back from the dead.
4. Tell people the truth: "deleted from live systems now, and from backups within 35 days".

For disaster recovery planning itself, see [backups and disaster recovery](/detection/backups-disaster-recovery/).

### Legal holds

A [**legal hold**](/start-here/glossary/#legal-hold) is an instruction, usually from lawyers because of litigation or an investigation, to *preserve* specific data even if the schedule says delete it. Deleting held data can be a serious legal problem. Your purge job must check for holds before deleting anything, and holds must be removable only by authorised people.

## A worked example

### The vulnerable version

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from datetime import datetime, timezone
from fastapi import Depends, FastAPI

app = FastAPI()

@app.delete("/me")
def delete_my_account(user=Depends(current_user), db=Depends(get_db)):
    # "Deleted": still in the table, still in every report that forgets the filter,
    # never purged, and clinical records are thrown away with no retention check.
    db.query(Patient).filter_by(id=user.patient_id).update(
        {"deleted_at": datetime.now(timezone.utc)}
    )
    db.commit()
    return {"status": "deleted"}
```

This both keeps too much and deletes the wrong thing. Account data lingers forever, while records the clinic may be legally required to keep get hidden with no review.

### The fixed version

First, data structures that make the schedule and holds explicit.

```sql
-- FIXED
CREATE TABLE app.legal_holds (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id  uuid NOT NULL,
  reason      text NOT NULL,
  placed_by   uuid NOT NULL,
  placed_at   timestamptz NOT NULL DEFAULT now(),
  released_at timestamptz
);

CREATE TABLE app.deletion_ledger (
  patient_id  uuid PRIMARY KEY,
  deleted_at  timestamptz NOT NULL,
  scope       text NOT NULL       -- 'account' or 'full'
);

-- Per-patient data keys, wrapped by a KMS key. Stored in a separate database
-- whose backups expire after 7 days, not 35.
CREATE TABLE keystore.patient_keys (
  patient_id  uuid PRIMARY KEY,
  wrapped_key bytea NOT NULL
);
```

Then a nightly purge job, run as a dedicated role, that honours the schedule and holds.

```python
# FIXED
from datetime import datetime, timedelta, timezone
from sqlalchemy import text

SOFT_DELETE_GRACE = timedelta(days=30)

def purge(db, keystore, clinical_retention_for) -> None:
    now = datetime.now(timezone.utc)
    rows = db.execute(text("""
        SELECT p.id, p.deleted_at, p.last_encounter_at, c.jurisdiction
        FROM app.patients p JOIN app.clinics c ON c.id = p.clinic_id
        WHERE p.deleted_at IS NOT NULL
          AND p.deleted_at < :cutoff
          AND NOT EXISTS (SELECT 1 FROM app.legal_holds h
                          WHERE h.patient_id = p.id AND h.released_at IS NULL)
    """), {"cutoff": now - SOFT_DELETE_GRACE}).all()

    for pid, deleted_at, last_encounter, jurisdiction in rows:
        keep_until = (last_encounter or deleted_at) + clinical_retention_for(jurisdiction)
        # Account data (login, contact details, preferences) goes now.
        db.execute(text("DELETE FROM app.patient_accounts WHERE patient_id = :p"), {"p": pid})
        scope = "account"
        if now >= keep_until:
            # Clinical records have passed retention: crypto-shred and hard delete.
            keystore.execute(text("DELETE FROM keystore.patient_keys WHERE patient_id = :p"),
                             {"p": pid})
            db.execute(text("DELETE FROM app.patients WHERE id = :p"), {"p": pid})  # cascades
            scope = "full"
        db.execute(text("""
            INSERT INTO app.deletion_ledger (patient_id, deleted_at, scope)
            VALUES (:p, :t, :s)
            ON CONFLICT (patient_id) DO UPDATE SET deleted_at = :t, scope = :s
        """), {"p": pid, "t": now, "s": scope})
    keystore.commit()
    db.commit()
```

`clinical_retention_for` returns a configured duration per jurisdiction that your counsel signed off. The ledger stores only IDs, so it is safe to keep, and the restore runbook replays it. Note the ordering: the key is destroyed *before* the row, so a crash mid-way leaves unreadable ciphertext rather than readable orphaned data. Downstream copies (search index, analytics, any vendor holding data under a [**business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa)) get a deletion event from the same job.

## Common mistakes

- *Treating soft delete as deletion.* The data is all still there. Hard delete after a short grace period, and tell users the real timeline.
- *Keeping backups forever "just in case".* Unlimited retention turns every deletion request into a lie and every old backup into a breach risk. Set a fixed expiry.
- *Restoring a backup without replaying deletions.* Deleted patients reappear, and you may email them again. Make ledger replay a required step in the restore runbook.
- *Crypto-shredding with the keys in the same backup.* Restoring the backup restores the keys. Store keys separately with shorter retention.
- *Deleting clinical records on user request without checking the law.* A patient's right to erasure can conflict with a legal duty to keep records. Separate account data from clinical records and apply different rules.
- *Ignoring legal holds in automation.* A purge job that cannot see holds will eventually destroy evidence. Check holds in the same query that selects rows to delete.
- *Forgetting logs and third parties.* Patient data in [logs](/data/logging-without-leaking/), analytics and LLM provider storage needs its own retention rule.

## Try it yourself

1. Write a retention schedule for your own app using the table above as a template. For each row, write the reason in one sentence. If you cannot, that data is a candidate for not collecting at all (see [privacy by design](/data/privacy-by-design/)).
2. In a local Postgres, create the tables above, insert some patients with `deleted_at` in the past, add a legal hold for one, and run the purge job. Check the held patient survives.
3. Take a `pg_dump`, run the purge, restore the dump into a new database, and write the small script that replays `deletion_ledger` against it.
4. List every system a ClinicLite patient's data reaches (draw the fan-out diagram for your app) and mark which ones your deletion process actually covers.

## Key terms

- [**Retention schedule**](/start-here/glossary/#retention-schedule): a documented list of how long each kind of data is kept, why, and what happens after.
- [**Soft delete**](/start-here/glossary/#soft-delete): marking a record as deleted while leaving it in storage.
- [**Hard delete**](/start-here/glossary/#hard-delete): actually removing a record from storage.
- [**Crypto-shredding**](/start-here/glossary/#crypto-shredding): making data unrecoverable by destroying the key that encrypts it.
- [**Legal hold**](/start-here/glossary/#legal-hold): an instruction to preserve specific data, overriding normal deletion.
- [**Backup**](/start-here/glossary/#backup): a copy of data kept so it can be restored after loss.
- [**Envelope encryption**](/start-here/glossary/#envelope-encryption): encrypting data with a data key that is itself encrypted by a master key.
- [**DPDP Act**](/start-here/glossary/#dpdp-act): India's Digital Personal Data Protection Act 2023.
- [**Business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa): a HIPAA contract with a vendor that handles PHI for you.

## Go deeper

- [NIST SP 800-88: Guidelines for Media Sanitization](https://csrc.nist.gov/pubs/sp/800/88/r1/final)
- [HHS: HIPAA for professionals](https://www.hhs.gov/hipaa/for-professionals/index.html)
- [OWASP User Privacy Protection Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html)
- [PostgreSQL docs: Continuous archiving and point-in-time recovery](https://www.postgresql.org/docs/current/continuous-archiving.html)
- [AWS KMS developer guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [MeitY: Ministry of Electronics and Information Technology (DPDP Act and Rules)](https://www.meity.gov.in/)
