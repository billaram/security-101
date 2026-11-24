---
title: Backups, disaster recovery and ransomware readiness
description: How to set recovery targets, design backups that survive ransomware with the 3-2-1-1-0 rule and S3 Object Lock, use Postgres point-in-time recovery, and prove restores actually work.
sidebar:
  order: 5
---

Every other defence on this site can fail. Backups are what let you recover when it does. This page covers how to decide how much data you can afford to lose, how to keep backups safe from an attacker who already has admin access, and how to prove you can restore.

## Why it matters

Imagine a clinic that photocopies every patient chart each night and stores the copies in a filing cabinet in the same room. A fire destroys the room. The clinic had backups, and lost them anyway, because they shared the same fate as the originals.

[**Ransomware**](/start-here/glossary/#ransomware) is that fire, started on purpose. Attackers who get into a cloud account first look for the backups and delete or encrypt them, then encrypt or delete production and demand payment. If your backups live in the same account, under the same admin credentials, they are in the same room.

For ClinicLite, losing data is not just inconvenient. Clinicians cannot see medication lists or lab results, appointments vanish, and patient safety is at risk. [**Availability**](/start-here/glossary/#availability) is a security property, and the [HIPAA Security Rule](/healthcare/hipaa-security-rule/) expects a data backup plan, a [**disaster recovery**](/start-here/glossary/#disaster-recovery) plan and testing of both.

## How it works

### RPO and RTO: two numbers to agree first

Before choosing any technology, agree two numbers with the business.

- [**Recovery point objective (RPO)**](/start-here/glossary/#recovery-point-objective-rpo): how much data you can afford to lose, measured in time. An RPO of 5 minutes means after a disaster you may lose up to the last 5 minutes of writes.
- [**Recovery time objective (RTO)**](/start-here/glossary/#recovery-time-objective-rto): how long you can be down. An RTO of 4 hours means service must be back within 4 hours.

```text
       last good backup              disaster              service restored
            |                           |                          |
 -----------+===========================X--------------------------+------> time
            |<------ data lost -------->|<------- downtime -------->|
            |     (must be <= RPO)      |     (must be <= RTO)      |
```

For ClinicLite, a sensible start is RPO 5 minutes and RTO 4 hours for the Postgres database and FHIR store, and RPO 24 hours for less critical things like analytics. Smaller numbers cost more, so set them per system.

### The 3-2-1-1-0 rule

A [**backup**](/start-here/glossary/#backup) is a copy of data you can restore from. The 3-2-1-1-0 rule describes backups that survive most disasters:

- *3* copies of your data (production plus two backups).
- *2* different storage types or services (for example, database snapshots and object storage).
- *1* copy offsite: a different region, and ideally a different cloud account.
- *1* copy offline or [**immutable**](/start-here/glossary/#immutable-backup): it cannot be changed or deleted, even by an admin, until a retention date passes.
- *0* errors: restores are tested and verified, not assumed.

### Immutable backups with S3 Object Lock

S3 Object Lock stores objects in a write-once-read-many (WORM) mode. In *compliance mode*, nobody, including the account root user, can delete or overwrite a locked object version until its retention period ends. *Governance mode* allows users with a special permission to bypass the lock, which is useful for testing but weaker against an attacker holding admin rights. AWS Backup offers a similar feature called Vault Lock, and other clouds have equivalents (such as retention-locked buckets in Google Cloud Storage and immutable blob storage in Azure).

Put the locked bucket in a separate backup account that production identities can write to but never administer. That way stolen production credentials, the scenario in [cloud IAM](/cloud/cloud-iam/), cannot reach the backups.

### Postgres point-in-time recovery

Postgres records every change in its [**write-ahead log (WAL)**](/start-here/glossary/#write-ahead-log-wal) before applying it. If you keep a base backup plus every WAL file since, you can replay changes up to any chosen moment. This is [**point-in-time recovery (PITR)**](/start-here/glossary/#point-in-time-recovery-pitr). It matters for ransomware and for mistakes: you can restore to 14:04, one minute before someone ran `DELETE FROM appointments` without a `WHERE`.

Managed services (Amazon RDS, Cloud SQL, Azure Database for PostgreSQL) do this for you within a retention window. Self-managed Postgres usually uses a tool like pgBackRest or WAL-G.

## A worked example

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sh
# VULNERABLE
# crontab on the database host, runs nightly at 03:00
pg_dump -U postgres cliniclite > /var/backups/cliniclite.sql
aws s3 cp /var/backups/cliniclite.sql s3://cliniclite-prod-backups/latest.sql
```

What is wrong: one dump a day means an RPO of up to 24 hours. Each run overwrites `latest.sql`, so a corrupted or encrypted database silently replaces the last good copy. The bucket sits in the production account, where any admin (or an attacker with admin credentials) can delete it. The dump also sits unencrypted on the database host. And nobody has ever restored it.

The fixed design has three parts: continuous PITR, immutable offsite copies, and a scheduled restore test.

```sh
# FIXED
# 1. Immutable vault in a SEPARATE backup account (run with backup-account credentials)
aws s3api create-bucket --bucket cliniclite-backup-vault --region ap-south-1 \
  --create-bucket-configuration LocationConstraint=ap-south-1 \
  --object-lock-enabled-for-bucket
aws s3api put-object-lock-configuration --bucket cliniclite-backup-vault \
  --object-lock-configuration \
  '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":35}}}'
aws s3api put-bucket-encryption --bucket cliniclite-backup-vault \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"aws:kms"}}]}'
```

Object Lock turns on versioning automatically, so each upload is a new locked version rather than an overwrite. The bucket policy (not shown) allows the production backup role only `s3:PutObject`, never delete or policy changes. A nightly `pg_dump -Fc` also lands under `daily/` with a timestamped name, giving a second, portable copy alongside PITR.

For self-managed Postgres, PITR needs WAL archiving in `postgresql.conf`:

```text
wal_level = replica
archive_mode = on
archive_command = 'pgbackrest --stanza=cliniclite archive-push %p'
archive_timeout = 60        # force a WAL switch at least every minute (RPO ~1 min)
```

On RDS, PITR is built in; the restore is one command:

```sh
aws rds restore-db-instance-to-point-in-time \
  --source-db-instance-identifier cliniclite-prod \
  --target-db-instance-identifier cliniclite-restore-test \
  --restore-time 2026-11-20T14:04:00Z \
  --db-subnet-group-name cliniclite-isolated
```

Restoring to a *new* instance, never over production, keeps the damaged original as evidence (see [forensics basics](/detection/forensics/)) and lets you verify before switching traffic.

### Restore testing

A backup you have never restored is a hope, not a backup. Run this monthly in a scratch environment and record how long it took. That duration is your real RTO.

```sh
#!/usr/bin/env bash
# restore-test.sh: restore the newest logical dump into a throwaway DB and sanity-check it
set -euo pipefail
START=$(date +%s)
LATEST=$(aws s3 ls s3://cliniclite-backup-vault/daily/ | sort | tail -n1 | awk '{print $4}')
aws s3 cp "s3://cliniclite-backup-vault/daily/$LATEST" /tmp/restore.dump

createdb -h "$SCRATCH_HOST" -U restore_tester cliniclite_restore
pg_restore -h "$SCRATCH_HOST" -U restore_tester -d cliniclite_restore --no-owner /tmp/restore.dump

psql -h "$SCRATCH_HOST" -U restore_tester -d cliniclite_restore -v ON_ERROR_STOP=1 <<'SQL'
SELECT count(*) AS patients FROM patients;
SELECT max(created_at) AS newest_appointment FROM appointments;
DO $$ BEGIN
  IF (SELECT max(created_at) FROM appointments) < now() - interval '26 hours' THEN
    RAISE EXCEPTION 'backup is stale';
  END IF;
END $$;
SQL

echo "restore OK in $(( $(date +%s) - START ))s from $LATEST"
dropdb -h "$SCRATCH_HOST" -U restore_tester cliniclite_restore
shred -u /tmp/restore.dump
```

The stale check catches the silent failure where backups "succeed" but contain old data. The scratch environment holds real [**PHI**](/start-here/glossary/#phi), so give it production-grade access controls and delete it afterwards. Schedule it from CI and alert if it fails, as in [security testing in CI](/sdlc/security-in-ci/).

### Ransomware readiness checklist

- Backups in a separate account, with no production identity able to delete them.
- At least one immutable copy (Object Lock compliance mode or Vault Lock), retention longer than your detection time.
- PITR enabled for Postgres and the FHIR store's database, with retention of at least 7 days.
- Backup encryption keys stored in a [**KMS**](/start-here/glossary/#key-management-service-kms) key in the backup account, so losing production does not lose the key.
- Infrastructure as code for the whole stack, so you can rebuild clean clusters rather than trusting infected ones (see [infrastructure as code](/cloud/infrastructure-as-code/)).
- [**MFA**](/start-here/glossary/#mfa) on every human cloud account, and break-glass credentials stored offline.
- Alerts on backup deletion attempts, Object Lock changes and mass object deletions.
- A tested restore in the last 30 days, with the measured RTO written down.
- A ransomware runbook and a tabletop on it within the last six months (see [incident response](/detection/incident-response/)).
- A decision, made calmly in advance with counsel, on who decides about contacting law enforcement and insurers.

## Common mistakes

- *Backups in the same blast radius.* Same account, same credentials, same region means one compromise loses everything.
- *Never restoring.* Teams discover missing tables, wrong encryption keys or forgotten extensions during the real disaster.
- *Retention shorter than dwell time.* Attackers often sit in a network for weeks. If you keep 7 days of backups, every copy may already contain their changes.
- *Forgetting non-database data.* Uploaded documents, FHIR binaries, secrets, DNS and IdP configuration all need recovery plans.
- *Restoring over production.* You destroy evidence and risk restoring the same compromise. Restore beside it, verify, then switch.
- *Ignoring retention rules.* Backups contain PHI and are subject to deletion requests and retention limits; see [data retention, deletion and backups](/data/retention-deletion-backups/).

## Try it yourself

1. Run Postgres locally with WAL archiving: `mkdir -p archive && docker run -d --name pg -e POSTGRES_PASSWORD=dev -v "$PWD/archive:/archive" postgres:17 -c wal_level=replica -c archive_mode=on -c "archive_command=cp %p /archive/%f" -c archive_timeout=60`.
2. Take a base backup: `docker exec -u postgres pg pg_basebackup -D /archive/base -Fp -X stream`.
3. Create a table, insert rows, note the time with `SELECT now();`, then wait a minute and `DROP` the table.
4. Restore into a second container: copy `archive/base` to a new data directory, add `restore_command = 'cp /archive/%f %p'` and `recovery_target_time = '<the time you noted>'` to `postgresql.auto.conf`, create an empty `recovery.signal` file, and start Postgres on that directory. Confirm your table is back.
5. Time the whole process. Compare it with the RTO you would promise a clinic.

## Key terms

- [**Backup**](/start-here/glossary/#backup): a copy of data you can restore from.
- [**Disaster recovery**](/start-here/glossary/#disaster-recovery): the plan and capability to restore service after a major failure.
- [**Recovery point objective (RPO)**](/start-here/glossary/#recovery-point-objective-rpo): the maximum data loss you accept, in time.
- [**Recovery time objective (RTO)**](/start-here/glossary/#recovery-time-objective-rto): the maximum downtime you accept.
- [**Immutable backup**](/start-here/glossary/#immutable-backup): a backup that cannot be altered or deleted until its retention ends.
- [**Write-ahead log (WAL)**](/start-here/glossary/#write-ahead-log-wal): Postgres's record of every change, written before the change is applied.
- [**Point-in-time recovery (PITR)**](/start-here/glossary/#point-in-time-recovery-pitr): restoring a database to an exact past moment.
- [**Ransomware**](/start-here/glossary/#ransomware): malware or attacks that encrypt or delete data to extort payment.
- [**Availability**](/start-here/glossary/#availability): systems and data being usable when needed.

## Go deeper

- [PostgreSQL: continuous archiving and point-in-time recovery](https://www.postgresql.org/docs/current/continuous-archiving.html)
- [Amazon S3 Object Lock](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html)
- [Amazon RDS: point-in-time recovery](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_PIT.html)
- [NIST SP 800-34 Rev. 1, Contingency Planning Guide](https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final)
- [HHS: HIPAA Security Rule guidance](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [CIS Critical Security Controls (Control 11: Data Recovery)](https://www.cisecurity.org/controls)
