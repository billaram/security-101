---
title: Why healthcare is a target
description: Why attackers go after health apps and hospitals, and what that means for how you build ClinicLite.
sidebar:
  order: 1
---

Healthcare software is attacked more often, and with worse consequences, than most other kinds of software. This page explains the five reasons why, and turns each one into a design decision for ClinicLite.

## Why it matters

Picture two break-ins on the same street. One is at a shoe shop: the thief takes some stock, the owner files an insurance claim, and the shop opens the next day. The other is at a pharmacy that also runs the town's only dialysis unit: the thief does not even want the drugs, he just chains the doors shut and demands money to unlock them. Patients are waiting outside.

That second break-in is what attacks on healthcare look like. The data is unusually valuable, the systems are unusually fragile, and the cost of downtime is measured in delayed treatment rather than lost revenue. Attackers know that a clinic under pressure is more likely to pay, and more likely to have cut corners.

You might think "I am a small telehealth startup, not a hospital". But ClinicLite connects to clinics, labs and pharmacies. If you are the easiest door into that network, you are the target. And regulators in the US and India treat you as responsible for the health data you hold, whatever your size (see [the HIPAA page](/healthcare/hipaa-security-rule/) and [the DPDP and ABDM page](/healthcare/dpdp-abdm/)).

## How it works

There are five forces that make healthcare different. Each one maps to a part of the [**CIA triad**](/start-here/glossary/#cia-triad): keeping data secret, keeping it correct, and keeping it available.

```text
  +---------------------+      +-----------------------+      +----------------------+
  | 1. Records are      |      | 2. Downtime hurts     |      | 3. Old devices and   |
  |    valuable forever |      |    patients           |      |    systems stay      |
  |  (confidentiality)  |      |  (availability)       |      |    in service        |
  +---------------------+      +-----------------------+      +----------------------+
             \                            |                            /
              \                           v                           /
               +----------------> +-----------------+ <--------------+
                                  |  ClinicLite and |
               +----------------> |  every clinic   | <--------------+
              /                   |  it connects to |                 \
             /                    +-----------------+                  \
  +---------------------+                                     +----------------------+
  | 4. Many integrations|                                     | 5. Many insiders     |
  |    (labs, pharmacy, |                                     |    with broad access |
  |    EHRs, payers)    |                                     |    (staff, vendors)  |
  +---------------------+                                     +----------------------+
```

### 1. Medical records are valuable, and they never expire

A stolen credit card is cancelled within days. A medical record contains things that cannot be cancelled: your date of birth, your diagnoses, your insurance identifiers, sometimes your national ID number. That makes it useful for identity theft, insurance fraud, buying prescription drugs, and blackmail.

This kind of data is called [**PHI**](/start-here/glossary/#phi), protected health information: health data linked to a person. Because it stays useful for years, a breach keeps causing harm long after you have fixed the bug. That is why [**confidentiality**](/start-here/glossary/#confidentiality) gets so much regulatory attention. The [data classification page](/data/data-classification/) shows how to label PHI in ClinicLite's tables.

### 2. Ransomware turns availability into patient safety

[**Ransomware**](/start-here/glossary/#ransomware) is malicious software that encrypts a victim's files and demands payment for the key. Modern groups also copy the data first and threaten to publish it, so victims face two threats at once.

In most industries, ransomware is a business problem. In healthcare, it is a safety problem. If clinicians cannot see allergies, medication lists or lab results, they either delay care or treat with less information. So [**availability**](/start-here/glossary/#availability) is not a nice-to-have. For ClinicLite, "can the clinician see the last lab result during a video visit?" is a safety question. The [backups and disaster recovery page](/detection/backups-disaster-recovery/) covers restoring fast.

### 3. Legacy devices stay in service for a decade or more

An infusion pump, an imaging machine or a lab analyser can cost as much as a house and is certified in a specific configuration. Clinics keep them for ten or fifteen years. Many run old operating systems that can no longer be patched, and the vendor may forbid changes that would void the certification.

You cannot fix those devices. You can only put walls around them: separate networks, strict rules about what may talk to them, and monitoring. That is [**defense in depth**](/start-here/glossary/#defense-in-depth): several independent layers so one failure is not fatal. See [network segmentation](/cloud/network-segmentation/) for the cloud version.

### 4. Many integrations, each one a door

A typical clinic's software talks to a lab, a pharmacy network, an insurance clearinghouse, a national health exchange, an e-prescribing service and an electronic health record (EHR). Each connection uses its own protocol (often HL7 v2 messages or [**FHIR**](/start-here/glossary/#fhir) APIs) and its own credentials.

Every integration widens your [**attack surface**](/start-here/glossary/#attack-surface), the total set of places an attacker can push input into your system. Integrations are often set up in a hurry, with a shared password and "full access" so the go-live date is met. Attackers love them because they are trusted and rarely watched.

### 5. Insiders: many people, broad access, real curiosity

Hospitals have huge workforces: clinicians, front desk staff, billing teams, contractors, students. Clinical work is unpredictable, so access is often wide open "in case it is needed". The result is that insiders can see far more than they need.

Most insider incidents are not evil masterminds. They are curiosity (looking up a neighbour or a celebrity), mistakes (emailing the wrong patient list), or a staff account taken over by [**phishing**](/start-here/glossary/#phishing). The defence is [**least privilege**](/start-here/glossary/#least-privilege), giving each person and system only the access its job needs, plus an [**audit log**](/start-here/glossary/#audit-log) that someone actually reads.

## A worked example

Let us apply forces 4 and 5 to ClinicLite's database. A partner lab pushes results into ClinicLite through an integration service. Clinicians read patient charts through the API.

Here is how the lab integration was first wired up, the "make the demo work" way.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sql
-- VULNERABLE
-- The lab integration connects as the database owner.
-- One leaked connection string = every table, every clinic, every patient.
CREATE ROLE lab_integration LOGIN PASSWORD 'labpartner2024' SUPERUSER;

-- Clinicians read charts with no record of who looked at what.
CREATE TABLE lab_results (
  id          bigserial PRIMARY KEY,
  clinic_id   bigint NOT NULL,
  patient_id  bigint NOT NULL,
  code        text   NOT NULL,
  value       text   NOT NULL,
  received_at timestamptz NOT NULL DEFAULT now()
);
```

Three problems. The integration has superuser rights, so if its password leaks from the lab's config, an attacker can read or delete everything, including backups stored in the database. The password is weak and shared. And nothing records which clinician viewed which patient, so curious insiders are invisible.

Here is the fixed version.

```sql
-- FIXED
-- 1. The integration can only insert lab results. No reads, no deletes, no DDL.
CREATE ROLE lab_integration LOGIN;   -- password set from a secrets manager, rotated
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM lab_integration;
GRANT INSERT ON lab_results TO lab_integration;
GRANT USAGE ON SEQUENCE lab_results_id_seq TO lab_integration;

-- 2. Every chart view is recorded (append-only for the app role).
CREATE TABLE chart_access_log (
  id          bigserial PRIMARY KEY,
  accessed_at timestamptz NOT NULL DEFAULT now(),
  user_id     bigint NOT NULL,
  clinic_id   bigint NOT NULL,
  patient_id  bigint NOT NULL,
  reason      text   NOT NULL      -- 'scheduled_visit', 'message_reply', 'break_glass'
);
GRANT INSERT ON chart_access_log TO cliniclite_api;
GRANT USAGE ON SEQUENCE chart_access_log_id_seq TO cliniclite_api;

-- 3. A weekly review query: who opened charts of patients they had no visit with?
SELECT l.user_id, l.patient_id, count(*) AS views
FROM chart_access_log l
LEFT JOIN appointments a
  ON a.clinician_id = l.user_id
 AND a.patient_id   = l.patient_id
 AND a.starts_at BETWEEN l.accessed_at - interval '30 days'
                     AND l.accessed_at + interval '7 days'
WHERE a.id IS NULL
  AND l.accessed_at > now() - interval '7 days'
GROUP BY l.user_id, l.patient_id
ORDER BY views DESC;
```

The integration can now only add results. If its credentials leak, the attacker can insert junk (still bad, and worth alerting on) but cannot read anyone's history. The access log turns insider snooping from invisible into reviewable, and the query surfaces "chart opened with no visit" for a human to check. The [database security page](/data/database-security/) goes further with row-level security per clinic.

## Common mistakes

- Treating availability as an ops problem, not a security one. If your threat model only covers data theft, you will not plan for "the API is encrypted and down for three days". Include ransomware and outages in the [STRIDE threat model](/sdlc/threat-modeling-stride/).
- Backups that the attacker can delete. Backups reachable with the same credentials as production are encrypted along with everything else. Keep at least one copy immutable or offline, and test restoring it.
- One shared account per integration partner. A shared login makes it impossible to tell who did what, and impossible to revoke one person. Give each integration its own narrowly scoped identity.
- "Clinicians need everything" as a reason for no limits. Clinical work does need flexibility, but flexibility can be a logged break-glass path rather than silent universal access.
- Logging access but never reading the logs. An audit log no one reviews only helps after the damage. Schedule the review and assign an owner.
- Assuming "we are too small to be targeted". Most attacks are automated and opportunistic. Small health apps are attractive precisely because they hold PHI with fewer defences.

## Try it yourself

On your own machine, with a local Postgres (for example `docker run -e POSTGRES_PASSWORD=dev -p 5432:5432 postgres:16`):

1. Create the vulnerable `lab_integration` role, connect as it with `psql`, and see what you can do: `\dt`, `SELECT` from any table, `DROP TABLE`. Write down the blast radius.
2. Recreate the role the fixed way. Confirm that `INSERT` into `lab_results` works and that `SELECT * FROM lab_results` fails with "permission denied".
3. Create a small `appointments` table, insert a few fake chart views with and without matching appointments, and run the review query. Does it flag the right rows?
4. Bonus: list every integration your app has (or plans to have). For each, write what it can read, what it can write, and how you would revoke it in five minutes.

## Key terms

- [**CIA triad**](/start-here/glossary/#cia-triad): confidentiality, integrity and availability, the three properties security protects.
- [**PHI**](/start-here/glossary/#phi): protected health information, health data that identifies a person.
- [**Confidentiality**](/start-here/glossary/#confidentiality): only the right people can read the data.
- [**Availability**](/start-here/glossary/#availability): the system and data are there when needed.
- [**Ransomware**](/start-here/glossary/#ransomware): malware that encrypts (and often steals) data and demands payment.
- [**Defense in depth**](/start-here/glossary/#defense-in-depth): several independent layers of protection.
- [**FHIR**](/start-here/glossary/#fhir): the modern standard API format for exchanging health records.
- [**Attack surface**](/start-here/glossary/#attack-surface): all the places an attacker can send input to your system.
- [**Phishing**](/start-here/glossary/#phishing): tricking a person into handing over credentials or running malware.
- [**Least privilege**](/start-here/glossary/#least-privilege): give each person or system only the access it needs.
- [**Audit log**](/start-here/glossary/#audit-log): a tamper-resistant record of who did what, and when.

## Go deeper

- [HHS: HIPAA for professionals](https://www.hhs.gov/hipaa/for-professionals/index.html)
- [NIST SP 800-66 Rev. 2 (2024): Implementing the HIPAA Security Rule](https://csrc.nist.gov/pubs/sp/800/66/r2/final)
- [MITRE ATT&CK: Data Encrypted for Impact (T1486)](https://attack.mitre.org/techniques/T1486/)
- [NIST Cybersecurity Framework 2.0 (2024)](https://www.nist.gov/cyberframework)
- [OWASP Top 10 (2021)](https://owasp.org/www-project-top-ten/)
