---
title: Incident response
description: The phases of incident response as described in NIST SP 800-61 Rev. 3 (2025) and the classic model, with a runbook template and a full tabletop exercise for ClinicLite.
sidebar:
  order: 3
---

When an alert turns out to be real, the next few hours decide how bad the damage gets. This page gives you a model for those hours, a runbook template to fill in before you need it, and a tabletop exercise to rehearse with your team.

## Why it matters

Think of a kitchen fire. The restaurant that has practised knows who grabs the extinguisher, who calls the fire service, who gets customers out, and that you never throw water on burning oil. The restaurant that has not practised does all of those things at once, badly, while arguing.

[**Incident response**](/start-here/glossary/#incident-response) is that practised plan for security events. A security *incident* is an event that actually harms, or threatens to harm, the [**confidentiality**](/start-here/glossary/#confidentiality), integrity or [**availability**](/start-here/glossary/#availability) of your systems or data. In a health app, an incident might mean patients' records were read by a stranger, or clinicians cannot see today's appointments. Both have legal deadlines attached, and both are made worse by panic.

The good news: a small team with a one-page plan and one rehearsal responds far better than a large team improvising.

## How it works

### The classic phases

Most teams learn incident response as six phases, often remembered as PICERL:

1. *Preparation.* Contacts, access, tools, logs, runbooks and practice, all set up before anything happens.
2. *Identification (detection and analysis).* Is this real? What is affected? How severe?
3. [**Containment**](/start-here/glossary/#containment). Stop the bleeding: disable an account, revoke keys, isolate a pod, block an IP. Short-term first, then longer-term fixes that hold while you investigate.
4. [**Eradication**](/start-here/glossary/#eradication). Remove the cause: the backdoor, the malicious dependency, the attacker's persistence, the vulnerable code.
5. *Recovery.* Restore service safely, often from known-good builds and [backups](/detection/backups-disaster-recovery/), and watch closely for the attacker's return.
6. *Lessons learned.* A blameless review within two weeks: what happened, what helped, what to change.

### NIST SP 800-61 Rev. 3 (2025) and CSF 2.0

NIST's incident response guide, SP 800-61 Rev. 3 (April 2025), replaced the 2012 Rev. 2 life cycle diagram. It now treats incident response as part of overall risk management and organises recommendations around the six Functions of the [NIST CSF 2.0 (2024)](/standards/nist-iso-soc2/). The classic phases still fit inside it:

```text
  CSF 2.0 Function        what it means for incidents        classic phase
+-------------------+  --------------------------------  ------------------+
| Govern            |  roles, policy, legal duties          Preparation     |
| Identify          |  know assets, risks; improve           Preparation /   |
|                   |  from lessons learned                  Lessons learned |
| Protect           |  controls that reduce incidents        Preparation     |
+-------------------+  --------------------------------  ------------------+
| Detect            |  find and analyse anomalies            Identification  |
| Respond           |  manage, analyse, contain,             Containment,    |
|                   |  report, communicate                   Eradication     |
| Recover           |  restore and communicate               Recovery        |
+-------------------+  --------------------------------  ------------------+
```

The practical message of Rev. 3: incident response is not a separate team's emergency hobby. Preparation lives in your everyday security work, and lessons learned feed back into what you protect and monitor.

### Roles, even on a team of four

Name these before an incident, with a backup for each:

- *Incident commander.* Runs the response, makes calls, keeps the timeline. Does not do hands-on fixing.
- *Technical lead.* Investigates and contains.
- *Communications lead.* Talks to staff, customers (clinics), and with counsel, regulators.
- *Scribe.* Writes down every action with a UTC timestamp. This record becomes your evidence and your report.

### Severity levels

| Level | Example | Response |
| --- | --- | --- |
| SEV1 | Confirmed PHI exposure, or ransomware | All hands, counsel engaged, clock starts on notification duties |
| SEV2 | Compromised account, no data access yet | Same-day response, IC assigned |
| SEV3 | Suspicious but contained activity | Investigate within one business day |

### Breach notification, at overview level

Some incidents trigger legal duties to tell people. [**Breach notification**](/start-here/glossary/#breach-notification) rules differ by country and change over time, so get legal advice early in any SEV1. At a high level:

- *United States.* The HIPAA Breach Notification Rule (45 CFR 164.400-414) requires covered entities to notify affected individuals without unreasonable delay and no later than 60 days after discovery, plus HHS, and the media for large breaches. A [**business associate**](/start-here/glossary/#business-associate-agreement-baa) like ClinicLite must notify the covered entity (the clinic). States add their own laws. Health apps outside HIPAA may fall under the FTC Health Breach Notification Rule.
- *India.* The DPDP Act 2023 and DPDP Rules 2025 require notifying the Data Protection Board and affected individuals, with a fuller report to the Board within 72 hours. CERT-In directions (2022) require reporting certain cyber incidents within 6 hours. See [DPDP and ABDM](/healthcare/dpdp-abdm/).
- *European Union.* GDPR requires notifying the supervisory authority within 72 hours where feasible.

Your runbook should list who decides whether an incident is a notifiable breach, and how to reach counsel at 2 a.m.

## A worked example

A [**runbook**](/start-here/glossary/#runbook) is a step-by-step guide for one type of incident. Here is the version most teams start with.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```md
# VULNERABLE
## Account compromise runbook
1. Investigate the alert.
2. Fix the problem.
3. Tell people if needed.
```

Every step is a wish. Nobody knows who "people" are, what "fix" means, or where evidence goes. Under stress, vague steps produce exactly the wrong actions, such as deleting the attacker's pod before anyone copies its logs.

```md
# FIXED
## Runbook: suspected clinician account compromise
Owner: security lead | Last tested: 2026-10 tabletop | Severity default: SEV2

### Trigger
- Alert "Many failed logins followed by success" or "Bulk PHI reads by one user"
- Report from a clinic that a user did not perform an action

### First 15 minutes
1. Open an incident channel #inc-YYYYMMDD-short-name; assign IC, tech lead, scribe.
2. Scribe starts the timeline doc (UTC times, who did what).
3. Preserve evidence BEFORE changes: export the user's security events for the last
   30 days from the SIEM; save auth provider logs; see /detection/forensics/.

### Contain
4. Revoke all sessions and refresh tokens for the user in the identity provider.
5. Disable the account; do not delete it.
6. If API keys or service tokens were reachable, rotate them (see secrets runbook).

### Scope
7. Query phi_read events for the user since the first suspicious login.
   Record: patient IDs, record types, export jobs, LLM summary requests.
8. Check for persistence: new MFA devices, new API keys, role changes, new invites.

### Decide
9. If any PHI was viewed or exported by the attacker: raise to SEV1, page counsel,
   start the breach assessment (owner: CEO + counsel).

### Recover
10. Re-enable the account only after identity re-verification with the clinic admin,
    password reset and fresh MFA enrolment.
11. Add heightened monitoring on the account for 30 days.

### Close
12. Lessons-learned review within 10 business days; file action items with owners.

### Contacts
- Counsel: (name, phone) | Cloud support: (plan, case URL) | Clinic admin list: (link)
```

Keep one runbook per common scenario: account compromise, leaked secret, ransomware, lost laptop, malicious dependency, and LLM data leakage. Store them where you can reach them if your main systems are down, such as a printed copy or a separate cloud account.

### A tabletop exercise for ClinicLite

A [**tabletop exercise**](/start-here/glossary/#tabletop-exercise) is a rehearsal around a table, with no systems touched. A facilitator reads out a scenario in stages called [**injects**](/start-here/glossary/#inject), and the team talks through what they would do. Book 90 minutes, invite engineering, the founder, support and (ideally) counsel.

*Ground rules.* No blame. Answer with what you would really do today, not what you wish you could do. The scribe records gaps.

*Inject 1, Tuesday 02:14 UTC.* The SIEM pages: "Many failed logins followed by success" for Dr. Mehta, a clinician at Harbour Clinic. The source IP is in a country where the clinic has no staff.
Questions: Who is paged? Who becomes incident commander? What severity do you assign? What do you look at first?

*Inject 2, 02:40.* Logs show the session read 1,900 patient lab results through the FHIR API in 20 minutes and requested 40 LLM visit summaries. Normal for Dr. Mehta is about 30 reads a day.
Questions: Is this now SEV1? What do you contain first, and how, without destroying evidence? Who has access to revoke sessions in the identity provider at 3 a.m.?

*Inject 3, 03:05.* Dr. Mehta's account added a second MFA device at 02:16.
Questions: What other persistence could exist? How do you check for new API keys, invites or role changes?

*Inject 4, 08:30.* Harbour Clinic's practice manager emails support: "A patient says they got a text message quoting their lab results. Is something wrong?"
Questions: Who replies, and what can you say? Who decides whether this is a notifiable breach? What do you owe the clinic as their business associate, and by when?

*Inject 5, 11:00.* A journalist emails asking for comment on "a data leak at ClinicLite".
Questions: Who speaks? What is the holding statement? How do you stop staff posting about it?

*Inject 6, day 3.* The investigation finds the password was reused from an unrelated breached site, and ClinicLite did not enforce MFA for clinicians at Harbour Clinic.
Questions: What is eradication here? What changes product-wide? What goes in the lessons-learned report?

*Debrief (20 minutes).* List every moment someone said "I don't know" or "we'd have to check". Each becomes an action item with an owner and a date. Typical outputs: enforce MFA for all clinicians, add the MFA-device-added detection, write the counsel contact into the runbook, and test that two people can revoke sessions.

## Common mistakes

- *Destroying evidence while containing.* Deleting pods or reimaging servers before copying logs erases what you need to scope the breach. Snapshot first, as described in [forensics basics](/detection/forensics/).
- *Using a compromised channel.* If the attacker may be in your email or chat, coordinate somewhere else.
- *Everyone fixing, nobody leading.* Without an incident commander, two engineers make conflicting changes. Name one person.
- *No timeline.* Regulators, clinics and your own review need a timestamped record. Assign a scribe from minute one.
- *Missing the notification clock.* Legal deadlines usually run from discovery. Engage counsel as soon as PHI exposure is plausible.
- *Blameful reviews.* If people fear blame, they hide mistakes, and the same incident happens again.
- *Runbooks never tested.* A runbook that has not been exercised usually has a broken step. Run a tabletop at least twice a year.

## Try it yourself

1. Copy the fixed runbook template and fill in real names, tools and contacts for your own app.
2. Run the ClinicLite tabletop with two or three colleagues, swapping in your own product details. Time-box it to 90 minutes.
3. Write down every gap the team found, and turn the top three into tickets.
4. As a technical drill, on a local kind or minikube cluster, practise the containment step: revoke a test user's sessions in your local auth setup and confirm their old token stops working.

## Key terms

- [**Incident response**](/start-here/glossary/#incident-response): the planned process for handling security incidents.
- [**Containment**](/start-here/glossary/#containment): actions that stop an incident spreading or getting worse.
- [**Eradication**](/start-here/glossary/#eradication): removing the root cause and the attacker's footholds.
- [**Runbook**](/start-here/glossary/#runbook): step-by-step instructions for handling one kind of event.
- [**Tabletop exercise**](/start-here/glossary/#tabletop-exercise): a discussion-based rehearsal of an incident.
- [**Inject**](/start-here/glossary/#inject): a new piece of scenario information given during an exercise.
- [**Breach notification**](/start-here/glossary/#breach-notification): the legal duty to tell regulators or people about certain breaches.
- [**Business associate**](/start-here/glossary/#business-associate-agreement-baa): a vendor handling PHI for a HIPAA covered entity, under a BAA.
- [**Confidentiality**](/start-here/glossary/#confidentiality) and [**availability**](/start-here/glossary/#availability): two of the properties an incident can harm.

## Go deeper

- [NIST SP 800-61 Rev. 3, Incident Response Recommendations (2025)](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [HHS: HIPAA Breach Notification Rule](https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html)
- [MeitY: Digital Personal Data Protection](https://www.meity.gov.in/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [AWS Security Incident Response Guide](https://docs.aws.amazon.com/whitepapers/latest/aws-security-incident-response-guide/welcome.html)
