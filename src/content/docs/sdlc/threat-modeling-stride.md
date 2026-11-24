---
title: Threat modeling with STRIDE
description: A full worked threat model of the ClinicLite telehealth app, from a data flow diagram with trust boundaries to a STRIDE table with mitigations and risk ratings.
sidebar:
  order: 1
---

Threat modeling is the habit of asking "what could go wrong?" on purpose, before an attacker asks it for you. This page walks through a complete threat model of ClinicLite using STRIDE, so you can repeat it on your own app in an afternoon.

## Why it matters

Before a family moves into a new house, a sensible parent walks through it once with a child's eyes. Where are the stairs, the sockets, the cleaning cupboard, the pool gate? They do not fix everything. They find the three things that would actually hurt someone and deal with those first.

A [**threat model**](/start-here/glossary/#threat-model) is that walk-through for software. You draw how data moves, mark where it crosses from "things you trust" into "things you do not", and ask a fixed set of questions at each spot. The output is a short list of [**threats**](/start-here/glossary/#threat) (bad things that could happen), what you will do about each, and how worried you are.

The payoff is timing. A missing tenant check found on a whiteboard costs ten minutes. The same flaw found after launch, in a telehealth app holding [**PHI**](/start-here/glossary/#phi), costs an incident, a disclosure and a lot of trust. Threat modeling is the cheapest security work you will ever do.

## How it works

### The four questions

The Threat Modeling Manifesto (2020), written by a group of practitioners, boils the whole practice down to four questions:

1. *What are we working on?* Draw the system.
2. *What can go wrong?* Use a structured prompt, such as STRIDE, to find threats.
3. *What are we going to do about it?* Pick a mitigation, accept the risk, or remove the feature.
4. *Did we do a good enough job?* Review the result, and revisit when the design changes.

### Draw a data flow diagram

A [**data flow diagram**](/start-here/glossary/#data-flow-diagram) (DFD) uses four kinds of shape: *external entities* (people or systems you do not control), *processes* (your code), *data stores* (databases, buckets, queues) and *data flows* (arrows). Then you draw [**trust boundaries**](/start-here/glossary/#trust-boundary): lines where data passes between areas with different levels of trust, such as the internet and your cluster. Most threats live on those lines. The [attack surface page](/foundations/attack-surface/) goes deeper on boundaries.

### Apply STRIDE per element

[**STRIDE**](/start-here/glossary/#stride) is a mnemonic for six threat categories, each the opposite of a property you want:

| Letter | Threat | Violates | Plain-English question |
|---|---|---|---|
| S | Spoofing | [**Authentication**](/start-here/glossary/#authentication) | Can someone pretend to be another user or service? |
| T | Tampering | [**Integrity**](/start-here/glossary/#integrity) | Can someone change data or code they should not? |
| R | Repudiation | [**Non-repudiation**](/start-here/glossary/#non-repudiation) | Can someone do something and later deny it? |
| I | Information disclosure | [**Confidentiality**](/start-here/glossary/#confidentiality) | Can someone read data they should not? |
| D | Denial of service | [**Availability**](/start-here/glossary/#availability) | Can someone stop the system working? |
| E | Elevation of privilege | [**Authorization**](/start-here/glossary/#authorization) | Can someone gain powers they were not given? |

Not every letter fits every element. A common shortcut, called STRIDE-per-element, says: external entities get S and R; processes get all six; data stores get T, I and D (plus R if the store is a log); data flows get T, I and D. That keeps the exercise focused.

### Rate the risk

For each threat, estimate [**likelihood**](/start-here/glossary/#likelihood) (how easy and attractive it is) and [**impact**](/start-here/glossary/#impact) (how bad it would be). Combine them into a simple High / Medium / Low [**risk**](/start-here/glossary/#risk). The [risk matrix page](/foundations/threats-vulnerabilities-risk/) explains the scoring. Precision is not the goal; ordering the work is.

## A worked example

### Question 1: what are we working on?

ClinicLite lets patients book appointments, join video visits, message clinicians, see lab results and receive prescriptions. Several clinics share one deployment. After each visit, an LLM drafts a visit summary for the clinician to approve.

```text
  INTERNET (untrusted)   |  CLUSTER (trusted, private network)
                         |
 +-----------+   HTTPS   |  +----------+  HTTPS   +-------------+  SQL   +-----------+
 | Patient   | ----------+> | Next.js  | -------> | FastAPI API | -----> | Postgres  |
 | browser   | <---------+- | frontend | <------- |    (P1)     | <----- |   (DS1)   |
 +-----------+           |  +----------+   JWT    +-------------+        +-----------+
                         |                          ^   |     |
 +-----------+  HTTPS    |                          |   |     | FHIR REST
 | Clinician | ----------+--------------------------+   |     v
 | browser   |  + MFA    |                              |   +-------------+
 +-----------+           |                              |   | FHIR server |
                         |                              |   |   (DS2)     |
                         |                              |   +-------------+
=========================+==============================|========================
  THIRD PARTIES (semi-trusted)                          |
                                                        |
 +-------------------+   HTTPS, de-identified text      |
 | LLM provider API  | <--------------------------------+
 +-------------------+                                  |
 +-------------------+   HTTPS: API calls out,          |
 | Video vendor      | <------------------------------->+
 +-------------------+   signed webhooks in

 Trust boundaries:  |  internet <-> cluster      ===  cluster <-> third parties
```

### Question 2: what can go wrong?

We walk each element in turn. Risk is H / M / L.

#### External entity: patient and clinician browsers

| STRIDE | Threat | Mitigation | Risk |
|---|---|---|---|
| S | Attacker logs in as a clinician with a phished password | [**MFA**](/start-here/glossary/#mfa) required for clinicians, passkeys offered | H |
| S | Patient account takeover via [**credential stuffing**](/start-here/glossary/#credential-stuffing) | Rate limit login, breached-password check | M |
| R | Clinician denies editing a prescription | Append-only [**audit log**](/start-here/glossary/#audit-log) with user, time, before/after | M |

#### Process P1: FastAPI API

| STRIDE | Threat | Mitigation | Risk |
|---|---|---|---|
| S | Forged or expired JWT accepted | Verify `alg`, `iss`, `aud`, `exp` against the IdP keys | H |
| T | Patient sets `clinic_id` in a request body to write into another clinic | Derive tenant from the token, never the body | H |
| R | Admin actions not attributable | Audit log every write with actor ID | M |
| I | Patient reads another patient's labs by changing an ID ([**IDOR**](/start-here/glossary/#idor)) | Object-level checks on every route, tested | H |
| D | Huge file upload or slow LLM call exhausts workers | Body size limits, timeouts, per-user rate limits | M |
| E | Patient calls a clinician-only endpoint | Role check as a dependency on every router | H |

#### Data store DS1: Postgres

| STRIDE | Threat | Mitigation | Risk |
|---|---|---|---|
| T | [**SQL injection**](/start-here/glossary/#sql-injection) changes records | Parameterised queries only, app role without DDL rights | M |
| I | Query forgets `WHERE clinic_id = ...` and leaks across tenants | Postgres row-level security as a second wall | H |
| I | Backup snapshot copied out | Encrypted backups, restricted IAM on snapshots | M |
| D | Runaway query locks tables | Statement timeout on the app role | L |

#### Data store DS2: FHIR server

| STRIDE | Threat | Mitigation | Risk |
|---|---|---|---|
| T | API writes to the wrong patient compartment | Server-side compartment scoping, not client filtering | H |
| I | FHIR server reachable from the internet | Cluster-internal only, NetworkPolicy, mTLS from P1 | M |

#### Data flows to third parties

| STRIDE | Threat | Mitigation | Risk |
|---|---|---|---|
| I | Full visit transcript with names sent to the LLM provider | De-identify first, signed BAA, egress allowlist | H |
| T | [**Prompt injection**](/start-here/glossary/#prompt-injection) in a patient message alters the summary | Clinician must approve; summary cannot trigger actions | M |
| T | Forged video-vendor [**webhook**](/start-here/glossary/#webhook) marks a visit complete | Verify HMAC signature and timestamp | M |

### Question 3: what are we going to do about it?

Sort by risk. The H rows become tickets for this sprint, each with an owner and a test that proves the fix. M rows go on the backlog with a date. For L rows you can *accept* the risk, leaving it as [**residual risk**](/start-here/glossary/#residual-risk): write down that you chose not to fix it, and why. An accepted risk that is written down is a decision; one that is forgotten is a surprise.

### Question 4: did we do a good enough job?

Ask someone who did not draw the diagram to poke at it. Check that every arrow crossing a boundary has at least one row. Then put a calendar reminder to revisit the model when a new element appears, such as a new vendor, a mobile app or a new data store.

## Common mistakes

- *Boiling the ocean.* Trying to model every microservice at once produces a 40-page document nobody reads. Model one feature or one flow at a time.
- *No trust boundaries on the diagram.* Without boundaries you cannot see where input becomes untrusted, which is where most threats sit.
- *Threats with no owner.* A table of threats with no names and dates is a list of future incidents. Every H row needs a person and a ticket.
- *Treating it as a one-off.* The model goes stale the day you add an integration. Revisit it in design review for any change that adds a boundary.
- *Only thinking about outsiders.* Insiders, a compromised vendor and a buggy deploy are all valid sources of threats. See [who attacks and why](/foundations/threat-actors/).
- *Confusing mitigations with hopes.* "We'll be careful" is not a mitigation. A mitigation is a control you can point to in code, config or process.

## Try it yourself

1. Pick one ClinicLite-style feature in your own app, such as "patient uploads a photo of a rash".
2. Draw its DFD in ASCII or on paper: entities, processes, stores, flows, and at least one trust boundary.
3. Apply STRIDE-per-element and write at least one threat per applicable letter.
4. Rate each H / M / L and pick the top three to fix.
5. Optional: run OWASP Threat Dragon (free, runs locally) and recreate the diagram there to compare.

Then read [secure code review](/sdlc/secure-code-review/) and check whether your top threats would be caught in review.

## Key terms

- [**Threat model**](/start-here/glossary/#threat-model): a structured answer to "what could go wrong, and what will we do?"
- [**STRIDE**](/start-here/glossary/#stride): six threat categories used as prompts.
- [**Data flow diagram**](/start-here/glossary/#data-flow-diagram): a picture of entities, processes, stores and flows.
- [**Trust boundary**](/start-here/glossary/#trust-boundary): a line where trust level changes.
- [**Threat**](/start-here/glossary/#threat): something bad that could happen.
- [**Risk**](/start-here/glossary/#risk): likelihood combined with impact.
- [**Residual risk**](/start-here/glossary/#residual-risk): what remains after mitigations.

## Go deeper

- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html)
- [OWASP Threat Dragon](https://owasp.org/www-project-threat-dragon/)
- [Microsoft: Threat Modeling Tool and STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [MITRE CWE](https://cwe.mitre.org/)
