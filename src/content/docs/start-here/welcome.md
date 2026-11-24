---
title: Welcome
description: Who Security 101 is for, what "security" means here, the 16-level learning path with time estimates, and how to use every page.
sidebar:
  order: 1
---

Security 101 is a course for builders who have shipped software but never had to think hard about attackers. It teaches security the way you would learn a new framework: one idea at a time, each one tied to code you could write tomorrow.

## Who this site is for

Picture a founder building a healthcare app. The backend is FastAPI, the frontend is Next.js, data lives in Postgres and a FHIR server (a standard API for health records), everything runs on Kubernetes in a cloud account, and there is a shiny AI feature that sends text to a large language model. The founder is sharp and technical, but words like "threat model", "IDOR" or "least privilege" sound like someone else's job.

If that sounds like you, you are the reader. You do not need a security background. You do need to be comfortable reading Python and TypeScript, running Docker, and poking at an HTTP API with `curl`.

Throughout the site we use one running example: *ClinicLite*, a fictional telehealth app. ClinicLite has patients, clinicians, appointments, video visits, secure messages, lab results and prescriptions. It serves many clinics from one deployment (it is multi-tenant), and it has an LLM feature that drafts a visit summary after each call. Every concept on this site gets applied to ClinicLite, so by the end you will have mentally secured a realistic app from the database up.

## What "security" means here

On this site, security means one practical thing: *the system keeps doing what it promised, for the right people, even when someone is actively trying to make it do something else.*

That definition has three parts worth noticing:

- *What it promised.* Patients' records stay private, lab results are not silently altered, and the app is up when a patient needs a visit. The site calls these [**confidentiality**](/start-here/glossary/#confidentiality), [**integrity**](/start-here/glossary/#integrity) and [**availability**](/start-here/glossary/#availability), and the [CIA triad page](/foundations/cia-triad/) explains them properly.
- *For the right people.* A clinician at Clinic A must not see Clinic B's patients. Most real-world breaches are not clever cryptography failures; they are "the server let the wrong person do the right action".
- *Even when someone is trying.* Normal bugs happen by accident. Security bugs are found on purpose, by people who read your API more carefully than you did. That shift in thinking is the subject of the [security mindset page](/start-here/security-mindset/).

Security is not a product you buy or a box you tick. It is a set of habits, controls and evidence. You will also learn how it differs from [**compliance**](/start-here/glossary/#compliance) (meeting a written rule) and [**privacy**](/start-here/glossary/#privacy) (respecting how people's data is used), in [Security vs compliance vs privacy](/foundations/security-compliance-privacy/).

## The learning path

The site is split into 16 levels, numbered 0 to 15. Earlier levels give you vocabulary and mental models; later levels apply them to specific layers of ClinicLite. The time estimates assume you read carefully and do the "Try it yourself" exercise on each page. Skimming takes about a third of the time.

| Level | Section | What it covers | Time | Start here |
| --- | --- | --- | --- | --- |
| 0 | Start here | How the site works, the security mindset, the glossary | 1-2 hours | [Welcome](/start-here/welcome/) |
| 1 | Foundations | CIA triad, threats and risk, attack surface, core principles, threat actors, compliance vs privacy | 5-7 hours | [The CIA triad](/foundations/cia-triad/) |
| 2 | Systems | Linux processes and permissions, networking, HTTP, TLS, the browser as a security boundary | 6-8 hours | [Linux processes and permissions](/systems/linux-processes-permissions/) |
| 3 | Crypto | Encoding vs hashing vs encryption, symmetric and asymmetric crypto, passwords, tokens, key management | 7-9 hours | [Encoding, hashing, encryption](/crypto/encoding-hashing-encryption/) |
| 4 | Identity | Authentication vs authorization, MFA and passkeys, sessions and JWTs, OAuth and OIDC, authorization models | 8-10 hours | [Authentication vs authorization](/identity/authn-vs-authz/) |
| 5 | Web | Injection, XSS, CSRF, SSRF, access control, file upload, misconfiguration, race conditions, rate limiting | 12-15 hours | [Injection](/web/injection/) |
| 6 | API | OWASP API Security Top 10 (2023), input validation, error handling, webhooks, GraphQL and FHIR APIs | 5-7 hours | [OWASP API Top 10](/api/owasp-api-top-10/) |
| 7 | Data | Classification, encryption at rest and in transit, database security, logging, retention, privacy by design | 6-8 hours | [Data classification](/data/data-classification/) |
| 8 | Secure SDLC | Threat modeling with STRIDE, code review, scanners, supply chain, secrets, security in CI | 7-9 hours | [Threat modeling with STRIDE](/sdlc/threat-modeling-stride/) |
| 9 | Cloud | Shared responsibility, cloud IAM, network segmentation, containers, Kubernetes, IaC, environment separation | 8-10 hours | [Shared responsibility](/cloud/shared-responsibility/) |
| 10 | Detection and response | Logging and alerting, SIEM, incident response, forensics, backups and disaster recovery | 6-8 hours | [Logging and monitoring](/detection/logging-monitoring/) |
| 11 | Offensive | What a pentest is, recon, Burp Suite and ZAP, CVSS, bug bounties, red/blue/purple teams | 6-8 hours | [What is pentesting](/offensive/what-is-pentesting/) |
| 12 | AI | OWASP Top 10 for LLM Applications (2025), prompt injection, data leakage, agent security, LLM red-teaming | 5-7 hours | [OWASP LLM Top 10](/ai/owasp-llm-top-10/) |
| 13 | Healthcare | Why healthcare is a target, HIPAA Security Rule, India's DPDP Act and ABDM, FHIR security, patient identity, lab results | 6-8 hours | [Why healthcare is a target](/healthcare/why-healthcare/) |
| 14 | Standards and programs | OWASP ASVS, NIST CSF / ISO 27001 / SOC 2, CIS Benchmarks, a 90-day startup plan, claiming "secure" honestly | 5-6 hours | [OWASP ASVS](/standards/owasp-asvs/) |
| 15 | Capstone | Securing ClinicLite end to end, plus a self-assessment quiz for every level | 4-6 hours | [End-to-end walkthrough](/capstone/end-to-end-walkthrough/) |

All together that is roughly 100-130 hours, or about three months at an evening or two per week. You do not need to go in order after Level 1. If you are about to add OAuth to your app this week, jump to [OAuth and OIDC](/identity/oauth-oidc/) and come back later.

:::tip[A suggested order if you are short on time]
Do Levels 0 and 1 fully. Then read Identity (4), Web (5) and Data (7), because broken access control and leaked data cause most real damage in apps like ClinicLite. Then do the [capstone walkthrough](/capstone/end-to-end-walkthrough/) and fill gaps from there.
:::

## How every page is structured

Apart from this page and the capstone, every page follows the same seven-part shape, so you always know where to look:

1. *Why it matters.* A story or analogy in plain language. If you only read one section, read this one.
2. *How it works.* The mechanism, often with a small ASCII diagram. This is where new terms are defined.
3. *A worked example.* Real code or config from ClinicLite. Where it makes sense, you see the *vulnerable* version first (clearly marked with a caution box and a `VULNERABLE` comment), then the *fixed* version. Never copy the vulnerable one.
4. *Common mistakes.* The traps builders actually fall into, each explained in a sentence or three.
5. *Try it yourself.* A hands-on exercise on your own machine, your own app, or a deliberately vulnerable lab such as OWASP Juice Shop running locally.
6. *Key terms.* The vocabulary from the page, each linked to the glossary with a one-line reminder.
7. *Go deeper.* Links to authoritative sources: OWASP, NIST, MITRE, official framework and cloud docs.

Some pages add extra sections between "How it works" and "Common mistakes" when a topic needs more room, such as a comparison table or a second example.

## How to use the glossary

Security has a lot of jargon, and the jargon matters because people use it precisely. On this site, *bold text always means a glossary term*, and it is always a link. For example, a [**threat model**](/start-here/glossary/#threat-model) is a structured list of what could go wrong with a system. Click any bold term to jump to its entry in the [glossary](/start-here/glossary/), which is sorted A to Z and gives a short, beginner-friendly definition plus a link to the page that teaches it best.

A term is bolded the first time it appears on each page, not every time. If you forget what something means halfway down a page, the "Key terms" section near the bottom lists them all again.

## How to use the self-assessment quiz

The [self-assessment quiz](/capstone/self-assessment-quiz/) has a short set of questions for each of Levels 0 to 14. Answers are hidden in collapsible blocks so you can test yourself honestly.

Two good ways to use it:

- *Before a level*, to find out what you already know and skip ahead.
- *After a level*, to check that the ideas stuck. If you miss more than a couple of questions, re-read the "How it works" sections for that level and redo one exercise.

The quiz is not graded and nothing is recorded. It exists to make gaps visible to you.

## Ground rules: only test what you own

Several pages teach how attacks work, because you cannot defend against something you do not understand. That knowledge comes with one firm rule.

:::caution[Only test what you own]
Everything on this site is for systems you own or have written permission to test. Testing someone else's system without permission is illegal in most countries, even if you "only looked" and even if you meant well.
:::

In practice that means:

- Practice on your own local apps, on a ClinicLite-style toy you run in Docker, or on labs built to be attacked: OWASP Juice Shop, DVWA, OWASP WebGoat, crAPI, PortSwigger Web Security Academy labs, or Kubernetes Goat on a local kind or minikube cluster.
- Never point a scanner, fuzzer or exploit at a production system you do not control, including your cloud provider's or your identity provider's infrastructure, unless their published policy allows it.
- Never use real patient data in exercises. Generate fake data.
- If you find a real flaw in someone else's product, read [Bug bounties and responsible disclosure](/offensive/bug-bounties-disclosure/) first and report it the right way.

When you hire someone to test your own app, authorization still matters: a [**penetration test**](/start-here/glossary/#penetration-test) runs under written [**rules of engagement**](/start-here/glossary/#rules-of-engagement), which the [pentesting page](/offensive/what-is-pentesting/) explains.

## Where to go next

Start with [The security mindset](/start-here/security-mindset/). It is short, and it changes how you read every page after it. Then move on to [The CIA triad](/foundations/cia-triad/) to begin Level 1.

If you want a feel for the wider field before you start, these are the references this site leans on most:

- The [OWASP Foundation](https://owasp.org/) publishes free, community-built guidance such as the Top 10 lists, the Cheat Sheet Series and ASVS.
- [MITRE ATT&CK](https://attack.mitre.org/) is a public catalogue of how real attackers operate, which you will meet in [Threat actors](/foundations/threat-actors/).
- The [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework) is the most common high-level map of a security program, covered in Level 14.
