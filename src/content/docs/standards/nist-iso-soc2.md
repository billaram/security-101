---
title: NIST CSF, ISO 27001 and SOC 2
description: What NIST CSF 2.0 (2024), ISO/IEC 27001:2022 and SOC 2 are, how they differ, and which customers will ask ClinicLite for which.
sidebar:
  order: 2
---

Sooner or later a customer asks "are you SOC 2?" or "do you follow ISO 27001?". This page explains what those names mean, how they relate to NIST's Cybersecurity Framework, and how one set of well-run controls can answer all three.

## Why it matters

Think of a restaurant. A cooking school teaches you how to run a clean kitchen. A health inspector visits and checks against a rulebook. A certificate on the wall tells diners an inspector came and was satisfied. These are three different things, and diners mostly care about the certificate.

Security frameworks work the same way. NIST CSF is like the cooking school: guidance on what a good program covers. ISO/IEC 27001 is a rulebook you can be *certified* against. SOC 2 is a report an independent auditor writes after checking your controls. Your buyers, especially hospitals, insurers and large clinic groups, mostly care about the certificate or report, because it saves them from auditing you themselves.

For ClinicLite, these documents decide deals. A clinic chain's procurement team may not read your code, but they will read your SOC 2 report. Knowing which framework a buyer means, and what it costs, keeps you from spending a year on the wrong one.

## How it works

All three are about [**security controls**](/start-here/glossary/#security-control): the safeguards, technical or procedural, that reduce [**risk**](/start-here/glossary/#risk). MFA is a control. So is a quarterly access review, or a written [**incident response**](/start-here/glossary/#incident-response) plan. The frameworks differ in who wrote them, whether anyone checks you, and what you get at the end.

### NIST CSF 2.0 (2024)

The [**NIST Cybersecurity Framework (CSF)**](/start-here/glossary/#nist-cybersecurity-framework-csf) is free guidance from the US National Institute of Standards and Technology. Version 2.0, published in 2024, organises security outcomes into six *functions*:

```text
                         +-----------+
                         |  GOVERN   |  strategy, roles, policy, supply chain risk
                         +-----+-----+
                               |
   +----------+  +---------+  +---------+  +---------+  +---------+
   | IDENTIFY |->| PROTECT |->| DETECT  |->| RESPOND |->| RECOVER |
   +----------+  +---------+  +---------+  +---------+  +---------+
   know assets   prevent      notice       contain      restore and
   and risks     harm         attacks      and fix      learn
```

Govern is new in 2.0. It sits above the other five because decisions about risk appetite, ownership and policy shape everything else. Each function breaks into categories (for example `PR.AA` covers identity management, authentication and access control) and subcategories. Nobody certifies you against CSF. You use it to describe where you are (a current profile) and where you want to be (a target profile).

### ISO/IEC 27001:2022

[**ISO/IEC 27001**](/start-here/glossary/#isoiec-27001) is an international standard for running an [**information security management system (ISMS)**](/start-here/glossary/#information-security-management-system-isms). An ISMS is not software. It is the management loop: define scope, assess risks, choose controls, run them, measure, and improve. The main clauses (4 to 10) describe that loop and are mandatory.

Annex A is a catalogue of 93 controls in four themes: organisational (37), people (8), physical (14) and technological (34). You do not have to implement all 93. You must decide for each one whether it applies, and record the decision and reasoning in a [**Statement of Applicability**](/start-here/glossary/#statement-of-applicability). A cloud-only startup might mark many physical controls as handled by its cloud provider, citing the [**shared responsibility model**](/start-here/glossary/#shared-responsibility-model).

An accredited certification body audits you and, if you pass, issues a certificate valid for three years, with surveillance audits in between. That certificate is a public, yes-or-no statement.

### SOC 2

[**SOC 2**](/start-here/glossary/#soc-2) is an [**attestation**](/start-here/glossary/#attestation) report defined by the American Institute of CPAs (AICPA). A licensed CPA firm examines your controls against the [**Trust Services Criteria**](/start-here/glossary/#trust-services-criteria): Security (always included), plus optionally Availability, Processing Integrity, Confidentiality and Privacy. You write your own control descriptions; the auditor tests whether they meet the criteria.

There are two report types:

| | Type I | Type II |
|---|---|---|
| Question answered | Are the controls designed properly? | Did the controls actually work? |
| Time covered | A single date | A period, commonly 3 to 12 months |
| Evidence | Policies, configs, walkthroughs | Samples across the period: tickets, logs, reviews |
| What buyers think | A start | The one they really want |

The report is long, contains exceptions the auditor found, and is normally shared under NDA. There is no SOC 2 "pass mark"; the reader judges the exceptions.

### Who asks for which

| Buyer | Usually asks for |
|---|---|
| US clinics, digital health buyers, US enterprises | SOC 2 Type II |
| European and Asian enterprises, global health systems | ISO/IEC 27001 certificate |
| US government and its suppliers | NIST frameworks (CSF, SP 800-53) |
| Large US hospital systems and payers | Often HITRUST, plus a [**business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa) under [**HIPAA**](/start-here/glossary/#hipaa) |

[**HITRUST**](/start-here/glossary/#hitrust) is a certifiable framework popular in US healthcare. It combines requirements from HIPAA, NIST, ISO and others into one assessment, offered at several depths. It is more expensive than SOC 2, so most startups wait until a large customer insists.

None of these replace HIPAA. HIPAA is law; frameworks are ways of showing you take it seriously. See the [HIPAA Security Rule](/healthcare/hipaa-security-rule/) page and the difference between [security, compliance and privacy](/foundations/security-compliance-privacy/).

## A worked example

The trick that saves startups months is to keep *one* list of controls and map each control to every framework. Here is a control register entry the way many teams start.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE
# controls.yaml: looks fine, proves nothing
- name: Access control
  description: We use strong access control.
  status: implemented
```

This entry fails every audit. "Strong" is not testable, nobody owns it, nothing says how often it runs, and there is no evidence an auditor could sample. Here is the same control written so it can survive SOC 2 Type II and ISO surveillance audits.

```yaml
# FIXED
- id: AC-01
  name: Workforce access via SSO with MFA
  description: >
    All staff access to production systems (cloud console, Kubernetes, database,
    GitHub) is through the company identity provider with phishing-resistant MFA.
    Access is granted by ticket and removed within 24 hours of offboarding.
  owner: head-of-engineering
  frequency: continuous; access review quarterly
  evidence:
    - idp-mfa-policy-export.json        # exported monthly
    - access-review-YYYY-QN.pdf         # signed by owner
    - offboarding-tickets.csv           # sampled by auditor
  maps_to:
    nist_csf_2: [PR.AA]
    iso_27001_2022: [A.5.15, A.5.18, A.8.5]
    soc2_tsc: [CC6.1, CC6.2, CC6.3]
    hipaa: ["164.312(a)(1)", "164.312(d)"]

- id: LOG-01
  name: Security logging and alerting
  description: >
    Authentication events, PHI access and admin actions are sent to a central log
    store, retained for 1 year, with alerts for impossible travel and mass export.
  owner: platform-lead
  frequency: continuous; alert rules reviewed quarterly
  evidence:
    - log-pipeline-config/              # in the infra repo
    - alert-rule-review-YYYY-QN.md
  maps_to:
    nist_csf_2: [DE.CM]
    iso_27001_2022: [A.8.15, A.8.16]
    soc2_tsc: [CC7.2]
    hipaa: ["164.312(b)"]
```

Now one quarterly access review produces evidence for four frameworks at once. Compliance automation tools do exactly this mapping for you, but you can start with a YAML file in a repo. The controls themselves are taught elsewhere: [identity providers](/identity/identity-providers/), [cloud IAM](/cloud/cloud-iam/) and [logging and monitoring](/detection/logging-monitoring/).

## Common mistakes

- *Starting with the audit instead of the controls.* If MFA, logging and access reviews are not running, an auditor will just write that down. Run the controls for a few months first.
- *Going for SOC 2 Type I and stopping.* Type I is a useful step, but buyers know it only proves design. Plan the Type II observation window from day one.
- *Choosing a framework nobody asked for.* Ask your top five prospects which report they accept before you pay an auditor. US digital health buyers rarely ask for ISO first.
- *Saying "we are NIST compliant".* There is no NIST CSF certificate. Say "we align our program with NIST CSF 2.0" and be ready to show your profile.
- *Writing aspirational policies.* A policy that says "all laptops are encrypted" when two are not creates an audit exception. Write what you do, then raise the bar.
- *Treating certification as security.* A certificate shows a process exists. It does not prove your API checks tenant ownership. You still need [ASVS-style testing](/standards/owasp-asvs/).

## Try it yourself

1. Write five controls for your own app in the YAML format above: access, logging, backups, vulnerability management and incident response.
2. For each, fill in `nist_csf_2` with one of the six functions and a category you find in the CSF 2.0 document.
3. Look up each control's closest ISO/IEC 27001:2022 Annex A theme (organisational, people, physical or technological).
4. For each control, list the evidence an auditor could sample. If you cannot list any, the control is not real yet.
5. Draft a one-page answer to "Are you SOC 2?" that is honest about where you are today. Compare it with the guidance on [claiming "secure" honestly](/standards/claiming-secure/).

## Key terms

- [**Security control**](/start-here/glossary/#security-control): a safeguard, technical or procedural, that reduces risk.
- [**NIST Cybersecurity Framework (CSF)**](/start-here/glossary/#nist-cybersecurity-framework-csf): free NIST guidance with six functions, Govern to Recover.
- [**ISO/IEC 27001**](/start-here/glossary/#isoiec-27001): certifiable standard for running an ISMS, with 93 Annex A controls.
- [**Information security management system (ISMS)**](/start-here/glossary/#information-security-management-system-isms): the management loop that runs security.
- [**Statement of Applicability**](/start-here/glossary/#statement-of-applicability): which Annex A controls apply and why.
- [**SOC 2**](/start-here/glossary/#soc-2): CPA-issued report on controls, Type I or Type II.
- [**Trust Services Criteria**](/start-here/glossary/#trust-services-criteria): the criteria a SOC 2 auditor tests against.
- [**Attestation**](/start-here/glossary/#attestation): an independent party's formal statement about your controls.
- [**HITRUST**](/start-here/glossary/#hitrust): a certifiable framework common in US healthcare.

## Go deeper

- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [NIST CSRC publications](https://csrc.nist.gov/publications)
- [HHS: HIPAA Security Rule](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
- [HHS: HIPAA home](https://www.hhs.gov/hipaa/index.html)
- [CIS Controls](https://www.cisecurity.org/controls)
