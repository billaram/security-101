---
title: Security vs compliance vs privacy
description: How security, compliance and privacy differ, where they overlap, and why a compliant healthcare app can still be insecure or privacy-hostile.
sidebar:
  order: 6
---

Founders often hear "are you HIPAA compliant?", "is it secure?" and "what about privacy?" as one question. They are three related but different questions, and answering only one of them leaves real gaps.

## Why it matters

Think about a restaurant. *Security* is the locks, the safe and the staff who notice someone sneaking into the kitchen. *Compliance* is passing the health inspector's checklist on the day they visit. *Privacy* is not reading out a regular customer's food allergies and home address to the whole dining room.

A restaurant can pass inspection and still get robbed. It can have a great safe and still gossip about customers. And it can be very discreet while leaving the back door open. Each of the three needs its own attention.

For ClinicLite, the stakes are higher. Health data is regulated in most countries, enterprise clinic customers will send security questionnaires, and patients will stop trusting you if their data is used in ways they did not expect, even if no hacker was involved.

## How it works

### Three different questions

- Security asks: *can someone do something to this system or data that they should not be able to?* It is about protecting [**confidentiality**](/start-here/glossary/#confidentiality), [**integrity**](/start-here/glossary/#integrity) and [**availability**](/start-here/glossary/#availability) against threats. It is never "done".
- [**Compliance**](/start-here/glossary/#compliance) asks: *can we show that we meet a specific written rule or standard?* That rule may be a law (HIPAA in the US, DPDP in India), a contract, or a framework a customer requires (SOC 2, ISO/IEC 27001:2022). It is about evidence, and it usually has an audit date.
- [**Privacy**](/start-here/glossary/#privacy) asks: *are we collecting, using and sharing people's personal data only in ways that are fair, expected and permitted?* It is about the rights and expectations of the people the data describes, even when every access is perfectly authorised.

```text
        SECURITY                  COMPLIANCE                  PRIVACY
  "can anyone misuse it?"  "can we prove the rules?"   "is the use fair?"
  +-------------------+     +-------------------+     +-------------------+
  | threat modeling   |     | audits, evidence  |     | consent, notices  |
  | patching, testing |     | policies, BAAs    |     | purpose limits    |
  +---------+---------+     +---------+---------+     +---------+---------+
            |                         |                         |
            +-------------------------+-------------------------+
                                      |
                                      v
                 +---------------------------------------------+
                 | SHARED: access control, encryption, audit   |
                 | logs, data minimisation, retention/deletion |
                 +---------------------------------------------+
```

The overlap is large. Strong [**access control**](/start-here/glossary/#access-control) and an [**audit log**](/start-here/glossary/#audit-log) serve all three: they protect data, prove you protect it, and show whose data was used for what. But each also has parts the others ignore.

### Security without privacy

A system can be perfectly secure and still privacy-hostile. If ClinicLite sends every patient's diagnosis to an advertising analytics tool over TLS, with strict access controls on the account, nothing was "breached". But patients never expected their diagnoses to feed ad targeting, and many laws forbid it.

### Compliance without security

Compliance frameworks are minimums written for many organisations at once. They check that controls *exist*, often by sampling. A team can produce a policy saying "access is reviewed quarterly", pass the audit, and still have an API with an [**IDOR**](/start-here/glossary/#idor) bug that exposes every patient. Auditors rarely read your code.

### Privacy without security

Thoughtful consent screens and a careful privacy policy mean nothing if the database is reachable from the internet. Privacy promises depend on security to keep them.

### The rules ClinicLite will meet

You do not need to memorise these yet; Level 13 covers them. Just know they exist and roughly what they ask:

- [**HIPAA**](/start-here/glossary/#hipaa) (US): the Security Rule (45 CFR Part 164 Subpart C, as of 2025) requires administrative, physical and technical safeguards for electronic [**PHI**](/start-here/glossary/#phi). If ClinicLite handles PHI for US clinics, it is a business associate and must sign a [**business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa) with them, and needs BAAs with its own vendors that touch PHI. See [HIPAA Security Rule basics](/healthcare/hipaa-security-rule/).
- [**DPDP Act**](/start-here/glossary/#dpdp-act) (India): India's DPDP Act 2023 and DPDP Rules 2025 govern personal data, including consent and duties of the organisation that decides how data is used. See [DPDP and ABDM](/healthcare/dpdp-abdm/).
- SOC 2 and ISO/IEC 27001:2022: not laws, but the frameworks enterprise customers ask for. See [NIST, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

## A worked example

ClinicLite's growth team wants to know which features patients use. A developer adds product analytics to the Next.js app. The code is secure in the narrow sense (HTTPS, a reputable vendor, a secret key), and the vendor has a SOC 2 report, so it "passes compliance review".

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```ts
// VULNERABLE
// app/lab-results/[id]/page-tracking.ts
import { analytics } from "@/lib/analytics";

export function trackLabResultViewed(patient: {
  id: string;
  email: string;
  name: string;
}, result: { testName: string; value: string; flag: "normal" | "high" | "low" }) {
  analytics.track("lab_result_viewed", {
    patientEmail: patient.email,       // direct identifier
    patientName: patient.name,         // direct identifier
    testName: result.testName,         // e.g. "HIV-1/2 antibody"
    value: result.value,               // the actual clinical result
    flag: result.flag,
    url: window.location.href,         // contains the result ID
  });
}
```

Look at it through all three lenses:

- *Privacy*: names, emails and clinical results now live in a marketing tool. Patients did not expect this, and the team does not need it to answer "which features are used".
- *Compliance*: under HIPAA this is a disclosure of PHI to a vendor, which needs a BAA; most product analytics vendors will not sign one for this use. It may also conflict with consent terms under DPDP.
- *Security*: the analytics tool now holds PHI and becomes part of your [**attack surface**](/start-here/glossary/#attack-surface). Everyone with an analytics login can read lab results.

The fix is not "encrypt it". It is to stop sending what you do not need. This is [**data minimisation**](/start-here/glossary/#data-minimisation).

```ts
// FIXED
// app/lab-results/[id]/page-tracking.ts
import { analytics } from "@/lib/analytics";

// Only coarse, non-clinical facts leave the app. No identifiers, no results, no URLs.
type LabViewEvent = {
  feature: "lab_results";
  action: "viewed";
  clinicPlan: "basic" | "pro";
};

export function trackLabResultViewed(clinicPlan: LabViewEvent["clinicPlan"]) {
  const event: LabViewEvent = { feature: "lab_results", action: "viewed", clinicPlan };
  analytics.track("feature_used", event);
}
```

Pair the code change with configuration: turn off the vendor's automatic URL, page title and session-replay capture on authenticated pages, and disable IP collection if the vendor allows it. The team still learns how often lab results are viewed. Patients' data stays where it belongs. The [privacy by design page](/data/privacy-by-design/) generalises this into a habit, and [Data classification](/data/data-classification/) helps you spot which fields are sensitive in the first place.

## Common mistakes

- *"We're compliant, so we're secure."* Compliance proves you met a minimum on a date. Attackers do not check your SOC 2 report.
- *"We're secure, so privacy is handled."* Privacy failures often involve no attacker at all: a well-protected database used for something patients never agreed to.
- *Trusting a vendor's certificate as your own.* A vendor's SOC 2 or HIPAA claims cover *their* controls. How you configure and use them, and what data you send, is still your responsibility.
- *Collecting everything "just in case".* Every extra field is more to protect, more to disclose and more to delete later. If no feature needs it, do not collect it.
- *Leaving compliance to the end.* Retrofitting audit logs, data retention and access reviews before an enterprise deal is painful. Build them in early and the evidence accumulates for free.

## Try it yourself

1. Open your own app (or a local Juice Shop) with browser developer tools on the Network tab, and log in. List every third-party domain the page sends requests to.
2. For each one, inspect the request payloads. Write down any personal or health data you see: names, emails, IDs in URLs, free text.
3. For each third party, answer three questions in a small table: is this data needed (privacy)? Do we have a contract or legal basis for sending it (compliance)? Who can see it on the vendor side (security)?
4. Rewrite one tracking call in your own code to send only what the product question actually needs, as in the fixed example above.

## Key terms

- [**Compliance**](/start-here/glossary/#compliance): demonstrating that you meet a specific law, contract or standard.
- [**Privacy**](/start-here/glossary/#privacy): using personal data only in fair, expected and permitted ways.
- [**Confidentiality**](/start-here/glossary/#confidentiality): only authorised parties can read data.
- [**Data minimisation**](/start-here/glossary/#data-minimisation): collecting and sharing only the data a purpose needs.
- [**HIPAA**](/start-here/glossary/#hipaa): the US law that regulates health information.
- [**DPDP Act**](/start-here/glossary/#dpdp-act): India's Digital Personal Data Protection Act 2023.
- [**Business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa): a HIPAA contract for vendors handling PHI.
- [**PHI**](/start-here/glossary/#phi): health information tied to an identifiable person.
- [**Access control**](/start-here/glossary/#access-control): rules for who can do what to which resource.
- [**Audit log**](/start-here/glossary/#audit-log): a durable record of who did what, and when.

## Go deeper

- [HHS: The HIPAA Privacy Rule](https://www.hhs.gov/hipaa/for-professionals/privacy/index.html): the privacy side of HIPAA, distinct from the Security Rule.
- [HHS: Business associates](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/business-associates/index.html): when a vendor needs a BAA.
- [HHS: Use of online tracking technologies by HIPAA covered entities](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/hipaa-online-tracking/index.html): guidance directly relevant to the worked example.
- [MeitY: Digital Personal Data Protection Act 2023](https://www.meity.gov.in/): India's official source.
- [NIST Privacy Framework](https://www.nist.gov/privacy-framework): a privacy counterpart to the Cybersecurity Framework.
- [OWASP Top 10 Privacy Risks](https://owasp.org/www-project-top-10-privacy-risks/): common privacy failures in web apps.
