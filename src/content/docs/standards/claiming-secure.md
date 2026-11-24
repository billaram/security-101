---
title: How to claim "secure" honestly
description: How to make security claims you can back up, with evidence, external testing, attestations, a trust page, security.txt and continuous assurance.
sidebar:
  order: 5
---

Every startup's website eventually says something about security. This page is about making that sentence true, specific and backed by evidence, so it helps you win deals instead of becoming a liability.

## Why it matters

Think about a restaurant that hangs a sign saying "the cleanest kitchen in town". Nobody believes it. Now picture one that posts its latest health inspection score, with the date. That second restaurant has made a smaller claim, and it is far more convincing.

Security claims work the same way. "Military-grade encryption" and "bank-level security" are the first sign: vague, unverifiable and a red flag to any hospital security reviewer. Worse, a claim you cannot back up can become a legal problem. Regulators in several countries treat misleading security statements as deceptive practice, and after an incident your marketing page will be read very carefully.

The healthcare favourite is "HIPAA certified". There is no such official certification. The US Department of Health and Human Services (HHS) does not certify products or companies as HIPAA compliant. You can say you have a HIPAA compliance program, that you sign a [**business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa), or that an independent assessor reviewed your safeguards. You cannot say a certificate exists when it does not.

## How it works

An honest security claim has three parts: a specific statement, the evidence behind it, and a date.

```text
  CLAIM                      EVIDENCE                         FRESHNESS
  "PHI is encrypted     -->  KMS key policy, RDS config,  --> checked by scanner
   at rest with AES-256"     scanner report                   nightly; report dated
```

### Kinds of evidence, weakest to strongest

| Evidence | What it proves | Who produces it |
|---|---|---|
| Your own statement | Intent | You |
| Internal tests and scanner output | That a control is configured | You, automated |
| External [**penetration test**](/start-here/glossary/#penetration-test) summary | That skilled outsiders tried and what they found | An independent firm |
| [**Attestation**](/start-here/glossary/#attestation) or certification (SOC 2 Type II, ISO/IEC 27001:2022) | That controls exist and operate over time | Licensed auditor or certification body |
| Bug bounty or disclosure program track record | That outside researchers keep looking | Researchers, via your program |

A pentest is a point-in-time check: it says what a tester found in two weeks on a given version. A SOC 2 Type II report covers a period. Neither proves you are unhackable, and you should never imply they do. See [what pentesting is and isn't](/offensive/what-is-pentesting/) and [how to read a pentest report](/offensive/cvss-pentest-reports/).

### The trust page

A [**trust center**](/start-here/glossary/#trust-center) (or trust page) is a public page where you describe your security practices, list your attestations, and tell people how to report a problem. A good one says what you do *and* what you do not claim. Readers trust a page that admits limits.

### Continuous assurance

[**Continuous assurance**](/start-here/glossary/#continuous-assurance) means checking your controls all the time with automation, not once a year. Examples for ClinicLite: CI fails if a dependency has a critical [**CVE**](/start-here/glossary/#cve); a nightly cloud scan flags any public storage bucket; an alert fires if MFA is turned off for an admin. Each check produces dated evidence, so the claims on your trust page stay true between audits.

### security.txt

`security.txt` is a small standard file (RFC 9116) at `/.well-known/security.txt` telling researchers how to report vulnerabilities. It is the cheapest credible signal you can send, and it supports [**responsible disclosure**](/start-here/glossary/#responsible-disclosure). See [bug bounties and disclosure](/offensive/bug-bounties-disclosure/).

## A worked example

Here is ClinicLite's first trust section, written by an enthusiastic co-founder at 2 a.m.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```tsx
// VULNERABLE
// app/security/page.tsx: every claim here is unverifiable or false
export default function SecurityPage() {
  return (
    <main>
      <h1>Unhackable by design</h1>
      <ul>
        <li>Military-grade encryption</li>
        <li>HIPAA certified</li>
        <li>100% secure, guaranteed</li>
        <li>We never store your data</li> {/* the database stores PHI */}
      </ul>
    </main>
  );
}
```

Each line fails. "Military-grade" means nothing technically. "HIPAA certified" names a certification that does not exist. "100% secure" is impossible. "We never store your data" is simply false, and false statements about data handling are the ones regulators and plaintiffs care about most. Here is the rewrite, with each claim tied to evidence.

```tsx
// FIXED
// app/security/page.tsx
const claims = [
  {
    text: "Patient data is encrypted in transit with TLS 1.2+ and at rest with AES-256 keys managed in AWS KMS.",
    evidence: "Verified nightly by automated configuration scans.",
  },
  {
    text: "Staff access to production requires SSO with phishing-resistant MFA and is reviewed quarterly.",
    evidence: "Covered in our SOC 2 Type II report (available under NDA).",
  },
  {
    text: "An independent firm tests the web app and API at least once a year.",
    evidence: "Summary letter of the most recent test available on request.",
  },
  {
    text: "We sign a Business Associate Agreement with covered entities and maintain a HIPAA compliance program.",
    evidence: "There is no official HIPAA certification; we do not claim one.",
  },
];

const notClaimed = [
  "We do not claim to be unhackable. We aim to detect and respond quickly.",
  "We do not hold ISO/IEC 27001 certification today.",
  "LLM visit summaries are drafts that clinicians review; see our AI notes.",
];

export default function SecurityPage() {
  return (
    <main>
      <h1>Security at ClinicLite</h1>
      <p>Last reviewed: 2026-11-01</p>
      <h2>What we do</h2>
      <ul>
        {claims.map((c) => (
          <li key={c.text}>
            {c.text} <small>{c.evidence}</small>
          </li>
        ))}
      </ul>
      <h2>What we do not claim</h2>
      <ul>
        {notClaimed.map((t) => (
          <li key={t}>{t}</li>
        ))}
      </ul>
      <h2>Report a vulnerability</h2>
      <p>
        Email security@cliniclite.example. See <a href="/.well-known/security.txt">security.txt</a>.
      </p>
    </main>
  );
}
```

And the matching `security.txt`, served from `public/.well-known/security.txt` in Next.js:

```text
Contact: mailto:security@cliniclite.example
Expires: 2027-11-01T00:00:00.000Z
Preferred-Languages: en
Policy: https://cliniclite.example/security/disclosure
Canonical: https://cliniclite.example/.well-known/security.txt
```

`Contact` and `Expires` are required by RFC 9116. Put a reminder in your calendar to renew `Expires`, which is itself a small piece of continuous assurance.

## Common mistakes

- *Superlatives instead of specifics.* "Bank-level" and "military-grade" make reviewers trust you less. Name the algorithm, the key management and the check.
- *Claiming certifications that do not exist or you do not hold.* "HIPAA certified", "SOC 2 certified" (SOC 2 is an attestation report, not a certificate) or "ISO compliant" without a certificate. Use the exact, true wording.
- *Publishing the full pentest report.* It is a roadmap for attackers if anything remains unfixed. Share a summary or attestation letter, and the full report under NDA if needed.
- *Stale claims.* A trust page that says "tested in 2023" in 2026 tells readers the program stopped. Date everything and update it on a schedule.
- *Mixing marketing and security copy without review.* Have the security owner approve every security statement on the website, in sales decks and in questionnaires.
- *Saying "never" about data.* "We never share data" ignores your cloud, email and LLM providers. Say which subprocessors see what, as in [data leakage to model providers](/ai/data-leakage-llm/).

## Try it yourself

1. Find every security statement on your own site, sales deck and last questionnaire. Paste them into one document.
2. For each statement, write the evidence next to it. Rewrite or delete any statement without evidence.
3. Add a "what we do not claim" list with at least three honest items.
4. Create `public/.well-known/security.txt` in a local Next.js app, run it, and fetch it with `curl http://localhost:3000/.well-known/security.txt`.
5. Pick one claim and automate its evidence: a CI job or scheduled scan whose output you could show an auditor. The [security testing in CI](/sdlc/security-in-ci/) page has starting points.

## Key terms

- [**Attestation**](/start-here/glossary/#attestation): an independent party's formal statement about your controls.
- [**Penetration test**](/start-here/glossary/#penetration-test): an authorized, simulated attack by skilled testers.
- [**Trust center**](/start-here/glossary/#trust-center): a public page describing your security practices and evidence.
- [**Continuous assurance**](/start-here/glossary/#continuous-assurance): automated, ongoing checks that keep evidence fresh.
- [**Responsible disclosure**](/start-here/glossary/#responsible-disclosure): reporting a vulnerability privately so it can be fixed first.
- [**Business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa): the HIPAA contract with a vendor handling PHI.
- [**CVE**](/start-here/glossary/#cve): a public identifier for a known vulnerability.

## Go deeper

- [RFC 9116: security.txt](https://datatracker.ietf.org/doc/html/rfc9116)
- [HHS: HIPAA for professionals](https://www.hhs.gov/hipaa/for-professionals/index.html)
- [OWASP Vulnerability Disclosure Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html)
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
