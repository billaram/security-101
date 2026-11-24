---
title: Bug bounties and responsible disclosure
description: VDPs vs bug bounties, publishing security.txt (RFC 9116), safe harbor language, a disclosure policy for ClinicLite, and handling reports per ISO/IEC 29147 and 30111.
sidebar:
  order: 5
---

Sooner or later a stranger will email you saying "I found a security bug in your app." This page
shows how to make that email easy to send, safe for the sender, and quick for you to act on, by
publishing a clear disclosure policy before you need one.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries. A published disclosure policy is a
form of permission, but only for exactly what it says; read any program's rules before testing it.
:::

## Why it matters

Imagine a neighbour notices your clinic's back door does not latch. If there is a sign saying "Spotted
a problem? Call this number, we will thank you", they call. If there is no sign, and the last person
who mentioned a problem was threatened with the police, they walk away, and the door stays open
for the next person, who may not be kind.

[**Responsible disclosure**](/start-here/glossary/#responsible-disclosure) (today usually called
coordinated vulnerability disclosure) is the agreed etiquette: the finder tells you privately, gives
you reasonable time to fix, and only then is the issue discussed publicly. For it to work you need
three things: a published way to reach you, a promise you will not sue good-faith researchers, and a
process to handle what arrives.

Researchers take real legal risk. Laws such as the US CFAA, the UK Computer Misuse Act and India's
IT Act 2000 can make unauthorized testing a crime even when intentions are good. In 2022 the US
Department of Justice revised its CFAA charging policy to say good-faith security research should not
be prosecuted, but that is a prosecutorial policy, not a legal shield, and other countries differ. A
clear policy from *you*, stating what you authorize, is what researchers rely on most.

## How it works

### VDP vs bug bounty

| | Vulnerability disclosure program (VDP) | Bug bounty |
|---|---|---|
| What | A public promise to accept reports and not take legal action | A VDP plus cash rewards per valid finding |
| Cost | Staff time only | Rewards, often a platform fee, and much more staff time |
| Volume | Low | High, with many low-quality or duplicate reports |
| Good for | Every company, from day one | Companies with mature triage and few easy bugs left |

A [**vulnerability disclosure program**](/start-here/glossary/#vulnerability-disclosure-program-vdp)
(VDP) is the floor. A [**bug bounty**](/start-here/glossary/#bug-bounty) is an upgrade. Starting a
paid bounty before you have done a [pentest](/offensive/what-is-pentesting/) mostly pays strangers to
find the bugs a pentest would have found more cheaply.

### The pieces

```text
  Researcher                         ClinicLite
  ----------                         ----------
  finds bug in scope
      |
      | reads /.well-known/security.txt --> Contact + Policy URL
      v
  sends report ------------------------>  security@ inbox (ISO/IEC 29147: receive)
                                             |
                                             v
  <---------- acknowledgement (<= 3 days)   triage, reproduce, score
                                             |  (ISO/IEC 30111: handle)
                                             v
  <---------- status updates                fix, test, deploy
                                             |
                                             v
  <---------- "fixed" + credit              coordinated publication (optional)
```

- [**security.txt**](/start-here/glossary/#securitytxt) is a small text file at
  `/.well-known/security.txt`, standardised in RFC 9116 (2022), that tells researchers where to send
  reports and where your policy lives.
- The disclosure policy says what is in scope, what testing is allowed, how you will respond, and
  includes [**safe harbor**](/start-here/glossary/#safe-harbor) language: your commitment not to
  pursue legal action against good-faith research within the rules.
- ISO/IEC 29147:2018 covers the outward-facing side: receiving reports and publishing advisories.
  ISO/IEC 30111:2019 covers the inward side: how you investigate, fix and verify. Together they are a
  useful checklist even if you never seek certification.

## A worked example

### security.txt

Here is a version that looks fine but fails researchers.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```text
# VULNERABLE: served at /security.txt
Contact: http://cliniclite.example/contact
Contact: priya.personal@gmail.example
```

Problems: it is at the legacy path rather than `/.well-known/`; the contact page is plain HTTP; it
points at one person's personal inbox, which goes silent when she is on leave or leaves; and it has no
`Expires` field, which RFC 9116 requires so that stale files are not trusted.

```text
# FIXED: served at https://cliniclite.example/.well-known/security.txt
Contact: mailto:security@cliniclite.example
Contact: https://cliniclite.example/security/report
Expires: 2027-11-30T23:59:59Z
Encryption: https://cliniclite.example/.well-known/pgp-key.txt
Acknowledgments: https://cliniclite.example/security/thanks
Preferred-Languages: en, hi
Canonical: https://cliniclite.example/.well-known/security.txt
Policy: https://cliniclite.example/security/disclosure-policy
```

In Next.js, put this file at `public/.well-known/security.txt` and it is served as-is. Add a calendar
reminder to renew `Expires` before it lapses, and make `security@` a shared alias that at least two
people read.

### A disclosure policy for ClinicLite

```text
ClinicLite Vulnerability Disclosure Policy (version 1.0, 2026-11-24)

We welcome reports of security vulnerabilities in ClinicLite. Keeping patient data safe
depends on people like you.

In scope
  - https://app.cliniclite.example and https://api.cliniclite.example
  - ClinicLite iOS and Android apps (latest versions)
Out of scope
  - Third-party services we use (identity provider, video vendor, LLM provider):
    report to them directly under their own policies
  - Customer hospital networks and systems
  - Denial of service, spam, social engineering, physical attacks
  - Reports from automated scanners without a demonstrated impact

How to test
  - Use only accounts you create yourself. Create two to test access between users.
  - Never access, change or delete data belonging to real patients or clinicians.
    If you encounter real personal or health data, stop, do not keep a copy, and
    tell us immediately.
  - Keep request rates below 5 per second.

How to report
  - Email security@cliniclite.example (PGP key in our security.txt), or use our web form.
  - Include the steps to reproduce, the affected URL, and the impact you observed.

What we promise
  - Acknowledge your report within 3 business days.
  - Give a triage decision within 10 business days, and updates at least every 14 days.
  - Aim to fix critical issues within 30 days, and agree a disclosure date with you,
    by default no later than 90 days after your report.
  - Credit you on our thanks page if you want.

Safe harbor
  If you make a good-faith effort to follow this policy, we consider your research
  authorized, we will not pursue or support legal action against you for it, and if a
  third party takes action against you for activity under this policy we will make it
  known that you acted with our authorization. This policy cannot authorize testing of
  systems we do not own.

This is a VDP. We do not currently pay rewards.
```

Have a lawyer review the safe harbor paragraph for the countries you operate in; this is an example,
not legal advice. The structure follows common public templates such as the one from disclose.io.

### Handling a report

1. Acknowledge quickly, even if it is just "received, we are looking".
2. Reproduce on staging, never by poking at real patient records.
3. Score it ([CVSS and reports](/offensive/cvss-pentest-reports/)) and judge real impact.
4. If it involves [**PHI**](/start-here/glossary/#phi) exposure, start your [**incident response**](/start-here/glossary/#incident-response) process: check logs for prior exploitation, because breach-notification duties under [**HIPAA**](/start-here/glossary/#hipaa) or India's DPDP Act 2023 may apply.
5. Fix, test, deploy, and confirm with the reporter.
6. Record the root cause so the same bug class does not return (the ISO/IEC 30111 "lessons learned" step).

## Common mistakes

- No contact path. Researchers who cannot find you may give up, or publish publicly.
- Threatening the reporter. Legal threats against good-faith reporters damage your reputation and make the next person stay silent.
- Promising a timeline you cannot keep. Silence for weeks is the most common reason disclosures turn hostile. Send short updates.
- Launching a paid bounty too early. A flood of reports swamps a two-person team. Start with a VDP and a pentest.
- Scope that covers vendors. You cannot authorize testing of your identity provider or video vendor. Say so explicitly.
- Forgetting the healthcare angle. A valid report of PHI exposure may also be a reportable incident. Do not stop at "fixed".
- Letting security.txt expire. An expired file tells researchers the program is abandoned.

## Try it yourself

1. Write a `security.txt` for your own app. Put it at `public/.well-known/security.txt` (Next.js) or serve it from FastAPI, then run your app locally and fetch `http://localhost:3000/.well-known/security.txt`.
2. Check every required field from RFC 9116 is present (`Contact`, `Expires`).
3. Adapt the ClinicLite policy above to your product: list your real in-scope hosts and every vendor you must exclude.
4. Role-play: write a fake report against your own local app (for example, an IDOR you plant deliberately), send it to your team alias, and time how long until someone acknowledges it.
5. Read the safe harbor section of two well-known public VDPs and compare their wording with yours.

## Key terms

- [**Responsible disclosure**](/start-here/glossary/#responsible-disclosure): reporting a flaw privately and allowing time to fix it before publication.
- [**Vulnerability disclosure program**](/start-here/glossary/#vulnerability-disclosure-program-vdp): a public promise to accept security reports and not take legal action.
- [**Bug bounty**](/start-here/glossary/#bug-bounty): a program that pays rewards for valid vulnerability reports.
- [**security.txt**](/start-here/glossary/#securitytxt): a standard file telling researchers how to report vulnerabilities.
- [**Safe harbor**](/start-here/glossary/#safe-harbor): a commitment not to take legal action against good-faith research within the rules.
- [**Incident response**](/start-here/glossary/#incident-response): the organised process for handling a security incident.
- [**PHI**](/start-here/glossary/#phi): health information that identifies a person.
- [**HIPAA**](/start-here/glossary/#hipaa): the US law setting rules for protecting health information.

## Go deeper

- [RFC 9116: A File Format to Aid in Security Vulnerability Disclosure](https://datatracker.ietf.org/doc/html/rfc9116)
- [OWASP Vulnerability Disclosure Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html)
- [NIST SP 800-216, Recommendations for Federal Vulnerability Disclosure Guidelines](https://csrc.nist.gov/pubs/sp/800/216/final)
- [FIRST: guidelines and practices for multi-party vulnerability coordination](https://www.first.org/global/sigs/vulnerability-coordination/)
- [HHS: HIPAA breach notification rule](https://www.hhs.gov/hipaa/for-professionals/breach-notification/index.html)
