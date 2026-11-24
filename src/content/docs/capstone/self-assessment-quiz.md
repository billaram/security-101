---
title: Self-assessment quiz
description: Four quick questions per level, levels 0 to 14, with short answers and links back to the page that teaches each idea.
sidebar:
  order: 2
---

Answer each question in your head (or on paper) before opening the answer. If you miss two or more in a level, reread that level's pages first; every answer links to the page that teaches it.

## Level 0: Start here

Q1. What question should you always ask before calling something "secure"?

<details><summary>Answer</summary>

"Secure against what, and against whom?" Security only means something relative to specific threats. See [the security mindset](/start-here/security-mindset/).

</details>

Q2. Why do defenders have a harder job than attackers?

<details><summary>Answer</summary>

Defenders must cover every path; an attacker needs only one that works. See [the security mindset](/start-here/security-mindset/).

</details>

Q3. What is the best way to use this site if you have little time?

<details><summary>Answer</summary>

Follow the levels in order, since later levels build on earlier vocabulary, and do the exercises. See [welcome](/start-here/welcome/).

</details>

Q4. What does "thinking like an attacker" mean in practice?

<details><summary>Answer</summary>

Asking how each feature could be misused, not only how it should be used. See [the security mindset](/start-here/security-mindset/).

</details>

## Level 1: Foundations

Q1. A patient's lab result is silently changed. Which part of the CIA triad failed?

<details><summary>Answer</summary>

Integrity: the data is no longer accurate or trustworthy. See [the CIA triad](/foundations/cia-triad/).

</details>

Q2. How do threat, vulnerability and risk differ?

<details><summary>Answer</summary>

A threat is what could harm you, a vulnerability is the weakness it uses, and risk combines likelihood and impact. See [threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

</details>

Q3. What is a trust boundary?

<details><summary>Answer</summary>

A line where data passes between parts with different levels of trust, such as browser to API. Check inputs there. See [attack surface](/foundations/attack-surface/).

</details>

Q4. Is a HIPAA-compliant app automatically secure?

<details><summary>Answer</summary>

No. Compliance means meeting rules; security means resisting attacks. They overlap but differ. See [security vs compliance vs privacy](/foundations/security-compliance-privacy/).

</details>

## Level 2: How computers and networks work

Q1. Why should a web server process not run as root?

<details><summary>Answer</summary>

If it is compromised, the attacker gets only that user's permissions, not the whole machine. See [Linux processes and permissions](/systems/linux-processes-permissions/).

</details>

Q2. What does DNS do?

<details><summary>Answer</summary>

It translates names like `api.cliniclite.example` into IP addresses. See [networking basics](/systems/networking-basics/).

</details>

Q3. What does the HTTPS padlock promise, and what does it not?

<details><summary>Answer</summary>

An encrypted connection to a server holding a valid certificate for that name. It says nothing about whether the site is honest. See [TLS and HTTPS](/systems/tls-https/).

</details>

Q4. What does the `HttpOnly` cookie attribute protect against?

<details><summary>Answer</summary>

JavaScript reading the cookie, which limits session theft through XSS. See [browser security](/systems/browser-security/).

</details>

## Level 3: Cryptography without the math anxiety

Q1. Is Base64 a form of encryption?

<details><summary>Answer</summary>

No. It is encoding: anyone can reverse it without a key. See [encoding, hashing and encryption](/crypto/encoding-hashing-encryption/).

</details>

Q2. Why is plain SHA-256 wrong for storing passwords?

<details><summary>Answer</summary>

It is fast, so attackers can try billions of guesses. Use a slow, salted hash like Argon2id. See [password storage](/crypto/password-storage/).

</details>

Q3. What is envelope encryption?

<details><summary>Answer</summary>

Data is encrypted with a data key, and that key is encrypted by a master key held in a KMS. See [key management](/crypto/key-management/).

</details>

Q4. Why should you never reuse a nonce with AES-GCM?

<details><summary>Answer</summary>

Reuse with the same key can expose plaintext and let attackers forge messages. See [symmetric encryption](/crypto/symmetric-encryption/).

</details>

## Level 4: Identity and access

Q1. A logged-in patient reads another patient's record. Authentication or authorization bug?

<details><summary>Answer</summary>

Authorization: the system knew who they were but did not check what they may access. See [authentication vs authorization](/identity/authn-vs-authz/).

</details>

Q2. Name three JWT claims you must verify.

<details><summary>Answer</summary>

Any three of `iss`, `aud`, `exp`, plus a fixed allowed `alg`. See [sessions, tokens and JWTs](/identity/sessions-tokens-jwt/).

</details>

Q3. What does PKCE add to the OAuth authorization code flow?

<details><summary>Answer</summary>

It binds the code to the client that started the flow, so a stolen code is useless. See [OAuth 2.0 and OIDC](/identity/oauth-oidc/).

</details>

Q4. Why are passkeys phishing-resistant?

<details><summary>Answer</summary>

The browser only uses the key on the real site's origin, so a fake site cannot get a valid response. See [passwords, MFA and passkeys](/identity/passwords-mfa-passkeys/).

</details>

## Level 5: Web application security

Q1. What is the primary fix for SQL injection?

<details><summary>Answer</summary>

Parameterized queries, so input is always treated as data, never as SQL. See [injection](/web/injection/).

</details>

Q2. What does a Content Security Policy do?

<details><summary>Answer</summary>

It tells the browser which script sources may run, limiting damage from XSS. See [XSS](/web/xss/).

</details>

Q3. Why is SSRF dangerous in the cloud?

<details><summary>Answer</summary>

The server can be tricked into calling internal addresses such as the metadata service and leaking credentials. See [SSRF](/web/ssrf/).

</details>

Q4. Two refund requests arrive at once and both succeed. What is this?

<details><summary>Answer</summary>

A race condition. Use database locks, constraints or idempotency keys. See [business logic and race conditions](/web/business-logic-race-conditions/).

</details>

## Level 6: API security

Q1. What is mass assignment?

<details><summary>Answer</summary>

Binding request fields straight to a model, so a client can set fields like `role`. Forbid extra fields. See [input validation](/api/input-validation/).

</details>

Q2. What is the top risk in the OWASP API Security Top 10 (2023)?

<details><summary>Answer</summary>

Broken object level authorization (BOLA). See [the OWASP API Security Top 10](/api/owasp-api-top-10/).

</details>

Q3. Why verify webhook signatures and timestamps?

<details><summary>Answer</summary>

Signatures prove the sender; timestamps and IDs stop replays. See [webhooks and idempotency](/api/webhooks-idempotency/).

</details>

Q4. What should an API error response leave out?

<details><summary>Answer</summary>

Stack traces, SQL, internal paths and other users' data. Log details server-side instead. See [error handling](/api/error-handling/).

</details>

## Level 7: Data security and privacy

Q1. What does encryption at rest protect against, and what not?

<details><summary>Answer</summary>

It protects stolen disks and backups, not an attacker querying through your running app. See [encryption at rest and in transit](/data/encryption-at-rest-in-transit/).

</details>

Q2. What does Postgres row-level security add?

<details><summary>Answer</summary>

The database filters rows by tenant itself, so a missed app check cannot leak another clinic's data. See [database security](/data/database-security/).

</details>

Q3. How do audit logs differ from debug logs?

<details><summary>Answer</summary>

Audit logs record who did what, are retained and protected; debug logs are short-lived and must not contain PHI. See [logging without leaking](/data/logging-without-leaking/).

</details>

Q4. What is data minimisation?

<details><summary>Answer</summary>

Collecting and keeping only the data you need for a clear purpose. See [privacy by design](/data/privacy-by-design/).

</details>

## Level 8: Secure development lifecycle

Q1. What does the "S" in STRIDE stand for?

<details><summary>Answer</summary>

Spoofing: pretending to be someone or something else. See [threat modeling with STRIDE](/sdlc/threat-modeling-stride/).

</details>

Q2. What does SCA find that SAST does not?

<details><summary>Answer</summary>

Known vulnerabilities in third-party dependencies, rather than flaws in your own code. See [SAST, SCA and DAST](/sdlc/sast-sca-dast/).

</details>

Q3. A secret was pushed to GitHub. Is deleting the commit enough?

<details><summary>Answer</summary>

No. Rotate the secret first, then clean history. See [secrets management](/sdlc/secrets-management/).

</details>

Q4. What is typosquatting?

<details><summary>Answer</summary>

Publishing a malicious package with a name close to a popular one. See [supply chain security](/sdlc/supply-chain/).

</details>

## Level 9: Cloud and infrastructure security

Q1. Who patches the hypervisor on a managed cloud?

<details><summary>Answer</summary>

The provider. You still own your IAM, data and configuration. See [shared responsibility](/cloud/shared-responsibility/).

</details>

Q2. Why prefer workload identity over static access keys?

<details><summary>Answer</summary>

Short-lived credentials cannot leak from a file and are scoped to one workload. See [cloud IAM](/cloud/cloud-iam/).

</details>

Q3. What does a default-deny NetworkPolicy do?

<details><summary>Answer</summary>

It blocks all pod traffic until you allow specific flows. See [Kubernetes security](/cloud/kubernetes/).

</details>

Q4. Why use distroless images?

<details><summary>Answer</summary>

Fewer packages means fewer vulnerabilities and no shell for attackers. See [containers](/cloud/containers/).

</details>

## Level 10: Detection and response

Q1. Name three events ClinicLite should log for security.

<details><summary>Answer</summary>

Logins and failures, authorization denials, PHI access and admin changes. See [logging and monitoring](/detection/logging-monitoring/).

</details>

Q2. What are the main phases of incident response?

<details><summary>Answer</summary>

Prepare, detect and analyse, contain, eradicate, recover, and learn lessons. See [incident response](/detection/incident-response/).

</details>

Q3. Why should backups be immutable?

<details><summary>Answer</summary>

So ransomware or a stolen admin account cannot delete or encrypt them. See [backups and disaster recovery](/detection/backups-disaster-recovery/).

</details>

Q4. Why keep a chain of custody for evidence?

<details><summary>Answer</summary>

It shows evidence was not altered, which matters for legal and regulatory use. See [forensics basics](/detection/forensics/).

</details>

## Level 11: Offensive security and testing

Q1. What must exist before any penetration test starts?

<details><summary>Answer</summary>

Written authorization, an agreed scope and rules of engagement. See [what pentesting is](/offensive/what-is-pentesting/).

</details>

Q2. What does a CVSS score not tell you?

<details><summary>Answer</summary>

Your business impact. Adjust priority for your data and context. See [CVSS and pentest reports](/offensive/cvss-pentest-reports/).

</details>

Q3. Where should you practise Burp Suite or ZAP?

<details><summary>Answer</summary>

Against your own app or a local lab like Juice Shop. See [Burp and ZAP](/offensive/burp-zap/).

</details>

Q4. What is a purple team?

<details><summary>Answer</summary>

Attackers and defenders working together so each attack improves detection. See [red, blue and purple teams](/offensive/red-blue-purple/).

</details>

## Level 12: AI and LLM application security

Q1. What is indirect prompt injection?

<details><summary>Answer</summary>

Instructions hidden in content the model reads, such as a document, rather than typed by the user. See [prompt injection](/ai/prompt-injection/).

</details>

Q2. What should happen to PHI before an LLM call?

<details><summary>Answer</summary>

De-identify it and send only what is needed through a gated egress path. See [data leakage to model providers](/ai/data-leakage-llm/).

</details>

Q3. What is excessive agency?

<details><summary>Answer</summary>

Giving an LLM tools or permissions beyond what its task needs. See [tool and agent security](/ai/tool-agent-security/).

</details>

Q4. Which OWASP list covers LLM risks?

<details><summary>Answer</summary>

The OWASP Top 10 for LLM Applications (2025). See [that overview](/ai/owasp-llm-top-10/). Test your feature as in [LLM red-teaming](/ai/llm-red-teaming/).

</details>

## Level 13: Healthcare security and compliance

Q1. What are the three safeguard groups in the HIPAA Security Rule?

<details><summary>Answer</summary>

Administrative, physical and technical. See [HIPAA Security Rule basics](/healthcare/hipaa-security-rule/).

</details>

Q2. What does a SMART on FHIR scope like `patient/Observation.read` limit?

<details><summary>Answer</summary>

The app may read only Observations in the current patient's compartment. See [FHIR security](/healthcare/fhir-security/).

</details>

Q3. Why is "which patient is this user?" hard?

<details><summary>Answer</summary>

Accounts and patient records are separate; parents, carers and shared emails make wrong links easy. See [patient identity binding](/healthcare/patient-identity-binding/).

</details>

Q4. Which Indian law governs digital personal data?

<details><summary>Answer</summary>

India's DPDP Act 2023, with the DPDP Rules 2025. See [DPDP and ABDM](/healthcare/dpdp-abdm/).

</details>

## Level 14: Standards, frameworks and proving it

Q1. Which ASVS level should a health app target at minimum?

<details><summary>Answer</summary>

Level 2, with Level 3 for the most sensitive flows. See [OWASP ASVS](/standards/owasp-asvs/).

</details>

Q2. What is the difference between SOC 2 Type I and Type II?

<details><summary>Answer</summary>

Type I checks control design at one date; Type II checks they operated over a period. See [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

</details>

Q3. What does kube-bench check?

<details><summary>Answer</summary>

A cluster's configuration against the CIS Kubernetes Benchmark. See [CIS Benchmarks](/standards/cis-benchmarks/).

</details>

Q4. Can you say ClinicLite is "HIPAA certified"?

<details><summary>Answer</summary>

No. There is no official HIPAA certification. Describe your program and evidence instead. See [claiming "secure" honestly](/standards/claiming-secure/) and the [90-day program](/standards/startup-security-program/).

</details>
