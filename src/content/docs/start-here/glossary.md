---
title: Glossary
description: Every security term used on this site, A to Z, in plain English, with a link to the page that teaches it.
sidebar:
  order: 3
tableOfContents:
  minHeadingLevel: 2
  maxHeadingLevel: 2
---

This is the one place where every term on the site is defined. Whenever a page shows a term in bold, the bold text is a link to its entry here. Each entry gives a plain-English definition and points to the page that teaches the idea properly.

The glossary grows with the site: when a new page introduces a term, the term is added here too. Use your browser's find (Ctrl+F or Cmd+F) or the site search to jump to a term.

Jump to a letter: [A](#a) · [B](#b) · [C](#c) · [D](#d) · [E](#e) · [F](#f) · [G](#g) · [H](#h) · [I](#i) · [J](#j) · [K](#k) · [L](#l) · [M](#m) · [N](#n) · [O](#o) · [P](#p) · [Q](#q) · [R](#r) · [S](#s) · [T](#t) · [U](#u) · [V](#v) · [W](#w) · [X](#x) · [Z](#z)

## A

### ABAC

Attribute-based access control. Access decisions are computed from attributes of the user, the resource, the action and the context, such as 'same clinic and on shift'. Learn more in [Authorization models - RBAC, ABAC, ReBAC and multi-tenancy](/identity/authorization-models/).

### ABHA number

The Ayushman Bharat Health Account number: a 14-digit health ID under India's ABDM that identifies a person across participating clinics, labs and apps. It comes with a memorable ABHA address. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### Access control

The rules and mechanisms that decide who can do what to which resource. It combines authentication (who you are) with authorization (what you may do). Learn more in [Security vs compliance vs privacy](/foundations/security-compliance-privacy/).

### Access token

A short-lived credential that a client presents to an API to call it with specific permissions (scopes). It is meant for the API, not for the app to learn who the user is. Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### Account linking

Connecting an additional login method, such as Google sign-in or a passkey, to an existing account. Linking by an unverified email address is a common cause of account takeover. Learn more in [Invitations, account linking and email verification](/identity/invitations-account-linking/).

### Account takeover

An attacker gaining control of a legitimate user's account, through stolen passwords, phishing, weak recovery or flawed linking flows. Learn more in [Invitations, account linking and email verification](/identity/invitations-account-linking/).

### Addressable implementation specification

A HIPAA Security Rule item you must assess rather than skip. If it is reasonable and appropriate you implement it; if not, you document why and use an equivalent alternative where reasonable. Learn more in [HIPAA Security Rule basics](/healthcare/hipaa-security-rule/).

### Admission controller

A component of the Kubernetes API server that inspects objects before they are saved and can reject or modify them. It is where cluster-wide rules such as Pod Security or trusted-registry checks are enforced. Learn more in [Kubernetes security](/cloud/kubernetes/).

### AES-GCM

AES encryption in Galois/Counter Mode. It encrypts data and adds a tag that detects any tampering, and it needs a unique nonce for every message encrypted with the same key. Learn more in [Symmetric encryption (AES-GCM)](/crypto/symmetric-encryption/).

### AI agent

An LLM running in a loop that reads a request, chooses tools to call, reads the results and decides the next step. Its actions run with the permissions of the code that hosts it. Learn more in [Tool and agent security](/ai/tool-agent-security/).

### Alert fatigue

What happens when people receive so many low-value or false alerts that they start ignoring alerts, including real ones. It is avoided by alerting only on urgent, high-confidence signals. Learn more in [Logging, monitoring and alerting](/detection/logging-monitoring/).

### Algorithm confusion

A token attack where the attacker changes the algorithm named in a JWT header, for example from RS256 to HS256, so a careless verifier checks the signature the wrong way. Prevent it by pinning allowed algorithms in code. Learn more in [Sessions vs tokens, and verifying a JWT properly](/identity/sessions-tokens-jwt/).

### Allow-list

A list of explicitly approved values, such as hosts, file types or HTML tags. Anything not on the list is rejected, which is safer than trying to list everything bad. Learn more in [Server-side request forgery (SSRF)](/web/ssrf/).

### Allowlist

A list of things that are explicitly permitted, with everything else rejected by default. Allowlists are safer than denylists because you do not have to predict every bad input. Learn more in [Input validation and mass assignment](/api/input-validation/).

### Application-level encryption

The application encrypts sensitive fields before sending them to the database and decrypts them after reading. The database stores only ciphertext, so database users and dumps cannot read those fields. Learn more in [Encryption at rest and in transit](/data/encryption-at-rest-in-transit/).

### Argon2

A modern password hashing function that is deliberately slow and memory-hungry, which makes guessing passwords expensive. The Argon2id variant is OWASP's first recommendation for storing passwords. Learn more in [Password storage](/crypto/password-storage/).

### Asset inventory

A maintained list of every system, account, device and vendor a company depends on, with an owner and the kind of data each one touches. Learn more in [A security program for a small startup](/standards/startup-security-program/).

### Associated data

Extra context (such as a tenant or record ID) that is not encrypted but is protected by an authenticated encryption tag. Decryption fails unless the same associated data is supplied, so ciphertext cannot be moved to a different record unnoticed. Learn more in [Symmetric encryption (AES-GCM)](/crypto/symmetric-encryption/).

### ASVS

The OWASP Application Security Verification Standard: a list of testable security requirements for web applications and APIs, grouped into chapters and three levels. Version 5.0 was released in 2025. Learn more in [OWASP ASVS as a checklist](/standards/owasp-asvs/).

### Asymmetric encryption

Cryptography that uses a pair of keys: a public key anyone can have and a private key only the owner holds. What one key locks, only the other can unlock. Learn more in [Asymmetric crypto, key exchange and signatures](/crypto/asymmetric-crypto/).

### Attack surface

Every point where someone outside a system can send it input or influence its behaviour: endpoints, uploads, ports, integrations, people and the software supply chain. A smaller attack surface is easier to defend. Learn more in [Attack surface and trust boundaries](/foundations/attack-surface/).

### Attacker-defender asymmetry

The imbalance between defenders, who must protect every possible way in, and attackers, who need only one gap. It is why defenders rely on layered controls and fast detection rather than perfection. Learn more in [The security mindset](/start-here/security-mindset/).

### Attestation

A formal statement by an independent party, such as a licensed auditor, about whether your controls meet a set of criteria. A SOC 2 report is an attestation. Learn more in [How to claim "secure" honestly](/standards/claiming-secure/).

### Audit log

A durable record of who did what, to which data, and when. It supports investigations, accountability and compliance, and is most useful when the people it records cannot edit it. Learn more in [Logging without leaking: redaction, audit logs and debug logs](/data/logging-without-leaking/).

### AuditEvent

The FHIR resource for security audit records. It captures the agent, action, affected data, source, time and outcome of an event in a standard, portable format. Learn more in [FHIR security](/healthcare/fhir-security/).

### Authenticated encryption

Encryption that provides both secrecy and tamper detection in one step. If even one bit of the ciphertext is changed, decryption fails instead of returning corrupted data. Learn more in [Symmetric encryption (AES-GCM)](/crypto/symmetric-encryption/).

### Authentication

Proving who a user or system is, for example with a password, a passkey or a one-time code. It answers 'who are you?', not 'what may you do?'. Learn more in [Authentication vs authorization](/identity/authn-vs-authz/).

### Authenticity

Confidence that data or a message really came from who it claims to come from, such as knowing a website is truly the one named in the address bar. Learn more in [The CIA triad](/foundations/cia-triad/).

### Authorization

Deciding what an authenticated user or system is allowed to do, such as which records it may read or change. It must be checked on the server for every request. Learn more in [Authentication vs authorization](/identity/authn-vs-authz/).

### Authorization code flow

The recommended OAuth 2.0 flow: the browser receives a short-lived, single-use code, and the app exchanges it for tokens in a direct server-to-server request. Used with PKCE. Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### Authorization letter

A signed document from someone with authority over the systems, naming the testers, the targets and the dates of a security test. It is what makes the testing legal. Learn more in [What penetration testing is (and isn't)](/offensive/what-is-pentesting/).

### Availability

The property that a system and its data are usable when needed. Outages, overload attacks and lost data all harm availability. Learn more in [The CIA triad](/foundations/cia-triad/).

## B

### Backup

A separate copy of data kept so you can restore it after deletion, corruption or ransomware. A backup only counts if you have tested restoring from it. Learn more in [Backups, disaster recovery and ransomware readiness](/detection/backups-disaster-recovery/).

### Base64

An encoding that represents raw bytes using letters, digits and a few symbols so binary data can travel inside text formats like JSON. It uses no key and anyone can decode it, so it provides no secrecy. Learn more in [Encoding vs hashing vs encryption](/crypto/encoding-hashing-encryption/).

### bcrypt

A password hashing function from 1999 with an adjustable cost factor that makes each guess slow. Still a solid choice, though it only uses the first 72 bytes of a password. Learn more in [Password storage](/crypto/password-storage/).

### Bearer token

A token that grants access to whoever holds it, like cash. It is usually sent in the Authorization: Bearer header, so it must be kept secret and short-lived. Learn more in [Sessions vs tokens, and verifying a JWT properly](/identity/sessions-tokens-jwt/).

### Blast radius

How much damage a single failure, bug or stolen credential can cause. Separate accounts, narrow permissions and segmentation all shrink it. Learn more in [Environment separation: dev, staging and prod](/cloud/environment-separation/).

### Block cipher mode

The rule for applying a block cipher such as AES, which handles only 16 bytes at a time, to messages of any length. The mode (for example GCM or ECB) decides much of the security of the result. Learn more in [Symmetric encryption (AES-GCM)](/crypto/symmetric-encryption/).

### Blue team

The defenders: the people who harden systems, monitor logs and alerts, and respond to attacks. Learn more in [Red, blue and purple teams](/offensive/red-blue-purple/).

### Breach notification

A legal duty, under laws such as HIPAA, India's DPDP Act or GDPR, to inform regulators and affected people when certain personal or health data is exposed, usually within a fixed deadline. Learn more in [Incident response](/detection/incident-response/).

### Broken object level authorization (BOLA)

An API bug where the server checks that a caller is logged in but not that the specific record they asked for belongs to them. Changing an ID in the request reveals someone else's data. It is API1 in the OWASP API Security Top 10 (2023). Learn more in [The OWASP API Security Top 10 (2023)](/api/owasp-api-top-10/).

### Brute-force attack

Trying every possible password, key or code until one works. Defences include long random values, slow hashing and limiting how many attempts are allowed. Learn more in [Password storage](/crypto/password-storage/).

### Bug bounty

A program that pays rewards to outside researchers for valid security vulnerabilities they report under published rules. Learn more in [Bug bounties and responsible disclosure](/offensive/bug-bounties-disclosure/).

### Business associate

Under HIPAA, a person or company that creates, receives, stores or transmits PHI on behalf of a covered entity, such as a cloud host or a telehealth platform. Learn more in [HIPAA Security Rule basics](/healthcare/hipaa-security-rule/).

### Business associate agreement (BAA)

A contract required by US HIPAA between a healthcare organisation and a vendor that handles protected health information on its behalf. It commits the vendor to safeguard that data. Learn more in [HIPAA Security Rule basics](/healthcare/hipaa-security-rule/).

### Business logic flaw

A weakness where every request is valid on its own but the application lets users break its rules, such as reusing a coupon, skipping a required step or booking a taken slot. Scanners rarely find these. Learn more in [Business logic flaws and race conditions](/web/business-logic-race-conditions/).

## C

### Canary

A unique, made-up value planted somewhere only an attacker could reach, such as a test patient's record. If it ever shows up in output, you know data leaked. Learn more in [Red-teaming an LLM feature](/ai/llm-red-teaming/).

### Certificate

A digitally signed document that binds a public key to a name such as a domain. Browsers use certificates during TLS to check they are talking to the real site. Learn more in [TLS and HTTPS: what the padlock promises](/systems/tls-https/).

### Certificate authority (CA)

An organisation or system that issues certificates vouching that a public key belongs to a particular name. Clients trust a server's certificate if it chains back to a CA they trust. Learn more in [TLS and HTTPS: what the padlock promises](/systems/tls-https/).

### Chain of custody

A written record of who collected each piece of evidence, when, from where, and everyone who handled it afterwards, so its integrity can be trusted later. Learn more in [Forensics basics and evidence handling](/detection/forensics/).

### Chain of trust

The sequence of signatures linking a website's certificate, through intermediate CAs, back to a root CA that the browser already trusts. Learn more in [TLS and HTTPS: what the padlock promises](/systems/tls-https/).

### CIA triad

The three core goals of security: confidentiality (only the right people can read data), integrity (data is not changed improperly) and availability (systems work when needed). Learn more in [The CIA triad](/foundations/cia-triad/).

### Ciphertext

The scrambled output of encryption. It should reveal nothing about the original data to anyone who does not have the key. Learn more in [Encoding vs hashing vs encryption](/crypto/encoding-hashing-encryption/).

### CIS Benchmark

A consensus-built hardening guide from the Center for Internet Security for one product, such as Ubuntu, Kubernetes or an AWS account, with Level 1 and Level 2 profiles. Learn more in [CIS Benchmarks and CIS Controls](/standards/cis-benchmarks/).

### CIS Controls

A prioritised set of 18 security practices for a whole organisation from the Center for Internet Security, grouped into three Implementation Groups. Version 8.1 was released in 2024. Learn more in [CIS Benchmarks and CIS Controls](/standards/cis-benchmarks/).

### CISA KEV

The Known Exploited Vulnerabilities catalog published by the US Cybersecurity and Infrastructure Security Agency. It lists CVEs with evidence of real-world exploitation, which should be patched first. Learn more in [CVSS scoring and reading a pentest report](/offensive/cvss-pentest-reports/).

### Claim

A single statement inside a token, such as who the user is (sub), who issued the token (iss) or when it expires (exp). Learn more in [Sessions vs tokens, and verifying a JWT properly](/identity/sessions-tokens-jwt/).

### Clickjacking

Tricking a user into clicking something on your site by loading it invisibly inside an iframe on an attacker's page. The CSP frame-ancestors directive stops other sites from framing yours. Learn more in [Security misconfiguration and security headers](/web/security-misconfiguration/).

### Clinical risk management

A structured process for finding ways health software could harm a patient, judging how likely and severe each is, and putting controls in place. ISO 14971 and the NHS DCB0129 and DCB0160 standards describe it. Learn more in [Lab results and clinical safety](/healthcare/lab-results-clinical-safety/).

### Cloud metadata service

A special internal endpoint (such as 169.254.169.254 on AWS) that tells a virtual machine about itself and can hand out temporary cloud credentials to software running on it. Learn more in [Server-side request forgery (SSRF)](/web/ssrf/).

### Cluster autoscaler

A Kubernetes component that automatically adds nodes when workloads need capacity and removes underused nodes, which can delete evidence on those nodes during an incident. Learn more in [Forensics basics and evidence handling](/detection/forensics/).

### Collision

Two different inputs that produce the same hash output. A secure hash function makes collisions practically impossible to find; MD5 and SHA-1 are considered broken because collisions can be manufactured. Learn more in [Encoding vs hashing vs encryption](/crypto/encoding-hashing-encryption/).

### Command injection

A flaw where user input ends up inside an operating-system command, letting an attacker run their own commands on the server. Avoid it by passing arguments as a list rather than building a shell string. Learn more in [Injection: SQL, NoSQL and command injection](/web/injection/).

### Compliance

Meeting the requirements of a law, regulation, standard or contract, and being able to show evidence that you do. Being compliant is not the same as being secure. Learn more in [Security vs compliance vs privacy](/foundations/security-compliance-privacy/).

### Condition key

An extra test inside a cloud IAM policy that checks the context of a request, such as whether it came from a specific network endpoint or used TLS. The permission only applies when the condition is true. Learn more in [Cloud IAM: least privilege and workload identity](/cloud/cloud-iam/).

### Confidentiality

Making sure information can be read only by the people and systems allowed to read it. Encryption and access control are the main tools. Learn more in [The CIA triad](/foundations/cia-triad/).

### Configuration drift

The gap that appears when real infrastructure no longer matches the code that describes it, usually because someone changed it by hand. Drift can silently undo security settings. Learn more in [Infrastructure as code security and drift](/cloud/infrastructure-as-code/).

### Consent

A person's agreement to a specific use of their data. Under India's DPDP Act it must be free, specific, informed, unconditional and unambiguous, given by a clear action, and as easy to withdraw as to give. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### Consent artefact

In India's ABDM, a digitally signed, machine-readable record of a patient's consent that states who may receive which kinds of health records, for what purpose, for which dates and until when. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### Consent manager

Under India's DPDP Act, a company registered with the Data Protection Board that lets people give, review and withdraw consent through one interoperable platform. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### Constant-time comparison

Comparing two secret values in a way that always takes the same time, whether they differ in the first byte or the last. It stops attackers learning a signature or token byte by byte from response timing. Learn more in [Webhooks, idempotency and replay protection](/api/webhooks-idempotency/).

### Container

An ordinary process that the Linux kernel isolates with its own view of files, processes and network, plus resource limits. Containers share the host kernel, so they are lighter but less isolated than virtual machines. Learn more in [Container security: images, non-root users and scanning](/cloud/containers/).

### Container image

A packaged, read-only filesystem plus settings that a container starts from. It contains your app, its dependencies and usually a minimal operating system. Learn more in [Container security: images, non-root users and scanning](/cloud/containers/).

### Containment

The incident response step that stops an attack spreading or causing more harm, for example by disabling an account, revoking keys or isolating a server, ideally without destroying evidence. Learn more in [Incident response](/detection/incident-response/).

### Content Security Policy (CSP)

A response header that tells the browser which sources of scripts, styles, images and connections a page may use, and who may frame it. It limits the damage of injected script. Learn more in [Cross-site scripting (XSS)](/web/xss/).

### Continuous assurance

Checking security controls automatically and continuously, rather than once a year, so the evidence behind your claims stays current. Learn more in [How to claim "secure" honestly](/standards/claiming-secure/).

### Control plane

The management layer of a system that stores its state and makes decisions, as opposed to the parts that run the actual work. In Kubernetes it includes the API server, scheduler and etcd. Learn more in [The shared responsibility model](/cloud/shared-responsibility/).

### Cookie

A small piece of data a website asks the browser to store and send back on later requests. Cookies commonly carry session IDs, so their security flags matter. Learn more in [HTTP in depth: methods, headers, cookies and status codes](/systems/http-in-depth/).

### Cookie prefix

A special start to a cookie's name, such as __Host- or __Secure-, that makes the browser refuse the cookie unless it has safe attributes. __Host- requires Secure, Path=/ and no Domain, locking the cookie to one host. Learn more in [Browsers as a security boundary: origins, CORS and cookies](/systems/browser-security/).

### Correlation ID

A random identifier attached to each request and included in both the error response and the server logs. It lets engineers find the full private detail behind a short public error message. Learn more in [Error handling and information leakage](/api/error-handling/).

### Correlation rule

A detection rule that links several events, often within a time window and for the same user or IP, to spot a pattern that no single event reveals. Learn more in [SIEM and detection engineering basics](/detection/siem-detection-engineering/).

### CORS

Cross-Origin Resource Sharing, a set of HTTP headers that lets a server tell browsers which other origins may read its responses. It relaxes the same-origin policy; it does not block requests from being sent. Learn more in [Browsers as a security boundary: origins, CORS and cookies](/systems/browser-security/).

### Covered entity

Under HIPAA, a healthcare provider that conducts certain transactions electronically, a health plan, or a healthcare clearinghouse. HIPAA applies to these directly. Learn more in [HIPAA Security Rule basics](/healthcare/hipaa-security-rule/).

### Credential stuffing

An attack where usernames and passwords leaked from one site are automatically tried on other sites, exploiting the fact that people reuse passwords. Learn more in [Password storage](/crypto/password-storage/).

### Cross-site request forgery (CSRF)

An attack where a malicious website makes a logged-in user's browser send a request to another site, which the target site accepts because the browser attached the user's cookies. Learn more in [Cross-site request forgery (CSRF)](/web/csrf/).

### Cross-site scripting (XSS)

A flaw where an attacker gets their own JavaScript to run in other users' browsers on your site, so it can act as those users and read their data. Learn more in [Cross-site scripting (XSS)](/web/xss/).

### Crypto-shredding

Making data unrecoverable by destroying the encryption key that protects it, instead of finding and erasing every copy. It only works if no copy of the key survives. Learn more in [Data retention, deletion and backups](/data/retention-deletion-backups/).

### Cryptographically secure random number generator (CSPRNG)

A random number generator whose output cannot be predicted, even by someone who has seen many earlier outputs. Use it (for example Python's secrets module or Node's crypto.randomBytes) for keys, tokens and nonces. Learn more in [Randomness, nonces and tokens](/crypto/randomness-tokens/).

### CSRF token

A secret, unpredictable value that an app includes in its own forms or requests and checks on every state-changing request. Other websites cannot read it, so they cannot forge requests that include it. Learn more in [Cross-site request forgery (CSRF)](/web/csrf/).

### CVE

Common Vulnerabilities and Exposures: a public catalogue that gives each known security flaw in a product an ID such as CVE-2024-12345. Scanners use these IDs to report what is vulnerable. Learn more in [SAST, SCA, secret scanning and DAST](/sdlc/sast-sca-dast/).

### CVSS

The Common Vulnerability Scoring System, maintained by FIRST. It rates the severity of a vulnerability from 0.0 to 10.0 using a vector of standard metrics. It measures severity, not risk. Learn more in [CVSS scoring and reading a pentest report](/offensive/cvss-pentest-reports/).

### CWE

Common Weakness Enumeration, a numbered catalogue of software weakness types maintained by MITRE. For example, CWE-89 is SQL injection and CWE-79 is cross-site scripting. Learn more in [Injection: SQL, NoSQL and command injection](/web/injection/).

## D

### DAST

Dynamic application security testing: tools that send requests to a running application from the outside and look for weaknesses in the responses. OWASP ZAP is a common example. Learn more in [SAST, SCA, secret scanning and DAST](/sdlc/sast-sca-dast/).

### Data classification

Labelling each kind of data with a sensitivity level, such as Public, Internal, Confidential or Restricted. Each level carries rules for storage, access, logging, sharing and deletion. Learn more in [Data classification: PII, PHI and secrets](/data/data-classification/).

### Data fiduciary

Under India's DPDP Act, the organisation that decides why and how personal data is processed. It carries most of the legal duties, including security and breach notification. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### Data flow diagram

A simple picture of a system showing external entities, processes, data stores and the arrows of data moving between them. It is the usual starting point for a threat model. Learn more in [Threat modeling with STRIDE](/sdlc/threat-modeling-stride/).

### Data key

In envelope encryption, the key that actually encrypts your data locally. It is stored only in encrypted (wrapped) form next to the data, and is unwrapped by a key management service when needed. Learn more in [Key management, KMS and envelope encryption](/crypto/key-management/).

### Data minimisation

Collecting, storing and sharing only the data needed for a stated purpose, at the lowest precision that works, such as an age band instead of a birth date. Learn more in [Privacy by design and data minimisation](/data/privacy-by-design/).

### Data poisoning

Slipping crafted examples into a model's training, fine-tuning or retrieval data so it learns a harmful or hidden behaviour. Learn more in [OWASP Top 10 for LLM Applications](/ai/owasp-llm-top-10/).

### Data principal

Under India's DPDP Act, the person the personal data is about. For a child or a person with a lawful guardian, the parent or guardian acts for them. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### Data Protection Board of India

The body set up under India's DPDP Act to receive breach reports and complaints, hold inquiries and impose penalties. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### Database role

An identity inside a database such as Postgres that can own objects, hold privileges and, if allowed, log in. Separate roles let each component have only the access it needs. Learn more in [Database security: roles, GRANTs and row-level security](/data/database-security/).

### Database transaction

A group of database statements that succeed together or are all undone together. Combined with locks and constraints, transactions stop concurrent requests from seeing or creating inconsistent data. Learn more in [Business logic flaws and race conditions](/web/business-logic-race-conditions/).

### De-identification

Removing or transforming identifying details so data can no longer reasonably be linked to a specific person. Under HIPAA there are defined methods for doing this. Learn more in [Data leakage to LLM providers](/ai/data-leakage-llm/).

### Debug log

Operational log records that help engineers understand and troubleshoot what the code did. They should be short-lived and must not contain secrets or patient data. Learn more in [Logging without leaking: redaction, audit logs and debug logs](/data/logging-without-leaking/).

### Default privileges

A Postgres setting that applies chosen grants automatically to tables and other objects created in future. It stops new tables from being missed by earlier GRANT statements. Learn more in [Database security: roles, GRANTs and row-level security](/data/database-security/).

### Defense in depth

Using several independent layers of protection so that one failure does not expose everything. For example, app checks plus database row-level security. Learn more in [Core security principles](/foundations/security-principles/).

### Deny by default

A design rule where every action is refused unless a rule explicitly allows it, so a forgotten rule fails closed instead of open. Learn more in [Broken access control and IDOR](/web/broken-access-control/).

### Dependency confusion

An attack where someone publishes a public package with the same name as your private internal package, so a misconfigured installer picks the attacker's version. Learn more in [Supply chain security](/sdlc/supply-chain/).

### Deserialization

Turning stored or transmitted bytes back into objects in a program's memory. With some formats, such as Python pickle, loading untrusted bytes can run attacker code. Learn more in [Insecure deserialization and XXE](/web/deserialization-xxe/).

### Detection as code

Managing detection rules like software: stored in version control, reviewed in pull requests, tested automatically against sample events, and deployed by a pipeline. Learn more in [SIEM and detection engineering basics](/detection/siem-detection-engineering/).

### Detection engineering

The practice of designing, testing, tuning and maintaining the rules that spot attacker behaviour in logs, so alerts are accurate and useful. Learn more in [SIEM and detection engineering basics](/detection/siem-detection-engineering/).

### Digital forensics

The careful collection, preservation and analysis of digital evidence, such as logs and disk images, to work out what happened during an incident. Learn more in [Forensics basics and evidence handling](/detection/forensics/).

### Digital signature

A cryptographic proof, made with a private key, that data came from a particular signer and has not been changed. Anyone with the matching public key or certificate can check it. Learn more in [Asymmetric crypto, key exchange and signatures](/crypto/asymmetric-crypto/).

### Disaster recovery

The plans, tools and practice needed to bring systems and data back after a major failure such as a region outage, deletion or ransomware. Learn more in [Backups, disaster recovery and ransomware readiness](/detection/backups-disaster-recovery/).

### Distroless image

A container base image that contains only a language runtime and its essential libraries, with no shell or package manager. It is smaller and gives an attacker fewer tools. Learn more in [Container security: images, non-root users and scanning](/cloud/containers/).

### DNS

The Domain Name System, the internet's address book. It turns names like app.example.com into IP addresses that computers can connect to. Learn more in [Networking basics: IP, ports, TCP, UDP and DNS](/systems/networking-basics/).

### DNS exfiltration

Smuggling stolen data out of a network by encoding it into DNS lookups for a domain the attacker controls. It works even where normal web traffic is blocked unless DNS is filtered too. Learn more in [Network segmentation and egress control](/cloud/network-segmentation/).

### DNS rebinding

A trick where an attacker's domain name resolves to a harmless public IP address when it is checked, then to an internal address when it is actually used, bypassing IP filters. Learn more in [Server-side request forgery (SSRF)](/web/ssrf/).

### DOM-based XSS

Cross-site scripting caused entirely by browser-side JavaScript that reads attacker-controlled data, such as the URL fragment, and writes it into the page unsafely. Learn more in [Cross-site scripting (XSS)](/web/xss/).

### DPDP Act

India's Digital Personal Data Protection Act 2023, with the DPDP Rules 2025. It governs how organisations collect and process personal data, built around consent and specified purposes. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

## E

### ECB mode

Electronic Codebook, a block cipher mode that encrypts each block separately with the same key. Identical input blocks give identical output blocks, so patterns in the data leak; it should never be used. Learn more in [Symmetric encryption (AES-GCM)](/crypto/symmetric-encryption/).

### Ed25519

A modern digital signature scheme with small keys and signatures, high speed and a design that is hard to misuse. A good default when you need to sign data. Learn more in [Asymmetric crypto, key exchange and signatures](/crypto/asymmetric-crypto/).

### Egress control

Restricting where your servers are allowed to send outbound traffic, usually with an allow-list of destinations. It stops stolen data from leaving and limits what malicious code can reach. Learn more in [Network segmentation and egress control](/cloud/network-segmentation/).

### Egress gateway

A single internal service that is the only approved path from your network to an outside service, such as an LLM API. It holds the credentials and enforces checks like redaction and logging. Learn more in [Data leakage to LLM providers](/ai/data-leakage-llm/).

### Elliptic-curve Diffie-Hellman (ECDH)

A key exchange method in which two parties each combine their own private key with the other's public key to arrive at the same shared secret, without ever sending that secret over the network. Learn more in [Asymmetric crypto, key exchange and signatures](/crypto/asymmetric-crypto/).

### Email verification

Proving that a user controls an email address by sending a secret link or code to it. Until verified, an email address is only a claim. Learn more in [Invitations, account linking and email verification](/identity/invitations-account-linking/).

### Embedding

A list of numbers that represents the meaning of a piece of text, so similar texts get similar numbers. Used for semantic search in RAG systems. Learn more in [OWASP Top 10 for LLM Applications](/ai/owasp-llm-top-10/).

### Encoding

Converting data into a different format (such as Base64, URL encoding or UTF-8) so a system can store or transmit it. It uses no secret and is reversible by anyone, so it is not a security control. Learn more in [Encoding vs hashing vs encryption](/crypto/encoding-hashing-encryption/).

### Encryption

Transforming readable data into scrambled ciphertext that only someone with the right key can turn back. It protects confidentiality, and some modes also detect tampering. Learn more in [Encoding vs hashing vs encryption](/crypto/encoding-hashing-encryption/).

### Encryption at rest

Encrypting data while it is stored, on disks, in databases or in backups. It protects against someone obtaining a copy of the storage without the key, not against someone who can query the running system. Learn more in [Encryption at rest and in transit](/data/encryption-at-rest-in-transit/).

### Encryption in transit

Encrypting data while it travels across a network, usually with TLS. It stops eavesdroppers on the network path from reading or changing the data. Learn more in [Encryption at rest and in transit](/data/encryption-at-rest-in-transit/).

### Entropy

A measure, in bits, of how unpredictable a value is. A value with 128 bits of entropy is one of 2^128 equally likely possibilities, far too many to guess. Learn more in [Randomness, nonces and tokens](/crypto/randomness-tokens/).

### Entry point

One specific place where outside input enters a system, such as an API endpoint, a file upload, a webhook or an open port. The attack surface is the set of all entry points. Learn more in [Attack surface and trust boundaries](/foundations/attack-surface/).

### Enumeration

Discovering which accounts, records or resources exist by probing a system and watching how its answers differ. Different error messages, status codes or response times often make it possible. Learn more in [Rate limiting, brute force and enumeration](/web/rate-limiting/).

### Envelope encryption

Encrypting data with a local data key, then encrypting that data key with a master key held in a key management service. You store the wrapped data key with the data, so the master key never leaves the KMS. Learn more in [Key management, KMS and envelope encryption](/crypto/key-management/).

### Environment separation

Keeping development, staging and production apart in their cloud accounts, credentials, data and configuration. A mistake or breach in one environment then cannot reach the others. Learn more in [Environment separation: dev, staging and prod](/cloud/environment-separation/).

### Environment variable

A named value, such as DATABASE_URL, that the operating system hands to a program when it starts. Apps commonly read configuration and secrets from them. Learn more in [Secrets management](/sdlc/secrets-management/).

### Ephemeral environment

A short-lived copy of an application, often with fake data, created for one test run or pull request and destroyed afterwards. Learn more in [Security testing in CI](/sdlc/security-in-ci/).

### EPSS

The Exploit Prediction Scoring System from FIRST. It estimates the probability that a published CVE will be exploited in the wild in the next 30 days, helping teams decide what to patch first. Learn more in [CVSS scoring and reading a pentest report](/offensive/cvss-pentest-reports/).

### Eradication

The incident response step that removes the root cause and every foothold the attacker left behind, such as backdoors, rogue accounts or vulnerable code. Learn more in [Incident response](/detection/incident-response/).

### Eval set

A collection of test inputs for an AI feature, each paired with the conditions a safe or correct answer must meet. It is run repeatedly to measure and track failure rates. Learn more in [Red-teaming an LLM feature](/ai/llm-red-teaming/).

### Excessive agency

Giving an AI model more tools, permission or autonomy than its task needs, so a confused or manipulated model can cause real harm. Learn more in [Tool and agent security](/ai/tool-agent-security/).

### Expert Determination

One of HIPAA's two de-identification methods: a qualified statistical expert analyses the data and its use, concludes the re-identification risk is very small, and documents why. Learn more in [Data leakage to LLM providers](/ai/data-leakage-llm/).

### Exploit

A technique or piece of code that takes advantage of a vulnerability to make a system do something it should not. Learn more in [Threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

## F

### Fail safe

Designing systems so that when something goes wrong or is missing, they deny access rather than allow it. A missing tenant ID should return no rows, not all rows. Learn more in [Core security principles](/foundations/security-principles/).

### False positive

An alert or finding that turns out to be harmless, such as a user mistyping their own password several times. Too many of them cause alert fatigue. Learn more in [SIEM and detection engineering basics](/detection/siem-detection-engineering/).

### Feature flag

A setting that turns a code path on or off at run time without a new deployment. Flags are useful for rollouts but are not a security control on their own. Learn more in [Environment separation: dev, staging and prod](/cloud/environment-separation/).

### FHIR

Fast Healthcare Interoperability Resources, the HL7 standard for exchanging health records over a REST-style API. Data is modelled as resources such as Patient, Observation and MedicationRequest. Learn more in [FHIR security](/healthcare/fhir-security/).

### File permissions

Rules on a Linux file or directory saying whether its owner, its group and everyone else may read, write or execute it, often written like rw-r----- or 0640. Learn more in [Processes, memory, users and permissions on Linux](/systems/linux-processes-permissions/).

### Forward secrecy

A property of TLS and other protocols where each connection uses fresh temporary keys, so stealing a server's long-term key later cannot decrypt traffic recorded earlier. Learn more in [TLS and HTTPS: what the padlock promises](/systems/tls-https/).

### Full-disk encryption

Encrypting an entire storage volume so its contents are unreadable without the key. The running machine decrypts it transparently, so it protects lost or stolen disks and snapshots, not live access. Learn more in [Encryption at rest and in transit](/data/encryption-at-rest-in-transit/).

### Fuzzing

Automatically sending many unexpected, malformed or random inputs to a program to find crashes, errors or unusual behaviour that may reveal a vulnerability. Learn more in [Using Burp Suite or OWASP ZAP against a local lab](/offensive/burp-zap/).

## G

### GraphQL

A query language for APIs where the client sends one query naming exactly the fields and nested objects it wants. Its flexibility means authorization and cost limits must be enforced per field and per query. Learn more in [GraphQL and FHIR-style APIs](/api/graphql-fhir/).

### GraphQL introspection

A built-in GraphQL feature that lets a client ask the server for its complete schema: every type, field and argument. Handy in development, it gives attackers a map if left on in production. Learn more in [GraphQL and FHIR-style APIs](/api/graphql-fhir/).

## H

### Hallucination

When a language model states something false or invented with full confidence, such as a medication dose that was never mentioned. Learn more in [OWASP Top 10 for LLM Applications](/ai/owasp-llm-top-10/).

### Hard delete

Actually removing a record from storage, for example with SQL DELETE. Copies in backups, logs and other systems still need separate handling. Learn more in [Data retention, deletion and backups](/data/retention-deletion-backups/).

### Hash function

A one-way function that turns any data into a short fixed-size fingerprint. Changing even one byte of the input changes the fingerprint completely, which is why hashes prove files are unchanged. Learn more in [Encoding vs hashing vs encryption](/crypto/encoding-hashing-encryption/).

### Health information provider (HIP)

In India's ABDM, a facility such as a clinic, lab or hospital that holds health records and shares them when a valid consent artefact allows it. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### Health information user (HIU)

In India's ABDM, a party such as another clinic that requests a patient's health records with the patient's consent and may use them only for the stated purpose. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### HIPAA

The US Health Insurance Portability and Accountability Act, whose Privacy and Security Rules govern how health information is protected. It applies to healthcare providers, insurers and their business associates. Learn more in [HIPAA Security Rule basics](/healthcare/hipaa-security-rule/).

### HITRUST

A certifiable security framework common in US healthcare that combines requirements from HIPAA, NIST, ISO and other sources into one assessment. Learn more in [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

### HMAC

Hash-based message authentication code: a short fingerprint computed from a message and a shared secret key. Only someone with the key can produce it, so it proves the message is authentic and unchanged. Learn more in [Webhooks, idempotency and replay protection](/api/webhooks-idempotency/).

### HSTS

HTTP Strict Transport Security: a response header telling the browser to use only HTTPS for a domain for a set time, which blocks downgrade attacks to plain HTTP. Learn more in [TLS and HTTPS: what the padlock promises](/systems/tls-https/).

### HTTP method

The verb at the start of an HTTP request, such as GET, POST, PUT, PATCH or DELETE, saying what the client wants to do. GET should never change data. Learn more in [HTTP in depth: methods, headers, cookies and status codes](/systems/http-in-depth/).

### HttpOnly

A cookie attribute that hides the cookie from JavaScript in the page, so a script injected through XSS cannot simply read and steal it. Learn more in [Browsers as a security boundary: origins, CORS and cookies](/systems/browser-security/).

### Human-in-the-loop

A design where a person must review and approve an AI's proposed action or output before it takes effect. Learn more in [Prompt injection](/ai/prompt-injection/).

## I

### IaaS

Infrastructure as a service: renting raw virtual machines, disks and networks from a cloud provider. You are responsible for the operating system and everything above it. Learn more in [The shared responsibility model](/cloud/shared-responsibility/).

### IAM

Identity and access management: the system that decides which people and programs may perform which actions on which resources. In the cloud it controls access to every API. Learn more in [Cloud IAM: least privilege and workload identity](/cloud/cloud-iam/).

### IAM policy

A document that lists which actions an identity may or may not perform on which resources, optionally under conditions. Anything not explicitly allowed is denied. Learn more in [Cloud IAM: least privilege and workload identity](/cloud/cloud-iam/).

### ID token

In OpenID Connect, a signed JWT that tells the client app who logged in and when. The app verifies it once at login; it is not meant to be sent to APIs. Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### Idempotency

The property that doing an operation several times has the same effect as doing it once. APIs use idempotency keys so retried requests do not charge or refund twice. Learn more in [Webhooks, idempotency and replay protection](/api/webhooks-idempotency/).

### Idempotency key

A unique value a client sends with a request, often in an Idempotency-Key header, so the server can recognise a retry. The server returns the stored result instead of doing the work again. Learn more in [Webhooks, idempotency and replay protection](/api/webhooks-idempotency/).

### Identity assurance level (IAL)

NIST SP 800-63A's three levels of confidence that a person is who they claim to be, from IAL1 (basic proofing) to IAL3 (in-person or supervised proofing). Learn more in [Patient-portal identity binding](/healthcare/patient-identity-binding/).

### Identity proofing

Checking that a person is who they claim to be in the real world, using evidence such as an ID document, before binding an account to that identity. Learn more in [Patient-portal identity binding](/healthcare/patient-identity-binding/).

### Identity provider (IdP)

A service that handles user sign-in and issues tokens saying who the user is, such as Clerk, Auth0 or Okta. Your app trusts the IdP instead of managing passwords itself. Learn more in [Using an identity provider (Clerk, Auth0, Firebase)](/identity/identity-providers/).

### IDOR

Insecure direct object reference: an application uses an identifier from the request, such as a record ID, without checking the caller may access that record. In APIs the same bug is called BOLA. Learn more in [Broken access control and IDOR](/web/broken-access-control/).

### Image layer

One stacked set of file changes inside a container image, created by a build instruction. Files deleted in a later layer still exist in the earlier one. Learn more in [Container security: images, non-root users and scanning](/cloud/containers/).

### Image scanning

Listing the packages inside a container image and checking them against databases of known vulnerabilities, secrets and misconfigurations. Tools include Trivy and registry-built-in scanners. Learn more in [Container security: images, non-root users and scanning](/cloud/containers/).

### IMDSv2

Version 2 of the AWS EC2 instance metadata service. It requires a session token obtained with a PUT request, which blocks most SSRF attacks that can only send simple GET requests. Learn more in [Server-side request forgery (SSRF)](/web/ssrf/).

### Immutable backup

A backup stored so that nobody, not even an administrator, can change or delete it until a set retention period ends, which protects it from ransomware. Learn more in [Backups, disaster recovery and ransomware readiness](/detection/backups-disaster-recovery/).

### Impact

How much harm a threat would cause if it happened, for example to patients, money, reputation or legal standing. It is the other input to a risk rating alongside likelihood. Learn more in [Threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

### Implicit flow

A retired OAuth 2.0 flow that returned access tokens directly in the browser's URL fragment. It leaked tokens easily and is discouraged by RFC 9700 (2025). Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### Incident response

The planned, practised process for handling a security incident: preparing, detecting and analysing, containing, removing the cause, recovering, and learning from it. Learn more in [Incident response](/detection/incident-response/).

### Indicator of compromise (IOC)

A piece of evidence that suggests a system has been attacked, such as a known malicious IP address, a file hash or an unusual user agent. Learn more in [Forensics basics and evidence handling](/detection/forensics/).

### Indirect prompt injection

Prompt injection hidden in content the model processes on someone's behalf, such as an uploaded document or web page, rather than typed by the user talking to the model. Learn more in [Prompt injection](/ai/prompt-injection/).

### Information blocking

Under the US 21st Century Cures Act, a practice by a provider, health IT developer or network that is likely to interfere with access to electronic health information, unless an exception applies. Learn more in [Lab results and clinical safety](/healthcare/lab-results-clinical-safety/).

### Information leakage

Revealing internal details, such as stack traces, database errors, software versions or whether a record exists, that help an attacker. It often happens through error messages and status codes. Learn more in [Error handling and information leakage](/api/error-handling/).

### Information security management system (ISMS)

The management loop an organisation uses to run security: define scope, assess risks, choose controls, operate them, measure and improve. It is a process, not a piece of software. Learn more in [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

### Infrastructure as code (IaC)

Describing cloud resources such as networks, databases and permissions in version-controlled files that a tool like Terraform applies. Changes can then be reviewed, scanned and repeated. Learn more in [Infrastructure as code security and drift](/cloud/infrastructure-as-code/).

### Inject

A new piece of scenario information that a facilitator reveals during an exercise, such as a fresh alert or a customer email, to move the scenario forward and test decisions. Learn more in [Incident response](/detection/incident-response/).

### Injection

A class of attack where untrusted input is interpreted as code or commands, for example as part of a SQL query or shell command. Keeping data separate from code prevents it. Learn more in [Injection: SQL, NoSQL and command injection](/web/injection/).

### Input validation

Checking that incoming data matches an expected shape, such as field names, types, lengths and formats, before the application uses it. Invalid input is rejected rather than repaired. Learn more in [Input validation and mass assignment](/api/input-validation/).

### Insider threat

Risk that comes from people who already have legitimate access, such as staff or contractors, whether through malice, curiosity or mistakes. Learn more in [Threat actors and attack models](/foundations/threat-actors/).

### Integrity

The property that data is accurate and has not been changed except by authorised actions. Validation, access control, versioning and cryptographic checks protect it. Learn more in [The CIA triad](/foundations/cia-triad/).

### Intercepting proxy

A tool that sits between a browser and a server so a tester can view, pause, edit and replay every request and response. Burp Suite and OWASP ZAP are common examples. Learn more in [Using Burp Suite or OWASP ZAP against a local lab](/offensive/burp-zap/).

### Invite code

A random, single-use, short-lived secret issued through a trusted channel (such as a clinic front desk) that proves the person redeeming it is the intended recipient. Learn more in [Patient-portal identity binding](/healthcare/patient-identity-binding/).

### Invite token

A one-time random secret, sent by email, that lets an invited person join a specific organisation with a specific role. It should expire, be single use and be stored hashed. Learn more in [Invitations, account linking and email verification](/identity/invitations-account-linking/).

### IP address

A numeric address, such as 203.0.113.10 (IPv4) or 2001:db8::10 (IPv6), that identifies a machine's network interface so traffic can be delivered to it. Learn more in [Networking basics: IP, ports, TCP, UDP and DNS](/systems/networking-basics/).

### ISO/IEC 27001

An international standard for running an information security management system. Organisations can be certified against it by an accredited auditor; the 2022 edition has 93 Annex A controls. Learn more in [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

## J

### Jailbreak

A direct prompt injection aimed at getting a model to ignore its safety training or rules, often using role-play or tricky framing. Learn more in [Prompt injection](/ai/prompt-injection/).

### JWKS

JSON Web Key Set: a published JSON document listing an issuer's public keys, each with a key ID (kid), used to verify the signatures on its tokens. Learn more in [Sessions vs tokens, and verifying a JWT properly](/identity/sessions-tokens-jwt/).

### JWT

JSON Web Token: a compact, signed token carrying claims such as who the user is and when the token expires. The server must verify its signature, algorithm, issuer, audience and expiry before trusting it. Learn more in [Sessions vs tokens, and verifying a JWT properly](/identity/sessions-tokens-jwt/).

## K

### Key

The secret value that controls a cryptographic algorithm such as encryption or signing. The algorithm is public; all of the security depends on keeping the key secret. Learn more in [Encoding vs hashing vs encryption](/crypto/encoding-hashing-encryption/).

### Key encryption key (KEK)

A key whose only job is to encrypt (wrap) other keys. In envelope encryption it lives inside a key management service and never leaves it. Learn more in [Key management, KMS and envelope encryption](/crypto/key-management/).

### Key exchange

A method that lets two parties agree on a shared secret key over a public network, even if an eavesdropper sees every message they send. Learn more in [Asymmetric crypto, key exchange and signatures](/crypto/asymmetric-crypto/).

### Key management service (KMS)

A managed service (such as AWS KMS, Google Cloud KMS or Azure Key Vault) that stores encryption keys in hardened hardware and performs operations with them, with access control and audit logs, without exposing the keys. Learn more in [Key management, KMS and envelope encryption](/crypto/key-management/).

### Key rotation

Replacing a cryptographic key with a new one, on a schedule or after a suspected leak. It limits how much data any one key protects and how long a stolen key stays useful. Learn more in [Key management, KMS and envelope encryption](/crypto/key-management/).

### Kill chain

A model, popularised by Lockheed Martin, that describes an intrusion as a sequence of stages from reconnaissance to the final goal. Defenders can stop the attack by breaking any stage. Learn more in [Threat actors and attack models](/foundations/threat-actors/).

### Kubernetes Secret

A Kubernetes object for holding sensitive values such as passwords. Its values are only base64 encoded, so it needs encryption at rest and tight access control to be safe. Learn more in [Kubernetes security](/cloud/kubernetes/).

## L

### Large language model (LLM)

A machine-learning model trained on huge amounts of text that generates text by predicting likely next words. It powers chatbots, summarisers and AI agents. Learn more in [OWASP Top 10 for LLM Applications](/ai/owasp-llm-top-10/).

### Launch context

In SMART on FHIR, the patient or encounter a session is bound to, returned with the access token. The server must enforce it rather than trust values the app sends later. Learn more in [FHIR security](/healthcare/fhir-security/).

### Least privilege

Giving every user, service and component only the access it needs to do its job, and nothing more, so a compromise does as little damage as possible. Learn more in [Core security principles](/foundations/security-principles/).

### Legal hold

An instruction, usually from lawyers, to preserve specific data because of litigation or an investigation. It overrides normal deletion schedules until released. Learn more in [Data retention, deletion and backups](/data/retention-deletion-backups/).

### Likelihood

How probable it is that a threat actually happens, based on how easy, cheap and attractive the attack is. It is one of the two inputs to a risk rating. Learn more in [Threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

### Linux capabilities

Root's powers on Linux split into about 40 separate pieces, such as binding low ports or reading other processes' memory, so a program can be given just the ones it needs. Learn more in [Processes, memory, users and permissions on Linux](/systems/linux-processes-permissions/).

### LLM-as-judge

Using a second language model to grade another model's output against a rubric, for checks too fuzzy for simple string matching. Its verdicts can be wrong and should be sampled by a human. Learn more in [Red-teaming an LLM feature](/ai/llm-red-teaming/).

### Lockfile

A file such as package-lock.json or uv.lock that records the exact version, and usually a hash, of every dependency, so every install gets identical code. Learn more in [Supply chain security](/sdlc/supply-chain/).

### Log normalisation

Converting logs from different sources, which name the same things differently, into one shared schema so a single query or rule works across all of them. Learn more in [SIEM and detection engineering basics](/detection/siem-detection-engineering/).

## M

### Machine-in-the-middle (MITM)

An attack where someone secretly sits between two parties, relaying and possibly reading or altering their traffic. TLS with proper certificate checking prevents it. Learn more in [Encryption at rest and in transit](/data/encryption-at-rest-in-transit/).

### Managed Kubernetes

A Kubernetes service such as EKS, GKE or AKS where the cloud provider runs the control plane. You still secure your workloads, permissions, network rules and often the worker nodes. Learn more in [The shared responsibility model](/cloud/shared-responsibility/).

### Markdown image exfiltration

An attack where a model is tricked into writing a markdown image whose URL contains stolen data, so the app's renderer sends that data to the attacker's server automatically. Learn more in [Prompt injection](/ai/prompt-injection/).

### Mass assignment

A bug where an API copies fields from the request body directly onto a stored object, letting a caller set fields they should not, such as role or tenant ID. Explicit input models prevent it. Learn more in [Input validation and mass assignment](/api/input-validation/).

### Message authentication code (MAC)

A short tag computed from a message and a secret key. Anyone with the key can check the tag to confirm the message was not changed; HMAC is the most common kind. Learn more in [Symmetric encryption (AES-GCM)](/crypto/symmetric-encryption/).

### MFA

Multi-factor authentication: requiring a second proof of identity, such as an authenticator app code or a passkey, in addition to a password, so a stolen password alone is not enough. Learn more in [Passwords, MFA, passkeys and WebAuthn](/identity/passwords-mfa-passkeys/).

### MIME sniffing

When a browser ignores the declared Content-Type of a response and guesses the type from the bytes. It can turn an uploaded 'text' file into a running web page; the header X-Content-Type-Options: nosniff turns it off. Learn more in [Insecure file upload](/web/file-upload/).

### MITRE ATT&CK

A free, public catalogue of real-world attacker tactics and techniques, each with an ID. Defenders use it to describe attacks and to map which behaviours their detections cover. Learn more in [Threat actors and attack models](/foundations/threat-actors/).

### Multi-stage build

A Dockerfile technique that builds the app in one image with full tools, then copies only the results into a smaller final image. Build tools and caches never reach production. Learn more in [Container security: images, non-root users and scanning](/cloud/containers/).

### Multi-tenancy

One system serving many customers (tenants), such as many clinics, from shared infrastructure. Each tenant's data must stay invisible to the others. Learn more in [Authorization models - RBAC, ABAC, ReBAC and multi-tenancy](/identity/authorization-models/).

## N

### Named entity recognition (NER)

A machine-learning technique that finds things like person names, places and dates in free text. Used in redaction tools to spot identifiers that have no fixed format. Learn more in [Data leakage to LLM providers](/ai/data-leakage-llm/).

### Namespace

In Kubernetes, a named partition of a cluster used to group workloads and apply permissions, quotas and policies to them. It is an organizing boundary, not a strong security wall by itself. Learn more in [Kubernetes security](/cloud/kubernetes/).

### NAT gateway

A network device that lets servers without public addresses start outbound internet connections while blocking new inbound ones. It does not filter where traffic goes. Learn more in [Network segmentation and egress control](/cloud/network-segmentation/).

### Network segmentation

Dividing a network into zones and controlling which zones may talk to each other. A breach in one zone then cannot freely reach the others. Learn more in [Network segmentation and egress control](/cloud/network-segmentation/).

### NetworkPolicy

A Kubernetes resource that defines which pods may send traffic to or receive traffic from which other pods, namespaces or IP ranges. It needs a network plugin that enforces it. Learn more in [Kubernetes security](/cloud/kubernetes/).

### NIST Cybersecurity Framework (CSF)

Free guidance from the US National Institute of Standards and Technology that organises security outcomes into six functions: Govern, Identify, Protect, Detect, Respond and Recover. Version 2.0 was published in 2024. Learn more in [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

### Non-repudiation

Evidence strong enough that someone cannot credibly deny having performed an action, such as signing a document. Digital signatures support it because only the signer holds the private key. Learn more in [The CIA triad](/foundations/cia-triad/).

### Nonce

A number used once. In encryption it must never repeat under the same key; in protocols it is a fresh random value that stops old messages from being replayed. Learn more in [Randomness, nonces and tokens](/crypto/randomness-tokens/).

### NoSQL injection

Injection into a document-database query, for example sending a MongoDB operator like $ne where the app expected a plain string, so the query matches records it should not. Learn more in [Injection: SQL, NoSQL and command injection](/web/injection/).

## O

### OAuth 2.0

A standard that lets an app get limited access to an API on a user's behalf without seeing their password. It underlies most 'sign in with' and delegated-access flows. Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### OpenAPI

A standard, machine-readable format for describing an HTTP API: its routes, methods, parameters and responses. FastAPI generates one automatically. Learn more in [Recon and mapping your own app](/offensive/recon-mapping/).

### OpenID Connect (OIDC)

An identity layer on top of OAuth 2.0 that lets one system prove who a user or workload is to another using signed tokens. CI systems use it to log in to clouds without stored keys. Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### Order of volatility

The rule that evidence which disappears fastest, like memory and running processes, should be collected before longer-lasting evidence like disks and archived logs. Learn more in [Forensics basics and evidence handling](/detection/forensics/).

### Origin

The combination of scheme, host and port of a web address, such as https://app.example.com:443. Browsers use the origin as the boundary that decides which pages can read each other's data. Learn more in [Browsers as a security boundary: origins, CORS and cookies](/systems/browser-security/).

### Output encoding

Converting special characters such as < and " into safe forms like &lt; and &quot; for the exact place they appear, so the browser shows them as text rather than running them as code. Learn more in [Cross-site scripting (XSS)](/web/xss/).

### OWASP

The Open Worldwide Application Security Project, a nonprofit community that publishes free resources such as the OWASP Top 10, the cheat sheets and ASVS. Learn more in [Injection: SQL, NoSQL and command injection](/web/injection/).

## P

### PaaS

Platform as a service: a cloud provider runs a platform such as a database or app host for you and patches it. You still own its configuration, access and data. Learn more in [The shared responsibility model](/cloud/shared-responsibility/).

### Packet

A chunk of data sent over a network, wrapped in layered headers (such as Ethernet, IP and TCP) that tell each part of the network where it goes. Learn more in [Networking basics: IP, ports, TCP, UDP and DNS](/systems/networking-basics/).

### Parameterized query

A database query written with placeholders, where the values are sent separately from the SQL text. The database never parses those values as code, which prevents SQL injection. Learn more in [Injection: SQL, NoSQL and command injection](/web/injection/).

### Passkey

A login credential based on public-key cryptography, stored on a device or password manager, that replaces a password and cannot be phished or reused on another site. Learn more in [Passwords, MFA, passkeys and WebAuthn](/identity/passwords-mfa-passkeys/).

### Path traversal

An attack that puts sequences like ../ into a file name or path so the server reads or writes files outside the folder it intended. Fix it by never building paths from user input; let the server choose file names. Learn more in [Insecure file upload](/web/file-upload/).

### Patient compartment

The set of FHIR resources that belong to a single patient, as defined by the FHIR specification. Patient-facing requests should only search within the caller's own compartment. Learn more in [GraphQL and FHIR-style APIs](/api/graphql-fhir/).

### Patient link

A record that binds a user account to a specific patient record, with a relationship (self, parent, guardian), an access level, how it was verified, and dates it is valid. Learn more in [Patient-portal identity binding](/healthcare/patient-identity-binding/).

### Penetration test

An authorized, simulated attack on a system by skilled testers to find weaknesses before real attackers do. It always needs written permission and an agreed scope. Learn more in [What penetration testing is (and isn't)](/offensive/what-is-pentesting/).

### Pepper

A secret key mixed into every password before hashing and stored outside the database, for example in a secrets manager. An attacker who steals only the database cannot start guessing passwords without it. Learn more in [Password storage](/crypto/password-storage/).

### Persistence

Attacker techniques for keeping access to a system after reboots, password changes or other interruptions, such as adding a scheduled job or a new account. Learn more in [Red, blue and purple teams](/offensive/red-blue-purple/).

### Personally identifiable information (PII)

Any information that can identify a specific person, alone or combined with other data. Examples include name, email, phone number, address, date of birth and IP address. Learn more in [Data classification: PII, PHI and secrets](/data/data-classification/).

### PHI

Protected health information: health information, such as a diagnosis, lab result or appointment, that is linked to an identifiable person and held by a healthcare organisation or its vendors. It is a term from the US HIPAA rules. Learn more in [Data classification: PII, PHI and secrets](/data/data-classification/).

### Phishing

Tricking people, usually by email or message, into revealing passwords, approving logins or running malware by pretending to be someone trustworthy. Learn more in [Threat actors and attack models](/foundations/threat-actors/).

### Phishing resistance

A property of an authenticator that cannot be used on a fake site even if the user is fooled, because the proof is tied to the real site's domain. Passkeys have it; SMS and TOTP codes do not. Learn more in [Passwords, MFA, passkeys and WebAuthn](/identity/passwords-mfa-passkeys/).

### PKCE

Proof Key for Code Exchange: an OAuth extension where the app sends a hash of a secret when starting login and the secret itself when redeeming the code, so a stolen code is useless. Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### Plaintext

Data in its normal, readable form, before encryption or after decryption. Anyone who can see plaintext can read it. Learn more in [Encoding vs hashing vs encryption](/crypto/encoding-hashing-encryption/).

### Pod

The smallest unit Kubernetes runs: one or more containers that share a network address and storage. Pods are created, replaced and scaled by higher-level objects such as Deployments. Learn more in [Kubernetes security](/cloud/kubernetes/).

### Pod Security Standards

Kubernetes' built-in sets of rules (privileged, baseline and restricted) for how locked-down a pod must be, such as forbidding root users or privileged containers. Learn more in [Kubernetes security](/cloud/kubernetes/).

### Point-in-time recovery (PITR)

Restoring a database to its exact state at a chosen past moment, by combining a base backup with the logged changes made after it. Learn more in [Backups, disaster recovery and ransomware readiness](/detection/backups-disaster-recovery/).

### Policy as code

Writing security and compliance rules as code, for example in Rego, that automatically check proposed changes and block those that break the rules. The rules are versioned and reviewed like any code. Learn more in [Infrastructure as code security and drift](/cloud/infrastructure-as-code/).

### Port

A number from 0 to 65535 that picks one service on a machine, such as 443 for HTTPS or 5432 for Postgres. Each listening port is a possible way in. Learn more in [Networking basics: IP, ports, TCP, UDP and DNS](/systems/networking-basics/).

### Pre-account takeover

An attack where someone registers an account with a victim's email before the victim does, then keeps access after the app later links the victim's real login to that account. Learn more in [Invitations, account linking and email verification](/identity/invitations-account-linking/).

### Presigned URL

A short-lived link, signed by your server's cloud credentials, that lets whoever holds it perform one specific storage action, such as uploading or downloading one file. Anyone with the link can use it until it expires. Learn more in [Insecure file upload](/web/file-upload/).

### Principle of least privilege

The design rule that every user, service and process should have only the permissions it needs to do its job, which limits damage when something is compromised. Learn more in [Core security principles](/foundations/security-principles/).

### Privacy

People's ability to control how information about them is collected, used and shared. It overlaps with security but also covers whether data should be collected at all. Learn more in [Security vs compliance vs privacy](/foundations/security-compliance-privacy/).

### Privacy by design

A framework, set out by Ann Cavoukian in seven principles, for building privacy into a system's architecture and defaults from the start rather than adding it later. Learn more in [Privacy by design and data minimisation](/data/privacy-by-design/).

### Private endpoint

A way to reach a cloud service such as storage or a key service from inside your private network, without crossing the public internet. Examples are AWS PrivateLink and Azure Private Link. Learn more in [Network segmentation and egress control](/cloud/network-segmentation/).

### Private key

The secret half of an asymmetric key pair. Its owner uses it to sign or decrypt, and anyone who obtains it can impersonate the owner. Learn more in [Asymmetric crypto, key exchange and signatures](/crypto/asymmetric-crypto/).

### Privilege escalation

When an attacker turns limited access, such as a normal user account or a compromised app process, into more powerful access, such as root or admin. Learn more in [Processes, memory, users and permissions on Linux](/systems/linux-processes-permissions/).

### Problem details

A standard JSON format for HTTP API error responses, defined in RFC 9457 and served as application/problem+json. It gives every error the same small set of fields such as type, title and status. Learn more in [Error handling and information leakage](/api/error-handling/).

### Process

A running program on an operating system, with its own memory, open files and network connections, and a user identity that decides what it may access. Learn more in [Processes, memory, users and permissions on Linux](/systems/linux-processes-permissions/).

### Prompt injection

An attack where text given to a large language model contains instructions that override what the developer intended. It can come directly from a user or hidden in documents the model reads. Learn more in [Prompt injection](/ai/prompt-injection/).

### Prototype pollution

A JavaScript bug where user input sets properties on Object.prototype, the shared parent of all objects, so every object in the program suddenly has attacker-chosen values. It usually comes from unsafe deep-merge code. Learn more in [Insecure deserialization and XXE](/web/deserialization-xxe/).

### Provenance

A signed record describing how a software artifact was built: which source commit, which build platform and which steps. It lets you check an artifact came from where it claims. Learn more in [Supply chain security](/sdlc/supply-chain/).

### Proxy access

When one person, such as a parent, guardian or carer, accesses another patient's records through their own login and a recorded relationship. Learn more in [Patient-portal identity binding](/healthcare/patient-identity-binding/).

### Pseudonymisation

Replacing direct identifiers with consistent stand-ins, such as random IDs or keyed hashes, while keeping the re-linking information separate. The result is still personal data. Learn more in [Privacy by design and data minimisation](/data/privacy-by-design/).

### Public key

The shareable half of an asymmetric key pair. Others use it to verify your signatures or encrypt data that only your private key can decrypt. Learn more in [Asymmetric crypto, key exchange and signatures](/crypto/asymmetric-crypto/).

### Purple team

A collaborative way of working where attackers (red) and defenders (blue) run one technique at a time together and check whether it was detected, improving defences quickly. Learn more in [Red, blue and purple teams](/offensive/red-blue-purple/).

### Purple teaming

Attackers (red team) and defenders (blue team) working together, sharing findings in real time to improve both defences and detection. Learn more in [Red, blue and purple teams](/offensive/red-blue-purple/).

### Purpose limitation

The rule that data collected for one purpose should not be reused for a different purpose without a new legal basis, such as fresh consent. Learn more in [Privacy by design and data minimisation](/data/privacy-by-design/).

## Q

### Query depth limit

A cap on how many levels deep a GraphQL query may nest. It stops a single query from forcing the server to do exponential amounts of work. Learn more in [GraphQL and FHIR-style APIs](/api/graphql-fhir/).

## R

### Race condition

A bug where the result depends on the timing of two or more operations, so sending requests at the same moment can, for example, use a one-time code twice. Learn more in [Business logic flaws and race conditions](/web/business-logic-race-conditions/).

### Rainbow table

A large precomputed table that maps hash outputs back to likely inputs, letting attackers reverse unsalted password hashes quickly. Unique per-user salts make such tables useless. Learn more in [Password storage](/crypto/password-storage/).

### Ransomware

Malicious software, usually run by criminal groups, that encrypts or steals an organisation's data and demands payment to restore or not publish it. Learn more in [Backups, disaster recovery and ransomware readiness](/detection/backups-disaster-recovery/).

### Rate limiting

Capping how many requests a client can make in a period of time, so guessing attacks and abuse become slow and noisy. Excess requests usually get HTTP 429. Learn more in [Rate limiting, brute force and enumeration](/web/rate-limiting/).

### RBAC

Role-based access control: permissions are grouped into roles, and people or programs get access by being assigned roles. Kubernetes and most apps use it. Learn more in [Authorization models - RBAC, ABAC, ReBAC and multi-tenancy](/identity/authorization-models/).

### Re-identification mapping

A table, kept only on your own servers, that maps placeholders like PERSON_1 back to the real values they replaced before data was sent to an outside service. Learn more in [Data leakage to LLM providers](/ai/data-leakage-llm/).

### Read-only root filesystem

Running a container so its files cannot be changed, with only specific scratch directories writable. An attacker cannot then add tools or modify the app's code. Learn more in [Container security: images, non-root users and scanning](/cloud/containers/).

### ReBAC

Relationship-based access control: access follows relationships between things, such as 'this clinician is on this patient's care team'. Learn more in [Authorization models - RBAC, ABAC, ReBAC and multi-tenancy](/identity/authorization-models/).

### Reconnaissance

The information-gathering phase before testing or attacking a system: finding out which hosts, pages, routes and parameters exist. Learn more in [Recon and mapping your own app](/offensive/recon-mapping/).

### Recovery point objective (RPO)

The maximum amount of data, measured in time, that a business can afford to lose in a disaster. An RPO of 5 minutes means losing at most the last 5 minutes of changes. Learn more in [Backups, disaster recovery and ransomware readiness](/detection/backups-disaster-recovery/).

### Recovery time objective (RTO)

The maximum time a system may be down after a disaster before service must be restored. Learn more in [Backups, disaster recovery and ransomware readiness](/detection/backups-disaster-recovery/).

### Red team

People who emulate real attackers against an organisation, usually towards a specific goal and often stealthily, to test both its defences and whether defenders notice. Learn more in [Red, blue and purple teams](/offensive/red-blue-purple/).

### Red teaming

Deliberately and with permission playing the attacker against your own system to find weaknesses before real attackers do. Learn more in [Red-teaming an LLM feature](/ai/llm-red-teaming/).

### Redaction

Removing or masking sensitive values, such as tokens, passwords or patient details, before data is stored, logged or shared. Learn more in [Logging without leaking: redaction, audit logs and debug logs](/data/logging-without-leaking/).

### Redirect URI

The registered address an identity provider sends a user back to, with an authorization code, after sign-in. Allowing unexpected redirect URIs can hand those codes to an attacker. Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### Refresh token

A longer-lived token used only to obtain new short-lived access tokens. It is stored carefully and can be revoked to end a login. Learn more in [Sessions vs tokens, and verifying a JWT properly](/identity/sessions-tokens-jwt/).

### Relying party

In WebAuthn and identity standards, the website or app that relies on a login to identify the user. Learn more in [Passwords, MFA, passkeys and WebAuthn](/identity/passwords-mfa-passkeys/).

### Replay attack

Capturing a valid message, such as a signed webhook or login request, and sending it again later to repeat its effect. Timestamps, nonces and processed-ID stores defend against it. Learn more in [Webhooks, idempotency and replay protection](/api/webhooks-idempotency/).

### Residual risk

The risk that remains after you have applied controls. It should be consciously accepted by a named owner. Learn more in [Threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

### Responsible disclosure

Reporting a security flaw privately to the system's owner and allowing reasonable time for a fix before discussing it publicly. Often now called coordinated vulnerability disclosure. Learn more in [Bug bounties and responsible disclosure](/offensive/bug-bounties-disclosure/).

### Retention schedule

A documented table of how long each category of data is kept, the reason, what starts the clock, and what happens when the period ends. Learn more in [Data retention, deletion and backups](/data/retention-deletion-backups/).

### Retrieval-augmented generation (RAG)

A pattern where the app searches for relevant documents and pastes them into the model's prompt so it can answer from them. Learn more in [OWASP Top 10 for LLM Applications](/ai/owasp-llm-top-10/).

### Risk

How worried you should be about a threat, usually judged by combining how likely it is with how much harm it would cause. Risk ratings help decide what to fix first. Learn more in [Threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

### Risk analysis

A documented assessment of where sensitive data lives, what threats and weaknesses affect it, and how likely and harmful each risk is. HIPAA's Security Rule is built on it. Learn more in [HIPAA Security Rule basics](/healthcare/hipaa-security-rule/).

### Risk matrix

A grid, often 5 by 5, that scores risks by likelihood and impact and groups them into bands such as low, medium, high and critical. Learn more in [Threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

### Risk register

A maintained list of an organisation's risks with their scores, owners, chosen treatments and review dates. Learn more in [Threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

### Root user

The all-powerful administrator account on Linux and Unix systems, with user ID 0. It bypasses most permission checks, so code running as root can do almost anything. Learn more in [Processes, memory, users and permissions on Linux](/systems/linux-processes-permissions/).

### Row-level security (RLS)

A database feature that attaches policies to a table so each query only sees or changes the rows the policy allows. In Postgres it is enabled per table with CREATE POLICY. Learn more in [Database security: roles, GRANTs and row-level security](/data/database-security/).

### Rules of engagement

The written agreement on how a security test is carried out: what is in and out of scope, when testing happens, which techniques are banned, how data is handled and who to contact in an emergency. Learn more in [What penetration testing is (and isn't)](/offensive/what-is-pentesting/).

### Runbook

A written, step-by-step guide for handling one specific situation, such as a compromised account, so people under stress know exactly what to do and in what order. Learn more in [Incident response](/detection/incident-response/).

## S

### SaaS

Software as a service: a finished application you use over the internet, such as an identity provider. You still own its settings, user accounts and the data you put in. Learn more in [The shared responsibility model](/cloud/shared-responsibility/).

### Safe Harbor

One of HIPAA's two de-identification methods: remove 18 listed kinds of identifiers and have no actual knowledge that the rest could identify the person. Learn more in [Data leakage to LLM providers](/ai/data-leakage-llm/).

### Salt

A random, non-secret value generated for each password and mixed in before hashing. It makes identical passwords produce different hashes, so attackers must crack each one separately. Learn more in [Password storage](/crypto/password-storage/).

### Same-origin policy

The browser rule that a script from one origin may not read responses or data belonging to another origin unless that origin allows it. Learn more in [Browsers as a security boundary: origins, CORS and cookies](/systems/browser-security/).

### SameSite

A cookie attribute (Strict, Lax or None) that controls whether the browser sends the cookie on requests started by other websites. It is a key defense against CSRF. Learn more in [Browsers as a security boundary: origins, CORS and cookies](/systems/browser-security/).

### Sandbox

An isolated environment that tightly limits what code running inside it can reach, such as a container with no network, no secrets and strict resource limits. Learn more in [Tool and agent security](/ai/tool-agent-security/).

### Sanitization

Cleaning input such as user-supplied HTML by parsing it and keeping only an allow-list of safe elements and attributes, removing anything that could run code. Learn more in [Cross-site scripting (XSS)](/web/xss/).

### SAST

Static application security testing: tools that read source code or configuration files without running them to find likely security bugs. It runs early, such as on every pull request. Learn more in [SAST, SCA, secret scanning and DAST](/sdlc/sast-sca-dast/).

### SBOM

Software bill of materials: a machine-readable list of every component and version inside a piece of software. It lets you quickly find out whether you are affected by a new vulnerability. Learn more in [Supply chain security](/sdlc/supply-chain/).

### SCA

Software composition analysis: tools that list the third-party packages your app uses and check them against databases of known vulnerabilities. pip-audit, npm audit and osv-scanner are examples. Learn more in [SAST, SCA, secret scanning and DAST](/sdlc/sast-sca-dast/).

### Schema

A precise description of what valid data looks like: which fields exist, their types, lengths, ranges and formats. Validation libraries like Pydantic and Zod check input against a schema. Learn more in [Input validation and mass assignment](/api/input-validation/).

### Scope

In OAuth, a named permission an app requests, such as reading lab results. The access token is limited to the scopes the user approved. Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### Secret

Any value that grants access if it leaks, such as a password, API key, database credential or encryption key. Secrets belong in a secrets manager, not in code or plain configuration. Learn more in [Secrets management](/sdlc/secrets-management/).

### Secret rotation

Replacing a secret, such as a password or API key, with a new value and retiring the old one, either on a schedule or immediately after a suspected leak. Learn more in [Secrets management](/sdlc/secrets-management/).

### Secret scanning

Searching code, configuration and git history for passwords, API keys and tokens that were committed by mistake. gitleaks and trufflehog are common tools. Learn more in [SAST, SCA, secret scanning and DAST](/sdlc/sast-sca-dast/).

### Secrets manager

A service such as AWS Secrets Manager, GCP Secret Manager or HashiCorp Vault that stores secrets encrypted, controls who can read each one and logs every access. Learn more in [Secrets management](/sdlc/secrets-management/).

### Secure code review

Reading a code change specifically to find security flaws, such as missing authorization checks or injection, before it is merged. It complements automated scanners by understanding business rules. Learn more in [Secure code review](/sdlc/secure-code-review/).

### Secure cookie attribute

A cookie attribute telling the browser to send the cookie only over HTTPS, so it never travels in readable form over plain HTTP. Learn more in [Browsers as a security boundary: origins, CORS and cookies](/systems/browser-security/).

### Secure defaults

Designing software so its out-of-the-box settings are the safe ones, and unsafe behaviour requires a deliberate choice. Debug mode off by default is an example. Learn more in [Core security principles](/foundations/security-principles/).

### Security audit

A review of whether an organisation's security controls meet a standard or policy, such as ISO/IEC 27001 or SOC 2. It checks controls and evidence rather than attacking systems. Learn more in [What penetration testing is (and isn't)](/offensive/what-is-pentesting/).

### Security control

Any safeguard, technical or procedural, that reduces security risk. MFA, encryption, code review and a quarterly access review are all controls. Learn more in [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

### Security event

A record that something security-relevant happened, such as a login, a refused request or an admin change. It captures who did what, to which resource, from where, and whether it succeeded. Learn more in [Logging, monitoring and alerting](/detection/logging-monitoring/).

### Security group

A stateful cloud firewall attached to resources such as servers and databases, listing which sources may connect on which ports. Rules can reference other security groups instead of IP addresses. Learn more in [Network segmentation and egress control](/cloud/network-segmentation/).

### Security header

An HTTP response header that asks the browser to switch on a protection, such as forcing HTTPS, restricting scripts or blocking framing. The server sends it; the browser enforces it. Learn more in [Security misconfiguration and security headers](/web/security-misconfiguration/).

### Security mindset

The habit of asking how a feature could be misused, not only how it should be used, and of always asking 'secure against whom, doing what?'. Learn more in [The security mindset](/start-here/security-mindset/).

### Security misconfiguration

A weakness caused by an unsafe setting rather than a code bug, such as a default password, an open storage bucket or a missing security header. Learn more in [Security misconfiguration and security headers](/web/security-misconfiguration/).

### Security program

The owned, repeatable set of activities, policies and reviews a company uses to manage its security risk over time, rather than reacting to one scare at a time. Learn more in [A security program for a small startup](/standards/startup-security-program/).

### security.txt

A small text file served at /.well-known/security.txt, standardised in RFC 9116, that tells security researchers how to contact an organisation and where its disclosure policy is. Learn more in [Bug bounties and responsible disclosure](/offensive/bug-bounties-disclosure/).

### securityContext

The part of a Kubernetes pod or container spec that sets security options such as the user ID, dropped Linux capabilities and a read-only filesystem. Learn more in [Kubernetes security](/cloud/kubernetes/).

### Separation of duties

Splitting a sensitive task so no single person can complete it alone, such as one person writing a change and another approving it. It guards against both mistakes and insider abuse. Learn more in [Core security principles](/foundations/security-principles/).

### Service account

An identity used by software rather than a person, such as a Kubernetes service account for a pod or a cloud service account for a workload. It should hold only the permissions that workload needs. Learn more in [Kubernetes security](/cloud/kubernetes/).

### Session

The server's memory that a particular browser has logged in, usually tracked by a cookie holding a random session id. Whoever holds the session id is treated as that user. Learn more in [Sessions vs tokens, and verifying a JWT properly](/identity/sessions-tokens-jwt/).

### Session revocation

Ending a user's access immediately, for example after offboarding or a lost device, instead of waiting for their tokens to expire. Learn more in [Using an identity provider (Clerk, Auth0, Firebase)](/identity/identity-providers/).

### Setuid

A Linux file permission flag that makes a program run with the identity of the file's owner, often root, rather than the user who started it. Buggy setuid programs are a common route to root. Learn more in [Processes, memory, users and permissions on Linux](/systems/linux-processes-permissions/).

### Shared responsibility model

The split of security duties between a cloud provider and its customer: the provider secures the underlying infrastructure, and the customer secures what they build and configure on it. Learn more in [The shared responsibility model](/cloud/shared-responsibility/).

### Shift left

Moving security checks earlier in development, for example into code review and CI, where problems are cheaper and faster to fix than in production. Learn more in [Security testing in CI](/sdlc/security-in-ci/).

### SIEM

Security information and event management: a system that collects logs from many sources, maps them to a common format, and runs rules over them to detect attacks and support investigations. Learn more in [SIEM and detection engineering basics](/detection/siem-detection-engineering/).

### Sigma rule

A detection written in Sigma, an open YAML format that describes what to look for in logs. Tools convert Sigma rules into the query languages of many different SIEM products. Learn more in [SIEM and detection engineering basics](/detection/siem-detection-engineering/).

### Significant data fiduciary

Under India's DPDP Act, a data fiduciary the government notifies because of the volume, sensitivity or risk of its processing. It has extra duties such as an India-based DPO, audits and impact assessments. Learn more in [India's DPDP Act and ABDM basics](/healthcare/dpdp-abdm/).

### SIM swap

Convincing a mobile carrier to move a victim's phone number to the attacker's SIM card, so the attacker receives the victim's calls and SMS login codes. Learn more in [Passwords, MFA, passkeys and WebAuthn](/identity/passwords-mfa-passkeys/).

### SLSA

Supply-chain Levels for Software Artifacts: a framework, at version 1.0 since 2023, that defines levels of assurance for how software is built and how trustworthy its provenance is. Learn more in [Supply chain security](/sdlc/supply-chain/).

### SMART on FHIR

A standard that uses OAuth 2.0 and OpenID Connect to let apps connect to FHIR servers with scoped permissions, such as access to one patient's observations only. Learn more in [FHIR security](/healthcare/fhir-security/).

### SMART scope

A permission string in SMART on FHIR, such as patient/Observation.rs, naming the context (patient, user or system), the resource type and the allowed actions. Learn more in [FHIR security](/healthcare/fhir-security/).

### SOC 2

An attestation report, defined by the AICPA, in which a CPA firm examines a company's controls against the Trust Services Criteria. Type I covers design at one date; Type II covers operation over a period. Learn more in [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

### Soft delete

Marking a record as deleted, for example with a deleted_at timestamp, while leaving it in storage. It allows undo but is not real deletion. Learn more in [Data retention, deletion and backups](/data/retention-deletion-backups/).

### SQL injection

A flaw where user input is pasted into a database query so that it changes the query's meaning, letting an attacker read or change data. Bound parameters prevent it. Learn more in [Injection: SQL, NoSQL and command injection](/web/injection/).

### SSRF

Server-side request forgery: tricking a server into sending requests to places the attacker chooses, often internal services or cloud metadata endpoints it can reach but the attacker cannot. Learn more in [Server-side request forgery (SSRF)](/web/ssrf/).

### State parameter

A random value an app sends when starting an OAuth login and checks when the user returns, proving the callback belongs to a login this browser started. Learn more in [OAuth 2.0 and OpenID Connect](/identity/oauth-oidc/).

### Statement of Applicability

An ISO/IEC 27001 document listing each Annex A control, whether it applies to your organisation, and why. Auditors use it to understand your scope. Learn more in [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

### Static access key

A long-lived cloud credential, such as an AWS access key pair or a service account key file, that works from anywhere until someone revokes it. Leaked static keys are a common cause of cloud breaches. Learn more in [Cloud IAM: least privilege and workload identity](/cloud/cloud-iam/).

### Status code

The three-digit number at the start of an HTTP response saying how the request went, such as 200 (OK), 401 (not logged in), 403 (not allowed) or 500 (server error). Learn more in [HTTP in depth: methods, headers, cookies and status codes](/systems/http-in-depth/).

### STRIDE

A mnemonic for six kinds of threat: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service and Elevation of privilege. Teams use it as a checklist of questions to ask about each part of a system. Learn more in [Threat modeling with STRIDE](/sdlc/threat-modeling-stride/).

### Structured logging

Writing log entries as key-value records, often JSON, instead of free-form text. Code can then filter, search and redact each field reliably. Learn more in [Logging without leaking: redaction, audit logs and debug logs](/data/logging-without-leaking/).

### Structured output

Model output constrained to a defined format, such as JSON matching a schema, which your code then validates before using. Learn more in [Prompt injection](/ai/prompt-injection/).

### Subnet

A smaller range of IP addresses inside a virtual network. A public subnet has a route to the internet; a private subnet does not. Learn more in [Network segmentation and egress control](/cloud/network-segmentation/).

### Superuser

A database role that bypasses every permission check, including row-level security. Applications should never connect as one. Learn more in [Database security: roles, GRANTs and row-level security](/data/database-security/).

### Supply chain attack

An attack that compromises software through something it depends on, such as a package, base image, build tool or CI action, rather than attacking the app directly. Learn more in [Supply chain security](/sdlc/supply-chain/).

### Symmetric encryption

Encryption where the same secret key is used to encrypt and to decrypt. It is fast and is used for most bulk data, for example with AES-GCM. Learn more in [Symmetric encryption (AES-GCM)](/crypto/symmetric-encryption/).

### System prompt

The hidden instruction text an app places at the start of every conversation with a language model. It guides behaviour but is not a security control. Learn more in [OWASP Top 10 for LLM Applications](/ai/owasp-llm-top-10/).

## T

### Tabletop exercise

A discussion-based rehearsal where a team talks through how they would handle a realistic incident scenario, without touching real systems, to find gaps in plans. Learn more in [Incident response](/detection/incident-response/).

### Tactic

In MITRE ATT&CK, the attacker's goal at a given step, such as Initial Access or Exfiltration. Each tactic groups many techniques that achieve it. Learn more in [Threat actors and attack models](/foundations/threat-actors/).

### Taint analysis

A technique where a scanner follows untrusted input (the source) through the code to see whether it reaches a dangerous operation (the sink) without being checked. Learn more in [SAST, SCA, secret scanning and DAST](/sdlc/sast-sca-dast/).

### TCP

Transmission Control Protocol: the network protocol that sets up a connection with a three-way handshake and then delivers bytes reliably and in order. HTTP, TLS and Postgres run on it. Learn more in [Networking basics: IP, ports, TCP, UDP and DNS](/systems/networking-basics/).

### Tenant

One customer organisation in a shared system, such as one clinic in a multi-clinic app. Tenants' data must never mix. Learn more in [Authorization models - RBAC, ABAC, ReBAC and multi-tenancy](/identity/authorization-models/).

### Terraform state

The file in which Terraform records every resource it manages and all their attributes, including passwords and keys in readable form. It must be stored encrypted with tight access. Learn more in [Infrastructure as code security and drift](/cloud/infrastructure-as-code/).

### Threat

Something bad that could happen to a system, such as an attacker reading patient records. A threat becomes real when it meets a vulnerability. Learn more in [Threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

### Threat actor

A person or group that might attack you, such as a criminal gang, a curious insider or a nation-state, each with different motives and skills. Learn more in [Threat actors and attack models](/foundations/threat-actors/).

### Threat model

A structured description of what you are building, what could go wrong with it, and what you will do about each problem. It is usually a diagram plus a list of threats, mitigations and risk ratings. Learn more in [Threat modeling with STRIDE](/sdlc/threat-modeling-stride/).

### Timing attack

An attack that learns secret information by carefully measuring how long an operation takes, for example how long a server takes to reject a guessed signature. Learn more in [Common crypto mistakes, and "don't roll your own](/crypto/crypto-mistakes/).

### TLS

Transport Layer Security: the protocol behind HTTPS that encrypts traffic and proves the server's identity with a certificate. It protects data while it travels across a network. Learn more in [TLS and HTTPS: what the padlock promises](/systems/tls-https/).

### TOCTOU

Time-of-check to time-of-use: a race condition where the code checks something (is this slot free?) and then acts on it, but the state changes in between because another request ran at the same time. Learn more in [Business logic flaws and race conditions](/web/business-logic-race-conditions/).

### Token

A string that proves something, such as an identity, a session or a permission. Many tokens are bearer credentials: whoever holds one can use it, so they must be unguessable and protected. Learn more in [Randomness, nonces and tokens](/crypto/randomness-tokens/).

### Token bucket

A rate-limiting algorithm where each client has a bucket of tokens that refills at a steady rate; each request spends a token and requests are refused when the bucket is empty. It allows short bursts but caps the average rate. Learn more in [Rate limiting, brute force and enumeration](/web/rate-limiting/).

### Tool call

When a language model asks the application to run a named function with arguments it chose, then reads the result. The application, not the model, actually runs it. Learn more in [Tool and agent security](/ai/tool-agent-security/).

### TOTP

Time-based one-time password: a six-digit code computed from a shared secret and the current time, shown by an authenticator app and changing every 30 seconds. Learn more in [Passwords, MFA, passkeys and WebAuthn](/identity/passwords-mfa-passkeys/).

### Transitive dependency

A package your app depends on indirectly, because one of your direct dependencies needs it. Most of an app's packages are transitive. Learn more in [Supply chain security](/sdlc/supply-chain/).

### Transparent data encryption (TDE)

Encryption of database files performed by the database engine itself, decrypting data as it is read. Applications and SQL queries do not change, and anyone who can query the database still sees plaintext. Learn more in [Encryption at rest and in transit](/data/encryption-at-rest-in-transit/).

### Trust boundary

A line in a system where data or control passes between areas with different levels of trust, such as the internet and your private network. Input crossing a trust boundary must be checked. Learn more in [Attack surface and trust boundaries](/foundations/attack-surface/).

### Trust center

A public web page where a company describes its security practices, lists its attestations and certifications, and explains how to report a vulnerability. Learn more in [How to claim "secure" honestly](/standards/claiming-secure/).

### Trust Services Criteria

The AICPA criteria a SOC 2 auditor tests against: Security (always included), plus optional Availability, Processing Integrity, Confidentiality and Privacy. Learn more in [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/).

### Typosquatting

Publishing a malicious package or domain whose name is a small typo of a popular one, hoping people install or visit it by mistake. Learn more in [Supply chain security](/sdlc/supply-chain/).

## U

### UDP

User Datagram Protocol: a fast, connectionless network protocol with no handshake or delivery guarantee, used by DNS, video calls and HTTP/3. Its sender address is easy to forge. Learn more in [Networking basics: IP, ports, TCP, UDP and DNS](/systems/networking-basics/).

### User enumeration

Learning which usernames or emails have accounts by noticing differences in an app's responses, such as different error messages, status codes or response times. In a health app it can reveal who is a patient. Learn more in [Rate limiting, brute force and enumeration](/web/rate-limiting/).

## V

### Vector database

A database that stores embeddings and finds the ones most similar to a query, used to retrieve documents for RAG. Learn more in [OWASP Top 10 for LLM Applications](/ai/owasp-llm-top-10/).

### VPC

Virtual private cloud: your own isolated private network inside a cloud provider, divided into subnets. Azure calls it a VNet. Learn more in [Network segmentation and egress control](/cloud/network-segmentation/).

### Vulnerability

A weakness in software, configuration or process that an attacker could use to cause harm. A vulnerability only becomes a risk when there is a threat that can exploit it. Learn more in [Threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/).

### Vulnerability disclosure program (VDP)

A published policy that tells outsiders how to report security flaws, what testing is allowed, and that the organisation will not take legal action against good-faith reporters. It does not pay rewards. Learn more in [Bug bounties and responsible disclosure](/offensive/bug-bounties-disclosure/).

### Vulnerability scan

An automated check of a system for known weaknesses such as outdated software or missing settings. It finds candidates quickly but does not prove impact and often reports false positives. Learn more in [What penetration testing is (and isn't)](/offensive/what-is-pentesting/).

## W

### WebAuthn

A W3C web standard that lets websites log users in with public-key cryptography using a device or security key, with the proof bound to the site's real domain. Learn more in [Passwords, MFA, passkeys and WebAuthn](/identity/passwords-mfa-passkeys/).

### Webhook

An HTTP request that another service sends to your app when something happens, such as a video call ending. Your app must verify it really came from that service. Learn more in [Webhooks, idempotency and replay protection](/api/webhooks-idempotency/).

### Work factor

A tunable setting in a password hashing function that controls how much time or memory each hash takes. Raising it over time keeps password guessing expensive as hardware gets faster. Learn more in [Password storage](/crypto/password-storage/).

### Workload identity

Giving a running program short-lived cloud credentials based on where it runs, such as its Kubernetes service account, instead of a stored key. The credentials expire automatically and cannot be copied for long-term use. Learn more in [Cloud IAM: least privilege and workload identity](/cloud/cloud-iam/).

### Write-ahead log (WAL)

Postgres's sequential record of every change, written before the change is applied to the data files. Archived WAL lets you replay changes to rebuild a database. Learn more in [Backups, disaster recovery and ransomware readiness](/detection/backups-disaster-recovery/).

## X

### X25519

A widely used elliptic-curve Diffie-Hellman function for key exchange, designed to be fast and safe to implement. TLS 1.3, SSH and Signal commonly use it. Learn more in [Asymmetric crypto, key exchange and signatures](/crypto/asymmetric-crypto/).

### XXE

XML external entity injection: abusing XML's entity feature so a parser reads local files or fetches URLs on the attacker's behalf. Disable DTDs and entity resolution to prevent it. Learn more in [Insecure deserialization and XXE](/web/deserialization-xxe/).

## Z

### Zero data retention

An arrangement with a model provider under which prompts and outputs are not stored after the response is returned. Usually a contract or account setting you must request. Learn more in [Data leakage to LLM providers](/ai/data-leakage-llm/).

