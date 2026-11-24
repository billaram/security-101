---
title: Securing ClinicLite end to end
description: A layer-by-layer walkthrough that secures the ClinicLite telehealth app, from threat model to pentest checklist, linking back to every level of the course.
sidebar:
  order: 1
---

This page pulls the whole course together. We take ClinicLite from "it works" to "we can defend it and prove it", one layer at a time, and each section links back to the pages that teach the details.

:::caution[Only test what you own]
The pentest checklist at the end is for your own ClinicLite-style app or a local lab. Testing someone else's system without written permission is illegal in most countries.
:::

## The app

ClinicLite is a multi-clinic telehealth app. Patients book appointments, join video visits, message clinicians and read lab results. Clinicians write notes and prescriptions, and an LLM drafts a visit summary for them to review. The stack: Next.js frontend, FastAPI backend, Postgres, a HAPI-style [**FHIR**](/start-here/glossary/#fhir) server, all on Kubernetes in one cloud account per environment.

Before touching code, adopt the [security mindset](/start-here/security-mindset/): ask "secure against what?" The answer starts with the [CIA triad](/foundations/cia-triad/). A leaked lab result breaks confidentiality, an altered prescription breaks integrity, and a down video service on a Monday morning breaks availability. Healthcare data is valuable to criminals, as [why healthcare is a target](/healthcare/why-healthcare/) explains, and most of it is [**PHI**](/start-here/glossary/#phi) under the [data classification](/data/data-classification/) scheme.

```text
 [Browser: Next.js] --HTTPS--> [Ingress] --> [FastAPI] --> [Postgres]
                                               |  |
                                               |  +--> [FHIR server]
                                               +-----> [LLM gateway] --> [LLM provider]
   trust boundaries: internet | cluster | database | third party
```

Every arrow that crosses a trust boundary is part of the [attack surface](/foundations/attack-surface/). The [networking basics](/systems/networking-basics/) and [HTTP in depth](/systems/http-in-depth/) pages explain what actually travels along each arrow.

## Threat model

We ran a 90-minute [STRIDE session](/sdlc/threat-modeling-stride/) on the diagram above and ranked findings with the matrix from [threats, vulnerabilities and risk](/foundations/threats-vulnerabilities-risk/). The likely [**threat actors**](/start-here/glossary/#threat-actor) are opportunistic criminals, curious insiders and patients probing other patients' data, per [who attacks and why](/foundations/threat-actors/).

```yaml
# threat-model.yaml (top entries)
- id: T1
  stride: Elevation of privilege
  threat: Patient reads another patient's lab result by changing an ID
  risk: high
  controls: [object-level authz, RLS, BOLA tests]
- id: T2
  stride: Information disclosure
  threat: PHI sent to LLM provider or written to logs
  risk: high
  controls: [de-identification, egress gateway, log redaction]
- id: T3
  stride: Spoofing
  threat: Account takeover via credential stuffing
  risk: high
  controls: [IdP with MFA, rate limits, breached-password checks]
- id: T4
  stride: Tampering
  threat: Malicious dependency in CI
  risk: medium
  controls: [lockfiles, pinned actions, SBOM, signed images]
```

The controls follow the [security principles](/foundations/security-principles/): defense in depth, least privilege, secure defaults and fail safely. We cross-checked with the [OWASP API Security Top 10 (2023)](/api/owasp-api-top-10/) and the [OWASP Top 10 for LLM Applications (2025)](/ai/owasp-llm-top-10/).

## Authentication

First, keep [authentication and authorization](/identity/authn-vs-authz/) separate in your head and in your code. Decisions:

- Use an [identity provider](/identity/identity-providers/) for login, with [OAuth 2.0 and OIDC](/identity/oauth-oidc/) authorization code flow plus PKCE. We still own sessions, roles and account linking.
- Clinicians and admins must use passkeys or another phishing-resistant [**MFA**](/start-here/glossary/#mfa) method, per [passwords, MFA and passkeys](/identity/passwords-mfa-passkeys/). Any local passwords are hashed as in [password storage](/crypto/password-storage/).
- The backend verifies every [**JWT**](/start-here/glossary/#jwt) properly, as taught in [sessions, tokens and JWTs](/identity/sessions-tokens-jwt/).
- Login, reset and invitation endpoints get [rate limiting](/web/rate-limiting/). Invite and reset tokens come from a CSPRNG and expire, per [randomness and tokens](/crypto/randomness-tokens/).
- Invitations and email changes follow [invitations and account linking](/identity/invitations-account-linking/), and patient accounts are bound to the correct patient record using [patient identity binding](/healthcare/patient-identity-binding/).

```python
import jwt  # PyJWT

def verify_token(token: str, jwks_client: jwt.PyJWKClient) -> dict:
    key = jwks_client.get_signing_key_from_jwt(token).key
    return jwt.decode(
        token,
        key,
        algorithms=["RS256"],             # never accept "none" or HS256 here
        audience="cliniclite-api",
        issuer="https://auth.cliniclite.example/",
        options={"require": ["exp", "iat", "sub"]},
    )
```

Session cookies set by the Next.js app are `Secure`, `HttpOnly` and `SameSite=Lax`, as explained in [browser security](/systems/browser-security/), and state-changing forms are protected against [CSRF](/web/csrf/).

## Authorization

The number one risk (T1) is broken object-level authorization. The model is tenant-scoped RBAC plus ownership checks, from [authorization models](/identity/authorization-models/), and every endpoint is reviewed against [broken access control and IDOR](/web/broken-access-control/).

```python
@app.get("/lab-results/{result_id}")
def get_lab_result(result_id: int, user: User = Depends(current_user), db=Depends(get_db)):
    result = db.get(LabResult, result_id)
    if result is None or result.clinic_id != user.clinic_id:
        raise HTTPException(status_code=404)
    if user.role == "patient" and result.patient_id != user.patient_id:
        raise HTTPException(status_code=404)
    if not result.released:  # release rules, not just ownership
        raise HTTPException(status_code=404)
    return LabResultOut.model_validate(result)
```

Postgres [**row-level security (RLS)**](/start-here/glossary/#row-level-security-rls) is the second layer, so a forgotten check still cannot cross tenants. That is covered in [database security](/data/database-security/).

```sql
ALTER TABLE lab_results ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON lab_results
  USING (clinic_id = current_setting('app.clinic_id')::bigint);
```

Request bodies use Pydantic models with `extra="forbid"` to stop mass assignment ([input validation](/api/input-validation/)). FHIR searches are restricted to the patient's compartment and SMART scopes ([GraphQL and FHIR APIs](/api/graphql-fhir/), [FHIR security](/healthcare/fhir-security/)). Results only show after a clinician releases them, following [lab results and clinical safety](/healthcare/lab-results-clinical-safety/). Booking and refund flows are checked for [business logic flaws and race conditions](/web/business-logic-race-conditions/).

## Data

- Everything is encrypted in transit with [TLS](/systems/tls-https/) and at rest, per [encryption at rest and in transit](/data/encryption-at-rest-in-transit/).
- Especially sensitive fields (therapy notes) get application-level [AES-GCM](/crypto/symmetric-encryption/) with [envelope encryption](/crypto/key-management/) through KMS. We use a vetted library and avoid the traps in [common crypto mistakes](/crypto/crypto-mistakes/).
- Logs carry IDs, never PHI, per [logging without leaking](/data/logging-without-leaking/). Error responses never include stack traces ([error handling](/api/error-handling/)).
- Retention and deletion schedules follow [retention, deletion and backups](/data/retention-deletion-backups/) and [privacy by design](/data/privacy-by-design/).
- Uploaded documents are validated and served with `Content-Disposition: attachment`, per [file upload](/web/file-upload/).

The LLM feature gets its own gate. PHI is de-identified before the call, and the provider is reached only through an egress gateway ([data leakage to model providers](/ai/data-leakage-llm/)). The model's output is treated as untrusted input to defend against [prompt injection](/ai/prompt-injection/), and the summary tool has no write access to records ([tool and agent security](/ai/tool-agent-security/)).

```python
def summarise_visit(transcript: str) -> str:
    redacted = deidentify(transcript)            # names, dates, MRNs replaced
    draft = llm_gateway.complete(SUMMARY_PROMPT, redacted, max_tokens=600)
    return sanitize_markdown(draft)              # rendered as text, never as HTML
```

Legal requirements shape these choices: the [HIPAA Security Rule](/healthcare/hipaa-security-rule/) safeguards for US clinics, and [India's DPDP Act 2023 and ABDM](/healthcare/dpdp-abdm/) for Indian ones. The overlap is described in [security vs compliance vs privacy](/foundations/security-compliance-privacy/).

## Infrastructure

We know which layers the cloud provider secures and which we secure ([shared responsibility](/cloud/shared-responsibility/)). Decisions:

- Workloads use workload identity, not static keys ([cloud IAM](/cloud/cloud-iam/)).
- Postgres and the FHIR server sit on private subnets with no public IPs, and egress is allow-listed ([network segmentation](/cloud/network-segmentation/)), which also blunts [SSRF](/web/ssrf/).
- Images are distroless and run as non-root ([containers](/cloud/containers/)).
- The cluster uses RBAC, NetworkPolicy, Pod Security Standards `restricted`, and admission control ([Kubernetes security](/cloud/kubernetes/)), and is scanned against [CIS Benchmarks](/standards/cis-benchmarks/).
- All infrastructure is Terraform, reviewed and drift-checked ([infrastructure as code](/cloud/infrastructure-as-code/)). Dev, staging and prod live in separate accounts ([environment separation](/cloud/environment-separation/)).
- Secrets live in the cloud secret manager, never in `.env` files in Git ([secrets management](/sdlc/secrets-management/)).

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: cliniclite-prod
  labels:
    pod-security.kubernetes.io/enforce: restricted
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: cliniclite-prod
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
```

The pipeline is part of the infrastructure. Every pull request gets human [secure code review](/sdlc/secure-code-review/) plus SAST, SCA, secret scanning and image scanning ([SAST, SCA and DAST](/sdlc/sast-sca-dast/), [security in CI](/sdlc/security-in-ci/)). Dependencies are locked, actions pinned, and images signed with an SBOM ([supply chain security](/sdlc/supply-chain/)). Security headers and safe defaults are verified per [security misconfiguration](/web/security-misconfiguration/).

## Monitoring

We log authentication events, authorization denials, PHI access, admin actions and LLM gateway calls, per [logging and monitoring](/detection/logging-monitoring/). Detection rules live in Git, as in [SIEM and detection engineering](/detection/siem-detection-engineering/).

```yaml
# detection rule: one user reading many patients' records
name: bulk-phi-read
source: audit_log
where: action == "phi.read" and actor.role != "system"
group_by: actor.id
window: 10m
threshold: distinct(patient_id) > 50
severity: high
notify: oncall-security
```

When an alert fires, we follow the [incident response](/detection/incident-response/) runbook we rehearsed in a tabletop exercise, and preserve evidence as described in [forensics basics](/detection/forensics/). Backups are immutable, encrypted and restore-tested quarterly ([backups and disaster recovery](/detection/backups-disaster-recovery/)). Incoming webhooks from the video and lab vendors are signed, timestamped and idempotent ([webhooks and idempotency](/api/webhooks-idempotency/)).

## Pentest checklist

Before an external tester arrives, run your own pass against a local or staging copy. Agree scope and rules first ([what pentesting is](/offensive/what-is-pentesting/)), map the app ([recon and mapping](/offensive/recon-mapping/)), and proxy traffic through [Burp Suite or ZAP](/offensive/burp-zap/).

- [ ] Change every ID in URLs and bodies to another patient's and another clinic's (expect 404).
- [ ] Call clinician-only endpoints with a patient token (expect 403 or 404).
- [ ] Send extra fields such as `role` or `clinic_id` in update bodies (expect rejection).
- [ ] Try [injection](/web/injection/) payloads in search, filter and sort parameters.
- [ ] Try stored and reflected [XSS](/web/xss/) in messages, names and LLM summaries; confirm CSP blocks inline script.
- [ ] Upload an HTML file and an SVG with script; confirm they download, not render.
- [ ] Submit URLs to any "fetch this link" feature pointing at cloud metadata and internal hosts.
- [ ] Send XML or serialized objects to every parser ([deserialization and XXE](/web/deserialization-xxe/)).
- [ ] Tamper with JWTs: `alg: none`, wrong `aud`, expired `exp`, swapped key ID.
- [ ] Hammer login, reset and OTP endpoints; confirm rate limits and no user enumeration.
- [ ] Replay a webhook and send one with a bad signature.
- [ ] Race two concurrent bookings for the last slot and two refunds for one payment.
- [ ] Trigger errors and confirm no stack traces, SQL or PHI in responses or logs.
- [ ] Hide instructions in a visit transcript and check the summary feature ignores them ([LLM red-teaming](/ai/llm-red-teaming/)).
- [ ] Check FHIR search cannot leave the patient's compartment.
- [ ] Run kube-bench and Prowler; triage every FAIL.
- [ ] Confirm each test above produced the expected log entry and alert.

Score findings with CVSS and write them up as described in [CVSS and pentest reports](/offensive/cvss-pentest-reports/). Running attacker and defender together, as in [red, blue and purple teams](/offensive/red-blue-purple/), turns each finding into a detection rule too.

## What next

Security is a program, not a project. Turn this walkthrough into a tracked [ASVS checklist](/standards/owasp-asvs/), run the [first 90 days plan](/standards/startup-security-program/), and choose a framework your buyers actually ask for from [NIST CSF, ISO 27001 and SOC 2](/standards/nist-iso-soc2/). Open a disclosure channel ([bug bounties and disclosure](/offensive/bug-bounties-disclosure/)) and describe all of it accurately using [how to claim "secure" honestly](/standards/claiming-secure/).

Finally, check what stuck with the [self-assessment quiz](/capstone/self-assessment-quiz/). Any level where you miss two questions is the one to reread next, starting from [the welcome page](/start-here/welcome/).
