---
title: FHIR security
description: Securing a FHIR API with SMART on FHIR v2 scopes, launch context, patient compartments, Consent and AuditEvent, with a FastAPI enforcement layer.
sidebar:
  order: 4
---

ClinicLite stores clinical data in a FHIR server and lets apps (its own and, one day, third-party ones) read it. This page explains how SMART on FHIR decides what an app may see, and why your server must enforce those decisions itself.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Imagine a hotel key card. The front desk programs it for room 412 and the gym, until Friday. The card itself is only a promise; the security comes from every door lock reading the card and refusing to open if the room does not match. A hotel whose doors open for any valid card has no real security, however well it prints the cards.

[**FHIR**](/start-here/glossary/#fhir) (Fast Healthcare Interoperability Resources) is the HL7 standard for health data APIs: patients, observations, medications and so on are JSON "resources" behind REST URLs. [**SMART on FHIR**](/start-here/glossary/#smart-on-fhir) is the standard way to issue the key cards: an [**OAuth 2.0**](/start-here/glossary/#oauth-20) profile that gives an app an access token limited to certain resource types and a certain patient. The token only helps if the FHIR server, or a layer in front of it, checks it on every request.

Many open-source FHIR servers ship with no authorization at all by default. Put one behind an OAuth proxy that only checks "is the token valid?" and every patient app can read every patient. That is broken object-level [**authorization**](/start-here/glossary/#authorization), the top item in the OWASP API Security Top 10 (2023).

## How it works

### SMART App Launch v2

The SMART App Launch Implementation Guide, version 2 (first published 2021, with later 2.x updates), defines how an app gets a token. It is the [OAuth authorization code flow with PKCE](/identity/oauth-oidc/) plus three healthcare additions: scopes for FHIR resources, launch context, and a discovery document at `/.well-known/smart-configuration`.

```text
  +-----------+  1. authorize?scope=launch/patient patient/Observation.rs  +-------------+
  | Patient   | -----------------------------------------------------------> | Auth server |
  | app       |  2. user logs in, picks patient, approves scopes           |             |
  |           | <----------- 3. code ---------------------------------------|             |
  |           |  4. code + PKCE verifier --------------------------------->  |             |
  |           | <-- 5. access_token, scope, patient: "123" -----------------+-------------+
  |           |
  |           |  6. GET /fhir/Observation?code=4548-4  (Bearer token)
  |           | ---------------------> +------------------+        +---------------+
  +-----------+                        | Enforcement layer| -----> | FHIR server   |
                                       | (checks scope +  |        | (HAPI-style)  |
                                       |  patient = 123)  |        +---------------+
                                       +------------------+
```

### Scopes, v2 syntax

A [**SMART scope**](/start-here/glossary/#smart-scope) has three parts: `context/ResourceType.permissions`.

- Context: `patient/` (only data about the patient in the launch context), `user/` (whatever the logged-in user is allowed to see), or `system/` (backend services with no user).
- Resource type: `Observation`, `MedicationRequest`, or `*` for all.
- Permissions, in this order: `c` create, `r` read, `u` update, `d` delete, `s` search.

So `patient/Observation.rs` means "read and search Observations for this one patient". Version 2 also allows narrowing with a query, such as `patient/Observation.rs?category=http://terminology.hl7.org/CodeSystem/observation-category|laboratory` for lab results only. The older v1 form `patient/Observation.read` still appears in the wild; know which one your auth server issues.

### Launch context

[**Launch context**](/start-here/glossary/#launch-context) tells the app (and your server) which patient or encounter the session is about. In a standalone launch the app asks for `launch/patient` and the user picks a patient. In an EHR launch the clinician's EHR passes a `launch` parameter. Either way, the token response contains `"patient": "123"`, and that value must be bound to the token on the server side, not trusted from the app's later requests. Add `openid fhirUser` to learn who the user is, and `offline_access` only if the app truly needs refresh tokens.

### Compartments

A [**patient compartment**](/start-here/glossary/#patient-compartment) is FHIR's official definition of "all resources about this patient". The Patient CompartmentDefinition lists, per resource type, which search parameters link a resource to a patient: for Observation it is `subject` and `performer`, for AllergyIntolerance `patient` and `recorder`, and so on. Enforcing `patient/` scopes means "only return resources inside this patient's compartment". The [GraphQL and FHIR APIs page](/api/graphql-fhir/) covers query depth and `_include` tricks that escape it.

### Consent

The FHIR Consent resource records a patient's privacy choices in data form: who may access which data, for which purpose, during which period, with nested `provision` rules of type `permit` or `deny`. For example, "do not share my mental health notes with clinic B". SMART scopes do not apply Consent automatically. If you store Consent resources, your enforcement layer must read and apply them, and your [**audit log**](/start-here/glossary/#audit-log) should record which consent decision applied.

### AuditEvent

The [**AuditEvent**](/start-here/glossary/#auditevent) resource is FHIR's format for security audit records: who (agent) did what (action, type) to which data (entity), from where (source), when (recorded), and whether it worked (outcome). Writing audit records as AuditEvents makes them portable to other systems. Here is one for a patient app reading an Observation (FHIR R4):

```json
{
  "resourceType": "AuditEvent",
  "type": {
    "system": "http://terminology.hl7.org/CodeSystem/audit-event-type",
    "code": "rest",
    "display": "RESTful Operation"
  },
  "subtype": [
    { "system": "http://hl7.org/fhir/restful-interaction", "code": "read", "display": "read" }
  ],
  "action": "R",
  "recorded": "2026-11-24T10:15:02Z",
  "outcome": "0",
  "agent": [
    {
      "who": { "reference": "Patient/123", "display": "Patient (self)" },
      "requestor": true,
      "network": { "address": "203.0.113.24", "type": "2" }
    },
    {
      "who": { "identifier": { "system": "https://cliniclite.example/apps", "value": "patient-app" } },
      "requestor": false
    }
  ],
  "source": {
    "observer": { "display": "ClinicLite FHIR gateway" },
    "type": [{ "system": "http://terminology.hl7.org/CodeSystem/security-source-type", "code": "3" }]
  },
  "entity": [
    { "what": { "reference": "Patient/123" },
      "role": { "system": "http://terminology.hl7.org/CodeSystem/object-role", "code": "1" } },
    { "what": { "reference": "Observation/obs-9001" },
      "role": { "system": "http://terminology.hl7.org/CodeSystem/object-role", "code": "4" } }
  ]
}
```

Outcome `0` means success; `4` is minor failure (for example, a denied request). Do not put clinical values in the audit record; the reference is enough. See [logging without leaking](/data/logging-without-leaking/).

## A worked example

ClinicLite puts a FastAPI gateway in front of its HAPI-style FHIR server. The first version checks the token and forwards everything.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import httpx
from fastapi import FastAPI, Depends, Request, Response
from app.auth import verify_access_token   # checks signature, iss, aud, exp

app = FastAPI()
fhir = httpx.AsyncClient(base_url="http://hapi-fhir:8080/fhir", timeout=10)

@app.get("/fhir/{path:path}")
async def proxy(path: str, request: Request, token: dict = Depends(verify_access_token)):
    # The token is valid, so we forward whatever was asked for.
    r = await fhir.get(f"/{path}", params=request.query_params)
    return Response(r.content, status_code=r.status_code, media_type="application/fhir+json")
```

A patient app holding `patient/Observation.rs` for patient 123 can send `GET /fhir/Observation?subject=Patient/456`, or just `GET /fhir/Patient`, and receive other people's records. It can also read `MedicationRequest`, which it never had a scope for. The token was checked; the scope and patient were not.

```python
# FIXED
import re
import httpx
from fastapi import FastAPI, Depends, HTTPException, Request, Response
from app.auth import verify_access_token
from app.audit import write_audit_event      # builds an AuditEvent like the JSON above

app = FastAPI()
fhir = httpx.AsyncClient(base_url="http://hapi-fhir:8080/fhir", timeout=10)

SCOPE_RE = re.compile(r"^patient/(\*|[A-Za-z]+)\.([cruds]+)$")   # unknown forms are ignored
PATIENT_LINK = {"Observation": "subject", "Condition": "subject",
                "DiagnosticReport": "subject", "AllergyIntolerance": "patient"}
BLOCKED = {"_include", "_revinclude", "_has", "_contained", "subject", "patient"}

def allows(scopes: list[str], resource: str, perm: str) -> bool:
    for s in scopes:
        m = SCOPE_RE.match(s)
        if m and m.group(1) in (resource, "*") and perm in m.group(2):
            return True
    return False

def fhir_response(r: httpx.Response) -> Response:
    return Response(r.content, status_code=r.status_code, media_type="application/fhir+json")

@app.get("/fhir/{resource}")
async def search(resource: str, request: Request, token: dict = Depends(verify_access_token)):
    pid = token.get("patient")                       # bound at token issue, never from the URL
    if not pid or resource not in PATIENT_LINK or not allows(token["scope"].split(), resource, "s"):
        raise HTTPException(status_code=403)
    params = [(k, v) for k, v in request.query_params.multi_items()]
    if any(k.split(":")[0] in BLOCKED for k, _ in params):
        raise HTTPException(status_code=400, detail="parameter not allowed")
    # Compartment search: the FHIR server itself limits results to this patient.
    r = await fhir.get(f"/Patient/{pid}/{resource}", params=params)
    await write_audit_event(token, action="E", subtype="search-type", patient=pid, ok=r.is_success)
    return fhir_response(r)

@app.get("/fhir/{resource}/{rid}")
async def read(resource: str, rid: str, token: dict = Depends(verify_access_token)):
    pid = token.get("patient")
    if not pid or not allows(token["scope"].split(), resource, "r"):
        raise HTTPException(status_code=403)
    r = await fhir.get(f"/{resource}/{rid}")
    if r.status_code != 200:
        raise HTTPException(status_code=404)
    body = r.json()
    if resource == "Patient":
        owner = body.get("id")
    elif resource in PATIENT_LINK:
        owner = body.get(PATIENT_LINK[resource], {}).get("reference", "").removeprefix("Patient/")
    else:
        owner = None
    if owner != pid:
        await write_audit_event(token, action="R", subtype="read", patient=pid, ok=False)
        raise HTTPException(status_code=404)         # same answer as "does not exist"
    await write_audit_event(token, action="R", subtype="read", patient=pid, ok=True)
    return fhir_response(r)
```

What changed: the patient comes from the token, not the request. Each request needs a matching resource type and permission letter. Searches become compartment searches, and parameters that pull in other resources or override the patient are rejected. Reads check ownership and return 404 for anything outside the compartment. Scope forms the gateway does not understand (such as v2 query-narrowed scopes) are ignored, so they fail closed instead of granting too much, which is the [**fail safe**](/start-here/glossary/#fail-safe) principle. Clinician `user/` scopes need ClinicLite's own clinic membership check on top, as described in [authorization models](/identity/authorization-models/).

## Common mistakes

- Trusting the `patient` parameter in the URL. The patient must come from the token's launch context. Anything the client sends can be changed.
- Checking only that the token is valid. Signature, issuer, audience and expiry checks prove who issued the token, not what it allows. See [verifying JWTs](/identity/sessions-tokens-jwt/).
- Forgetting `_include`, `_revinclude` and chained parameters. They can pull resources from outside the compartment into an otherwise scoped search. Block them or filter the bundle.
- Granting `patient/*.cruds` because it is easy. Ask for the narrowest scopes your app needs. Third-party apps should see a consent screen listing exactly what they get.
- Exposing the raw FHIR server. If the HAPI port is reachable from the internet or from other pods, the gateway can be bypassed. Lock it down with a [**NetworkPolicy**](/start-here/glossary/#networkpolicy).
- Storing Consent resources but never applying them. A recorded "deny" that nothing reads is worse than none, because it gives false confidence.

## Try it yourself

1. Run the HAPI FHIR JPA server locally with Docker (`docker run -p 8080:8080 hapiproject/hapi:latest`) and load two synthetic patients with a few Observations each (Synthea can generate realistic fake data).
2. Write the vulnerable gateway, mint a test token by hand with `patient: "1"` and `scope: "patient/Observation.rs"`, and try to fetch the other patient's Observations and any MedicationRequest.
3. Switch to the fixed gateway and repeat. Every cross-patient request should return 403, 400 or 404.
4. Add an `_include=Observation:performer` parameter and confirm it is rejected. Then check that an AuditEvent is recorded for each attempt.

## Key terms

- [**FHIR**](/start-here/glossary/#fhir): HL7's REST and JSON standard for exchanging health data.
- [**SMART on FHIR**](/start-here/glossary/#smart-on-fhir): the OAuth 2.0 profile for authorizing apps against FHIR servers.
- [**OAuth 2.0**](/start-here/glossary/#oauth-20): the framework for giving apps limited, delegated access tokens.
- [**Authorization**](/start-here/glossary/#authorization): deciding what an authenticated caller may do.
- [**SMART scope**](/start-here/glossary/#smart-scope): a string like `patient/Observation.rs` naming context, resource type and permissions.
- [**Launch context**](/start-here/glossary/#launch-context): the patient or encounter a SMART session is bound to.
- [**Patient compartment**](/start-here/glossary/#patient-compartment): FHIR's definition of all resources linked to one patient.
- [**AuditEvent**](/start-here/glossary/#auditevent): FHIR's resource for security audit records.
- [**Audit log**](/start-here/glossary/#audit-log): a tamper-resistant record of who did what, and when.
- [**Fail safe**](/start-here/glossary/#fail-safe): when something is unknown or broken, deny rather than allow.
- [**NetworkPolicy**](/start-here/glossary/#networkpolicy): a Kubernetes rule limiting which pods may talk to which.

## Go deeper

- [HL7: SMART App Launch Implementation Guide](https://hl7.org/fhir/smart-app-launch/)
- [HL7: SMART scopes and launch context](https://hl7.org/fhir/smart-app-launch/scopes-and-launch-context.html)
- [HL7 FHIR R4: Patient compartment definition](https://hl7.org/fhir/R4/compartmentdefinition-patient.html)
- [HL7 FHIR R4: Consent resource](https://hl7.org/fhir/R4/consent.html)
- [HL7 FHIR R4: AuditEvent resource](https://hl7.org/fhir/R4/auditevent.html)
- [HL7 FHIR: Security and privacy module](https://hl7.org/fhir/security.html)
- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/)
