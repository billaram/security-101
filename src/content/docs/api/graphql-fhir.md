---
title: GraphQL and FHIR-style APIs
description: Why flexible query APIs like GraphQL and FHIR search need depth limits, field-level authorization and patient compartment scoping, with a FastAPI FHIR proxy fixed step by step.
sidebar:
  order: 5
---

GraphQL and FHIR both let the caller describe *what data they want* instead of calling one fixed endpoint per screen. That flexibility is great for building ClinicLite's frontend and terrible if the server forgets that the caller is not trusted.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

A classic REST endpoint is a vending machine: press B4, get one snack. A query API is a buffet with a waiter who will fetch anything on the menu, in any combination, as much as you like. If the waiter does not check your ticket at every dish, one guest can carry off the kitchen.

[**FHIR**](/start-here/glossary/#fhir) (Fast Healthcare Interoperability Resources) is the HL7 standard for exchanging health records as resources like `Patient`, `Observation` and `MedicationRequest`. Its search API supports filters, joins across references and pulling related resources in one call. ClinicLite runs a HAPI-style FHIR server behind its FastAPI backend. If the backend passes patient searches through unchanged, a patient can search *everyone's* lab results.

## How it works

### GraphQL risks

[**GraphQL**](/start-here/glossary/#graphql) is a query language where the client sends one query naming the fields and nested objects it wants. Four properties need attention:

- *Introspection.* [**GraphQL introspection**](/start-here/glossary/#graphql-introspection) lets a client ask the server for its whole schema: every type, field and argument. Useful in development; in production it hands an attacker a map, including fields your UI never uses.
- *Depth and cost.* Relationships can loop: a clinician has patients, a patient has clinicians, who have patients. A deeply nested query can make the server do exponential work. A [**query depth limit**](/start-here/glossary/#query-depth-limit) and a cost (complexity) budget stop it.
- *Batching and aliases.* One HTTP request can contain many operations, or one field repeated under 500 aliases. That can bypass per-request [**rate limiting**](/start-here/glossary/#rate-limiting), for example trying 500 MFA codes in one request.
- *Field-level authorization.* One endpoint serves everything, so the check must be on each object and field resolver, not on the route.

```text
query {                                   depth
  me {                                      1
    patients {                              2
      clinicians {                          3
        patients {                          4
          labResults { value }              5   <- each level multiplies rows
        }
      }
    }
  }
}
```

### FHIR search risks

A FHIR search is a GET like `/Observation?patient=123&code=4548-4`. Several features return more than the obvious resource:

- `_include` adds resources the matches point to (`Observation?..&_include=Observation:performer`), and `_revinclude` adds resources that point back to the matches.
- Chained searches filter on a referenced resource's fields: `Observation?subject:Patient.name=shah` finds observations of *any* patient named Shah.
- Reverse chaining with `_has` filters by what refers to a resource: `Patient?_has:Condition:patient:code=...` lists every patient with a given diagnosis, a leak even if no Condition is returned.

The defense is the [**patient compartment**](/start-here/glossary/#patient-compartment): the FHIR-defined set of resources that belong to one patient. A patient-facing request should only ever search inside their own compartment. [**SMART on FHIR**](/start-here/glossary/#smart-on-fhir) scopes like `patient/Observation.rs` express this, but your proxy or server still has to enforce it. See [FHIR security](/healthcare/fhir-security/) and [patient identity binding](/healthcare/patient-identity-binding/).

```text
 patient app --> FastAPI proxy -----------------------------> FHIR server
                 |                                             (all clinics,
                 | 1. who is this user? -> bound Patient/123     all patients)
                 | 2. resource type on allowlist?
                 | 3. drop patient/subject/_has/_include/chains
                 | 4. force patient=123 (or _id=123 for Patient)
                 | 5. re-check every returned resource
```

## A worked example

### GraphQL with Strawberry: limits and resolver checks

```python
# FIXED
import strawberry
from graphql.validation import NoSchemaIntrospectionCustomRule
from strawberry.extensions import AddValidationRules, MaxAliasesLimiter, QueryDepthLimiter
from strawberry.types import Info

@strawberry.type
class LabResult:
    id: strawberry.ID
    test_name: str
    value: str

@strawberry.type
class Patient:
    id: strawberry.ID
    display_name: str

    @strawberry.field
    async def lab_results(self, info: Info) -> list[LabResult]:
        user = info.context["user"]
        if not await can_view_patient(user, int(self.id)):   # checked at every hop
            raise PermissionError("not allowed")
        return await repo.lab_results_for(int(self.id), limit=50)

@strawberry.type
class Query:
    @strawberry.field
    async def patient(self, info: Info, id: strawberry.ID) -> Patient | None:
        user = info.context["user"]
        if not await can_view_patient(user, int(id)):
            return None                                       # same as "not found"
        return await repo.patient(int(id))

schema = strawberry.Schema(
    query=Query,
    extensions=[
        QueryDepthLimiter(max_depth=6),
        MaxAliasesLimiter(max_alias_count=15),
        AddValidationRules([NoSchemaIntrospectionCustomRule]),  # production only
    ],
)
```

Also cap the number of operations per HTTP request (or turn batching off) at your GraphQL server or gateway, and apply rate limits per user rather than per request. If you can, accept only persisted queries your own frontend registered.

### FHIR: the vulnerable proxy

ClinicLite's patient app calls `/fhir/{resource}` on the FastAPI backend, which holds a service token for the FHIR server.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import Response

app = FastAPI()
FHIR_BASE = "http://fhir.internal:8080/fhir"

@app.get("/fhir/{resource}")
async def fhir_search(resource: str, request: Request, user=Depends(current_patient_user)):
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {SERVICE_TOKEN}"}) as c:
        r = await c.get(f"{FHIR_BASE}/{resource}", params=request.query_params)
    return Response(r.content, status_code=r.status_code, media_type="application/fhir+json")
```

The user is logged in, but every search goes to the FHIR server with a token that can see all patients. These all work:

```http
GET /fhir/Observation?code=http://loinc.org|2345-7
GET /fhir/Observation?subject:Patient.name=shah&_include=Observation:subject
GET /fhir/Patient?_has:Condition:patient:code=http://snomed.info/sct|44054006
GET /fhir/Observation?patient=124
```

The first returns every patient's glucose results, the second pulls named patients along with results, the third lists everyone with diabetes, and the fourth is plain [**broken object level authorization (BOLA)**](/start-here/glossary/#broken-object-level-authorization-bola).

### FHIR: the fixed proxy

```python
# FIXED
import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

app = FastAPI()
FHIR_BASE = "http://fhir.internal:8080/fhir"

# Resource type -> search parameter that links it to the patient compartment
PATIENT_PARAM = {
    "Observation": "patient",
    "MedicationRequest": "patient",
    "Appointment": "patient",
    "DiagnosticReport": "patient",
    "Patient": "_id",
}
ALLOWED_PARAMS = {"code", "date", "status", "category", "_count", "_sort"}

def ref_patient_id(resource: dict) -> str | None:
    if resource.get("resourceType") == "Patient":
        return resource.get("id")
    ref = (resource.get("subject") or resource.get("patient") or {}).get("reference", "")
    if not ref:  # Appointment lists patients under participant
        refs = [p.get("actor", {}).get("reference", "") for p in resource.get("participant", [])]
        ref = next((r for r in refs if r.startswith("Patient/")), "")
    return ref.removeprefix("Patient/") or None

@app.get("/fhir/{resource}")
async def fhir_search(resource: str, request: Request, user=Depends(current_patient_user)):
    if resource not in PATIENT_PARAM:
        raise HTTPException(404)
    patient_id = user.fhir_patient_id               # bound at enrolment, never from the request

    params: list[tuple[str, str]] = []
    for key, value in request.query_params.multi_items():
        base = key.split(":", 1)[0]                 # strips modifiers like code:text
        if base not in ALLOWED_PARAMS or "." in key:
            raise HTTPException(400, "unsupported search parameter")
        if key == "_count":
            value = str(min(int(value), 100)) if value.isdigit() else "20"
        params.append((key, value))
    params.append((PATIENT_PARAM[resource], patient_id))    # the only patient filter

    async with httpx.AsyncClient(
        headers={"Authorization": f"Bearer {SERVICE_TOKEN}"}, timeout=10, follow_redirects=False
    ) as c:
        r = await c.get(f"{FHIR_BASE}/{resource}", params=params)
    if r.status_code != 200:
        raise HTTPException(502, "upstream error")

    bundle = r.json()
    for entry in bundle.get("entry", []):           # defense in depth: verify every result
        if ref_patient_id(entry.get("resource", {})) != patient_id:
            raise HTTPException(502, "upstream returned out-of-scope data")
    bundle.pop("link", None)                         # paging links expose internal URLs
    return JSONResponse(bundle, media_type="application/fhir+json")
```

What changed:

- Only listed resource types and search parameters pass. `patient`, `subject`, `_has`, `_include`, `_revinclude` and anything with a `.` (a chain) are rejected rather than silently dropped, so you notice probing.
- The patient ID comes from the server-side binding, and is the only patient parameter. A comma value like `patient=123,124` (FHIR's OR) cannot appear because the user never supplies that parameter.
- Every returned resource is checked against the bound patient. If the FHIR server or a future code change widens results, the proxy fails closed. That is [**defense in depth**](/start-here/glossary/#defense-in-depth).
- Paging links are removed; if you support paging, rewrite them to your own proxy URLs and validate them like any other request.

Better still, give the FHIR server a per-user SMART token with patient-level scopes so it enforces the compartment itself, and keep the proxy checks as a second layer. FHIR also supports `POST /Observation/_search` with a form body; make sure the proxy does not expose that path unchecked.

## Common mistakes

- *Authorizing the route, not the data.* A single `/graphql` or `/fhir` endpoint with one login check is the whole problem. Authorization belongs in resolvers and in search scoping.
- *Leaving introspection on in production.* It is not a vulnerability on its own, but it removes guesswork for an attacker. Disable it, and assume the schema leaks anyway.
- *Appending the patient filter to user input.* Combining your `patient=123` with the user's `subject=Patient/124` relies on server-specific behaviour. Remove user-supplied compartment parameters and set your own.
- *Forgetting `_include`, `_revinclude` and `_has`.* These are how a "scoped" search returns or reveals data about other patients.
- *One rate limit per HTTP request.* GraphQL batching and aliases turn one request into hundreds of operations.
- *Using a superuser service token everywhere.* If the proxy is the only thing enforcing scope, any bug is a full breach. Pair it with [**least privilege**](/start-here/glossary/#least-privilege) tokens.

## Try it yourself

1. Run the public HAPI FHIR JPA server image locally with Docker and load a few synthetic patients (Synthea generates realistic fake data).
2. Put the vulnerable proxy in front of it and try the four searches above against your own local server. Note what each returns.
3. Swap in the fixed proxy and repeat. Every request should be rejected or return only the bound patient's data.
4. For GraphQL, deploy a small Strawberry app with a nested schema. Send a depth-10 query and a 100-alias query before and after adding the extensions. PortSwigger's GraphQL labs offer more practice.

## Key terms

- [**GraphQL**](/start-here/glossary/#graphql): a query language letting clients pick fields and nested objects.
- [**GraphQL introspection**](/start-here/glossary/#graphql-introspection): a query that returns the server's full schema.
- [**Query depth limit**](/start-here/glossary/#query-depth-limit): a cap on how deeply a query may nest.
- [**FHIR**](/start-here/glossary/#fhir): the HL7 standard for exchanging health records as resources.
- [**Patient compartment**](/start-here/glossary/#patient-compartment): the resources that belong to one patient.
- [**SMART on FHIR**](/start-here/glossary/#smart-on-fhir): OAuth-based app authorization and scopes for FHIR.
- [**Broken object level authorization (BOLA)**](/start-here/glossary/#broken-object-level-authorization-bola): reaching a record that is not yours by changing an ID.
- [**Rate limiting**](/start-here/glossary/#rate-limiting): capping how often a caller can act.
- [**Defense in depth**](/start-here/glossary/#defense-in-depth): several independent layers of protection.
- [**Least privilege**](/start-here/glossary/#least-privilege): giving only the access a task needs.

## Go deeper

- [OWASP GraphQL Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html)
- [PortSwigger: GraphQL API vulnerabilities](https://portswigger.net/web-security/graphql)
- [HL7 FHIR: Search](https://hl7.org/fhir/search.html)
- [HL7 FHIR: Patient compartment](https://hl7.org/fhir/compartmentdefinition-patient.html)
- [HL7 FHIR: Security](https://hl7.org/fhir/security.html)
- [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
