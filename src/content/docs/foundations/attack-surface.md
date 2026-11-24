---
title: Attack surface and trust boundaries
description: What an attack surface is, how to find trust boundaries, and how ClinicLite shrinks both with FastAPI and Kubernetes config.
sidebar:
  order: 3
---

You cannot defend what you have not mapped. This page shows how to list every way into a system, its attack surface, and how to spot the lines where trust changes, its trust boundaries.

## Why it matters

Think of a clinic building. Patients come in through the front door and wait in reception. Staff badge through an inner door into the exam rooms. Deliveries arrive at a loading dock round the back. There is a fire exit, a window that opens onto the car park, and a cleaner who has a key to everything.

Every one of those is a way in. Security guards who only watch the front door will miss the loading dock. And the inner door matters as much as the front door, because that is where "anyone off the street" becomes "someone allowed near patients".

Software is the same. Your API's login page is the front door. The FHIR server port, the admin dashboard, the webhook receiver, the CI pipeline, the Kubernetes API and the LLM provider integration are the loading docks and windows. A smaller, well-mapped set of doors, each with a clear check, is far easier to defend than a sprawling one you have never drawn.

## How it works

### Attack surface

Your [**attack surface**](/start-here/glossary/#attack-surface) is the sum of every point where someone outside a component can send it input or influence its behaviour. For ClinicLite, that includes:

- *Network entry points*: the public web app, the public API, the video provider callback URL, any exposed database, FHIR or admin port.
- *Data entry points*: form fields, file uploads (ID scans, lab PDFs), chat messages, FHIR resources received from partner systems, and the text the LLM returns.
- *People and process*: staff accounts, support tools, password reset flows, the on-call engineer's laptop.
- *Software supply chain*: every npm and PyPI package, base images, GitHub Actions, and the CI system that deploys to production (see [Supply chain security](/sdlc/supply-chain/)).

Each [**entry point**](/start-here/glossary/#entry-point) is somewhere an attacker can try something. Reducing attack surface means removing entry points you do not need and putting strong checks on the ones you do.

### Trust boundaries

A [**trust boundary**](/start-here/glossary/#trust-boundary) is a line where data or a request passes from a less trusted place to a more trusted one. Crossing it is exactly where you must check *who* is asking and *whether the data is safe*. The browser-to-API hop is the obvious one, but there are more:

- Public internet to your ingress (anyone to "a request we will process").
- API to database (a web process to the system holding every record).
- One tenant's data to another's (Clinic A to Clinic B, inside the same database).
- Your network to a third party (your PHI to the LLM provider).
- Untrusted content into a trusted interpreter (patient text into an LLM prompt, which is how [**prompt injection**](/start-here/glossary/#prompt-injection) happens).

Here is ClinicLite with its main boundaries drawn as dashed lines.

```text
  UNTRUSTED: internet
  +-----------+   +------------+   +-------------------+
  | Patient   |   | Clinician  |   | Lab partner /     |
  | browser   |   | browser    |   | video webhooks    |
  +-----+-----+   +-----+------+   +---------+---------+
        |               |                    |
  - - - | - - - - - - - | - - - - - - - - - -| - - - - -  TB1: internet -> cluster
        v               v                    v
  +---------------------------------------------------+
  |  Ingress (TLS, WAF, rate limits)                  |
  +-----------+--------------------------+------------+
              |                          |
              v                          v
  +-----------------------+   +------------------------+
  | Next.js frontend      |   | FastAPI API            |
  +-----------------------+   | (authn, authz, tenant) |
                              +---+--------+--------+--+
  - - - - - - - - - - - - - - - - | - - - -|- - - - | - -  TB2: API -> data stores
                                  v        v        |
                        +------------+  +--------+  |
                        | Postgres   |  | FHIR   |  |
                        | (per-clinic|  | server |  |
                        |  RLS)      |  +--------+  |
                        +------------+              |
  - - - - - - - - - - - - - - - - - - - - - - - - - | - -  TB3: cluster -> third party
                                                    v
                                          +-------------------+
                                          | LLM provider API  |
                                          | (visit summaries) |
                                          +-------------------+
```

At TB1 you check identity, validate input and limit request rates. At TB2 you check that this caller may touch this specific record, ideally enforced again in the database with [**row-level security**](/start-here/glossary/#row-level-security-rls). At TB3 you decide what data is allowed to leave, which is [**egress control**](/start-here/glossary/#egress-control). The tenant boundary between clinics runs through Postgres and the FHIR server, and is enforced by [**multi-tenancy**](/start-here/glossary/#multi-tenancy) checks in every query.

### Shrinking and hardening

Two complementary moves:

1. *Shrink*: delete what you do not need. Disable the interactive API docs in production, do not give the FHIR server a public load balancer, remove unused endpoints and packages.
2. *Harden*: at each remaining boundary, authenticate, authorise, validate, limit and log.

Drawing the diagram is also the first step of a [**threat model**](/start-here/glossary/#threat-model). The [STRIDE walkthrough](/sdlc/threat-modeling-stride/) takes this exact picture and asks what could go wrong at each boundary.

## A worked example

Two common ClinicLite surface leaks: an internal service exposed to the internet, and debug surfaces left on in production.

### The FHIR server on a public load balancer

During a hurried setup, someone made the FHIR server reachable "so the mobile team can test".

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE
apiVersion: v1
kind: Service
metadata:
  name: fhir
  namespace: cliniclite
spec:
  type: LoadBalancer        # gets a public IP from the cloud provider
  selector:
    app: fhir
  ports:
    - port: 80
      targetPort: 8080
```

The FHIR server now sits outside TB1 and TB2 at once: no ingress rate limits, no API authorization layer, and an internet-scannable port holding every clinical record.

```yaml
# FIXED
apiVersion: v1
kind: Service
metadata:
  name: fhir
  namespace: cliniclite
spec:
  type: ClusterIP           # reachable only inside the cluster
  selector:
    app: fhir
  ports:
    - port: 80
      targetPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: fhir-allow-api-only
  namespace: cliniclite
spec:
  podSelector:
    matchLabels:
      app: fhir
  policyTypes: ["Ingress"]
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api       # only the FastAPI pods may call FHIR
      ports:
        - protocol: TCP
          port: 8080
```

`ClusterIP` removes the public door. The [**NetworkPolicy**](/start-here/glossary/#networkpolicy) adds an inner door, so even another compromised pod in the cluster cannot reach FHIR directly. NetworkPolicy only works if your cluster's network plugin enforces it; check that in [Kubernetes security](/cloud/kubernetes/).

### Debug surfaces left on

FastAPI serves interactive docs at `/docs` and `/redoc`, and an OpenAPI schema at `/openapi.json`, by default.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI

app = FastAPI(debug=True)  # full tracebacks to clients; docs and schema public
```

```python
# FIXED
import os

from fastapi import FastAPI

IS_PROD = os.environ.get("APP_ENV") == "production"

app = FastAPI(
    debug=False,
    docs_url=None if IS_PROD else "/docs",
    redoc_url=None if IS_PROD else "/redoc",
    openapi_url=None if IS_PROD else "/openapi.json",
)
```

Hiding docs is not security by itself (attackers can still guess routes), but a published map of every endpoint and parameter makes their job much faster, and tracebacks leak file paths, library versions and sometimes data. The [error handling page](/api/error-handling/) covers what to return instead.

## Common mistakes

- *Mapping only the web app.* CI pipelines, cloud consoles, support tools and staff laptops are attack surface too, and often the least protected.
- *Trusting traffic because it is "internal".* Once anything in the cluster is compromised, flat internal networks let it reach everything. Treat service-to-service hops as boundaries.
- *Forgetting data inputs from partners.* A FHIR bundle from a lab partner or a webhook from a video provider is untrusted input, however reputable the sender. Verify signatures and validate content.
- *Treating model output as trusted.* Text returned by an LLM came from a third party and may carry injected instructions. It crosses a trust boundary on the way back in, too.
- *Never re-drawing the map.* Every new feature adds doors. Update the diagram when the architecture changes, not once a year.

## Try it yourself

On your own local environment:

1. Draw your app's boundaries as an ASCII diagram like the one above. Mark every place a request or data crosses from less trusted to more trusted.
2. Start a local kind or minikube cluster, deploy any small HTTP app with `type: LoadBalancer`, then list services with `kubectl get svc -A`. Note which have an external IP (in kind it stays pending unless you add a load balancer, but in a cloud it would be public).
3. Against your own app on localhost, run `nmap -p- 127.0.0.1` to list listening ports. Explain each one or turn it off.
4. Fetch `http://localhost:8000/openapi.json` on your FastAPI app. Then set `openapi_url=None` and confirm it returns 404.

## Key terms

- [**Attack surface**](/start-here/glossary/#attack-surface): every point where outside input can reach a system.
- [**Entry point**](/start-here/glossary/#entry-point): one specific place input enters, such as an endpoint or upload.
- [**Trust boundary**](/start-here/glossary/#trust-boundary): a line where data passes from less to more trusted.
- [**Threat model**](/start-here/glossary/#threat-model): a structured list of what could go wrong and what you do about it.
- [**NetworkPolicy**](/start-here/glossary/#networkpolicy): a Kubernetes rule for which pods may talk to which.
- [**Egress control**](/start-here/glossary/#egress-control): limiting what data and connections may leave your network.
- [**Row-level security**](/start-here/glossary/#row-level-security-rls): database rules that restrict which rows a user can see.
- [**Multi-tenancy**](/start-here/glossary/#multi-tenancy): serving many customers from one system while keeping them apart.
- [**Prompt injection**](/start-here/glossary/#prompt-injection): untrusted text that tricks an LLM into following it.

## Go deeper

- [OWASP Attack Surface Analysis Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html): a method for listing and measuring surface.
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html): how trust boundaries feed a threat model.
- [Kubernetes: Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/): official reference for the fixed config.
- [Kubernetes: Service types](https://kubernetes.io/docs/concepts/services-networking/service/): what `ClusterIP` and `LoadBalancer` really do.
- [FastAPI: metadata and docs URLs](https://fastapi.tiangolo.com/tutorial/metadata/): how to disable or move the docs endpoints.
