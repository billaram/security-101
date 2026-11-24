---
title: Server-side request forgery (SSRF)
description: How a "fetch this URL" feature lets attackers reach cloud metadata and internal services, and how to fix it with allow-lists, DNS and IP checks, and egress controls.
sidebar:
  order: 4
---

Server-side request forgery turns your server into a puppet that fetches URLs for an attacker, from inside your network. This page builds ClinicLite's "import a document from a URL" feature, breaks it, and fixes it in layers.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Imagine a hospital courier who will fetch any parcel from any address you write on a slip. Outsiders cannot walk into the pharmacy store room, but the courier has a staff badge. Write "pharmacy store room, shelf 3" on the slip, and the courier happily brings back the controlled drugs.

[**SSRF**](/start-here/glossary/#ssrf) is that courier. Your FastAPI pod sits inside the cluster and the cloud account, behind every firewall. It can reach the [**FHIR**](/start-here/glossary/#fhir) server, the internal admin service, the Postgres host, and the cloud's [**cloud metadata service**](/start-here/glossary/#cloud-metadata-service), which hands out temporary credentials to whatever asks from the machine. If an attacker can make your server fetch a URL they choose, they borrow that inside position. On a cloud VM with loose settings, one request can return keys for your cloud account.

SSRF has its own category in the OWASP Top 10 (2021): *A10:2021 Server-Side Request Forgery*. Its weakness id is CWE-918.

## How it works

ClinicLite lets a patient paste a link to a document (say, a discharge summary hosted by another hospital's portal) and the backend downloads it. The patient's browser never touches the URL; the *server* does.

```text
               internet                 |  your cloud network (inside the trust boundary)
                                        |
 +----------+  POST /import             |   +-------------+
 | attacker | --url=http://169.254...-->|-->| FastAPI pod |--+--> 169.254.169.254 (metadata)
 +----------+                           |   +-------------+  |      returns cloud credentials
      ^                                 |                    +--> http://fhir.internal:8080
      |   response body echoed back     |                    +--> http://admin.internal/
      +---------------------------------|--------------------+--> http://127.0.0.1:6379 (redis)
```

The attacker's main targets are:

- Cloud metadata: `http://169.254.169.254/` on AWS (and similar link-local addresses on other clouds) returns instance details and, on AWS, IAM role credentials.
- Internal services: anything that trusts "requests from inside the network", like a FHIR server without auth on its internal port, or Kubernetes services.
- Localhost: admin ports bound to `127.0.0.1` on the same pod or node.

Naive filters fail because there are many ways to spell an address. `http://2130706433/`, `http://0x7f000001/`, `http://[::1]/` and `http://localtest.me/` (a public DNS name that resolves to 127.0.0.1) all reach localhost. Redirects are another bypass: the URL you check is public, but it answers with `302 Location: http://169.254.169.254/`. And [**DNS rebinding**](/start-here/glossary/#dns-rebinding) is the subtle one: an attacker's domain resolves to a public IP when you check it, then to an internal IP a moment later when your HTTP client connects.

### Cloud metadata and IMDSv2

AWS's original metadata service (IMDSv1) answered any plain GET. [**IMDSv2**](/start-here/glossary/#imdsv2) requires a session token first: a `PUT` to `/latest/api/token` with a TTL header, then the token in an `X-aws-ec2-metadata-token` header on every read. Most SSRF bugs only let the attacker control a GET URL, not the method or headers, so IMDSv2 blocks them. Setting the response hop limit to 1 also stops containers that sit an extra network hop away from reaching it. Google Cloud and Azure require a special request header (`Metadata-Flavor: Google`, `Metadata: true`) for the same reason.

These are excellent backstops. But they only protect metadata, not your FHIR server or admin service. The real fix is in your code and your network.

## A worked example

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import httpx
from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.deps import current_patient

router = APIRouter()

class ImportRequest(BaseModel):
    url: str

@router.post("/api/patients/me/documents/import")
async def import_document(body: ImportRequest, patient=Depends(current_patient)):
    async with httpx.AsyncClient(follow_redirects=True) as client:
        resp = await client.get(body.url)
    doc_id = await save_document(patient.id, resp.content, resp.headers.get("content-type"))
    return {"id": doc_id, "preview": resp.text[:500]}
```

Everything is wrong here: any scheme, any host, any port, redirects followed, and the response echoed back as a "preview", so the attacker reads whatever the server fetched. Sending `{"url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}` on an IMDSv1 host returns the role name, and one more request returns its keys.

The fix has four layers: only allow known hosts, resolve DNS yourself and refuse non-public IPs, connect to the exact IP you checked, and never follow redirects blindly.

```python
# FIXED
import ipaddress
import socket
from urllib.parse import urlsplit

import anyio
import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, HttpUrl

from app.deps import current_patient

router = APIRouter()

ALLOWED_HOSTS = {"records.partner-hospital.example", "portal.partner-lab.example"}
MAX_BYTES = 10 * 1024 * 1024

class ImportRequest(BaseModel):
    url: HttpUrl

def resolve_public_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    ips = {ipaddress.ip_address(info[4][0]) for info in infos}
    if not ips or any(not ip.is_global for ip in ips):
        raise HTTPException(status_code=400, detail="URL not allowed")
    return sorted(ips, key=str)[0]

@router.post("/api/patients/me/documents/import")
async def import_document(body: ImportRequest, patient=Depends(current_patient)):
    parts = urlsplit(str(body.url))
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or parts.port not in (None, 443) or host not in ALLOWED_HOSTS:
        raise HTTPException(status_code=400, detail="URL not allowed")

    ip = await anyio.to_thread.run_sync(resolve_public_ip, host)
    netloc = f"[{ip}]" if ip.version == 6 else str(ip)
    target = f"https://{netloc}{parts.path or '/'}" + (f"?{parts.query}" if parts.query else "")

    async with httpx.AsyncClient(follow_redirects=False, timeout=10.0) as client:
        async with client.stream(
            "GET", target,
            headers={"Host": host},
            extensions={"sni_hostname": host},   # TLS still verifies the real hostname
        ) as resp:
            if resp.status_code != 200:
                raise HTTPException(status_code=502, detail="Could not fetch document")
            if resp.headers.get("content-type", "").split(";")[0] != "application/pdf":
                raise HTTPException(status_code=415, detail="Only PDF documents are supported")
            chunks, size = [], 0
            async for chunk in resp.aiter_bytes():
                size += len(chunk)
                if size > MAX_BYTES:
                    raise HTTPException(status_code=413, detail="Document too large")
                chunks.append(chunk)

    doc_id = await save_document(patient.id, b"".join(chunks), "application/pdf")
    return {"id": doc_id}
```

Walk through what each part buys you:

- The [**allow-list**](/start-here/glossary/#allow-list) is the strongest control. If ClinicLite only imports from partner hospitals, there is no reason to fetch anything else. Block-lists of "bad" IPs are always incomplete.
- `ip.is_global` rejects loopback, private ranges (10/8, 172.16/12, 192.168/16), link-local (169.254/16, which includes metadata), carrier-grade NAT and other reserved ranges, for both IPv4 and IPv6. Every resolved address must pass, not just the first.
- Connecting to the checked IP, with the original hostname for `Host` and TLS SNI, closes the DNS rebinding gap, because no second DNS lookup happens.
- `follow_redirects=False` stops redirect bypasses. If you must support redirects, run each `Location` through the same checks, with a small limit.
- No preview: the response is never echoed to the user, so even a mistake is "blind" rather than a data leak. Size and type limits stop the feature being used to fill your disk.

### Egress controls: the network backstop

Code checks can have bugs, so the network should refuse too. [**Egress control**](/start-here/glossary/#egress-control) means limiting where your workloads may send traffic. In Kubernetes, a [**NetworkPolicy**](/start-here/glossary/#networkpolicy) can stop the import worker from reaching metadata and internal ranges (your CNI plugin must enforce NetworkPolicy for this to work):

```yaml
# FIXED
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: document-importer-egress
  namespace: cliniclite
spec:
  podSelector:
    matchLabels:
      app: document-importer
  policyTypes: ["Egress"]
  egress:
    - to:
        - namespaceSelector: {}
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - { protocol: UDP, port: 53 }
        - { protocol: TCP, port: 53 }
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
      ports:
        - { protocol: TCP, port: 443 }
```

Even better, run the fetcher as its own small service whose only job is outbound fetches, with its own [**service account**](/start-here/glossary/#service-account) holding no cloud permissions, or send its traffic through an egress proxy that enforces the allow-list. Then a bypass gains the attacker almost nothing. That is [**least privilege**](/start-here/glossary/#least-privilege) applied to the network. On AWS, also require IMDSv2 with a hop limit of 1 on every node. See [network segmentation](/cloud/network-segmentation/) and [cloud IAM](/cloud/cloud-iam/).

### How to test for it

1. *Find the features.* Look for anything where the server fetches a user-supplied URL: imports, webhooks, link previews, PDF renderers that load images, avatar-from-URL, FHIR `$import` style operations, and LLM tools that browse. [Recon and mapping](/offensive/recon-mapping/) helps you list them.
2. *Watch for callbacks.* Run a listener on your own machine (`python -m http.server 9000`) and submit URLs pointing at it. If your local app's server connects, the feature fetches server-side.
3. *Try the bypass list* against your local or staging app: `http://127.0.0.1/`, `http://[::1]/`, `http://2130706433/`, `http://169.254.169.254/latest/meta-data/`, a hostname resolving to 127.0.0.1, and an allowed-looking URL that redirects to an internal one.
4. *Unit-test the validator* so the bypass list runs on every commit:

```python
# tests/test_ssrf.py
import pytest

BAD = [
    "http://records.partner-hospital.example/a.pdf",       # not https
    "https://169.254.169.254/latest/meta-data/",
    "https://127.0.0.1/", "https://[::1]/", "https://2130706433/",
    "https://records.partner-hospital.example:8443/a.pdf",  # wrong port
    "https://evil.example/a.pdf",                           # not on allow-list
]

@pytest.mark.parametrize("url", BAD)
def test_import_rejects_dangerous_urls(patient_client, url):
    r = patient_client.post("/api/patients/me/documents/import", json={"url": url})
    assert r.status_code in (400, 422)
```

5. *Test the network layer separately.* From inside the importer pod, run `curl -m 3 http://169.254.169.254/` and confirm it times out.

## Common mistakes

- *Block-listing strings like "localhost" and "169.254".* Alternate encodings, IPv6 and DNS names bypass them. Resolve, then check the actual IP.
- *Checking the hostname, then letting the HTTP client resolve it again.* That second lookup is the DNS rebinding window. Connect to the IP you validated, or use an egress proxy that does both.
- *Following redirects.* A public URL can redirect anywhere. Disable redirects or re-validate each hop.
- *Returning the fetched content or detailed errors.* Echoing bodies, status codes or timing turns blind SSRF into a scanner for your internal network.
- *Giving the fetching pod broad cloud permissions.* If the node role can read every S3 bucket, metadata access means bucket access. Keep fetchers in a low-privilege identity.
- *Forgetting non-HTTP schemes.* Some libraries support `file://`, `gopher://` or `ftp://`. Allow `https` only.

## Try it yourself

1. Build the vulnerable endpoint locally. Run a second tiny FastAPI app on `127.0.0.1:9001` that returns `{"secret": "internal-only"}`, and use the import endpoint to read it.
2. Apply the fixed version and work through the bypass list above until every payload is rejected.
3. In a kind or minikube cluster, deploy the importer with and without the NetworkPolicy (using a CNI that enforces policies, such as Calico) and confirm the difference with `curl` from inside the pod.
4. Complete the PortSwigger Web Security Academy SSRF labs, including the filter-bypass ones.

## Key terms

- [**SSRF**](/start-here/glossary/#ssrf): making a server send requests to destinations the attacker chooses.
- [**Cloud metadata service**](/start-here/glossary/#cloud-metadata-service): a link-local endpoint giving a VM its details and credentials.
- [**IMDSv2**](/start-here/glossary/#imdsv2): AWS's session-token version of the metadata service.
- [**DNS rebinding**](/start-here/glossary/#dns-rebinding): a domain switching from a public to an internal IP between check and use.
- [**Allow-list**](/start-here/glossary/#allow-list): only explicitly approved values are accepted.
- [**Egress control**](/start-here/glossary/#egress-control): limiting where workloads can send outbound traffic.
- [**NetworkPolicy**](/start-here/glossary/#networkpolicy): Kubernetes rules for pod traffic.
- [**Service account**](/start-here/glossary/#service-account): an identity for a workload rather than a person.
- [**Least privilege**](/start-here/glossary/#least-privilege): only the access a component actually needs.
- [**FHIR**](/start-here/glossary/#fhir): the healthcare data standard ClinicLite's records server speaks.

## Go deeper

- [OWASP Server Side Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
- [OWASP Top 10 (2021)](https://owasp.org/Top10/)
- [PortSwigger Web Security Academy: SSRF](https://portswigger.net/web-security/ssrf)
- [AWS: Configure the instance metadata service](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html)
- [Kubernetes: Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [CWE-918: Server-Side Request Forgery](https://cwe.mitre.org/data/definitions/918.html)
