---
title: Insecure deserialization and XXE
description: Why pickle.loads and yaml.load on user data run attacker code, how XXE reads server files through XML, and the safe alternatives for healthcare XML like CDA.
sidebar:
  order: 8
---

Some data formats are not just data: when you load them, they can tell your program to do things. This page covers two such traps, insecure deserialization in Python and Node, and XML external entities, which matter a lot in healthcare because clinical documents are often XML.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

Imagine a flat-pack furniture kit that arrives with an instruction sheet. A normal sheet says "attach leg A to panel B". A malicious sheet says "step 1: hand the courier your house keys". If your assembler follows any instruction on any sheet, the box itself becomes the attack. Some file formats are instruction sheets like this.

[**Deserialization**](/start-here/glossary/#deserialization) means turning bytes back into objects in memory. Formats like Python's pickle can describe not just values but which functions to call to rebuild an object. Feed pickle untrusted bytes and you run the attacker's code: full remote code execution on ClinicLite's API server, which holds database credentials and patient data.

[**XXE**](/start-here/glossary/#xxe) (XML external entity injection) is the XML version of the same idea. XML lets a document define "entities" that pull in content from a file path or URL. A parser that honours them will read `/etc/passwd` or call internal services on the attacker's behalf. Healthcare runs on XML: HL7 CDA (Clinical Document Architecture) documents, older HL7 v3 messages, and FHIR's XML format. If ClinicLite imports referral CDAs from partner clinics, it parses XML from outside.

In the OWASP Top 10 (2021), insecure deserialization sits in A08 Software and Data Integrity Failures ([**CWE**](/start-here/glossary/#cwe)-502, deserialization of untrusted data). XXE sits in A05 Security Misconfiguration (CWE-611, improper restriction of XML external entity reference; CWE-776 for entity expansion, the "billion laughs").

## How it works

### Deserialization

JSON can only describe strings, numbers, booleans, lists and objects. Loading JSON can never call a function. Pickle is different: an object can define `__reduce__`, which returns "call this function with these arguments" to rebuild it. The unpickler obeys.

```text
 attacker builds bytes                 ClinicLite server
 +---------------------------+         +-------------------------------------+
 | class X:                  |  b64    | data = pickle.loads(cookie_bytes)   |
 |   __reduce__ ->           | ------> |   -> unpickler sees "call           |
 |   (os.system, ("id",))    | cookie  |      os.system('id')"               |
 +---------------------------+         |   -> runs it, as the API user       |
                                       +-------------------------------------+
```

PyYAML has the same problem. `yaml.load` with the full or unsafe loader supports tags like `!!python/object/apply:os.system` that call functions. `yaml.safe_load` only builds plain values.

In Node, the related bug is [**prototype pollution**](/start-here/glossary/#prototype-pollution). JavaScript objects inherit properties from `Object.prototype`. A naive "deep merge" of user JSON such as `{"__proto__": {"isAdmin": true}}` writes onto that shared prototype, and suddenly every object in the process has `isAdmin === true`. Fix it by validating input with a schema (Zod), rejecting `__proto__`, `constructor` and `prototype` keys, and using `Object.create(null)` or `Map` for user-keyed data. See [input validation](/api/input-validation/).

### XXE

An XML document can start with a DOCTYPE that declares entities:

```text
 <!DOCTYPE r [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]>
 <ClinicalDocument> <title>&x;</title> </ClinicalDocument>
          |
          v
 parser with entity resolution ON
          |  reads /etc/passwd from the server's disk
          v
 <title>root:x:0:0:...</title>   --> stored, then shown back in the UI
```

Swap `file:///` for `http://169.254.169.254/` and XXE becomes [**SSRF**](/start-here/glossary/#ssrf), reaching cloud metadata or internal services. Nested entities that each expand to ten copies of the previous one (the "billion laughs") take a kilobyte of input to gigabytes of memory, a denial of service.

## A worked example

### Pickle in a "remember my filters" cookie

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import base64
import pickle
import yaml
from fastapi import FastAPI, Cookie, UploadFile

app = FastAPI()

@app.get("/clinician/worklist")
async def worklist(prefs: str | None = Cookie(default=None)):
    filters = pickle.loads(base64.b64decode(prefs)) if prefs else {}
    return {"filters": filters}

@app.post("/admin/import-config")
async def import_config(file: UploadFile):
    cfg = yaml.load(await file.read(), Loader=yaml.UnsafeLoader)
    return {"keys": list(cfg)}
```

The cookie is fully attacker-controlled, so anyone can send a pickle that runs a shell command. The YAML loader with `UnsafeLoader` (or the old `yaml.load` with no loader in PyYAML before 5.1) does the same with a `!!python/object/apply` tag.

```python
# FIXED
from pydantic import BaseModel, Field, ValidationError
import yaml

class WorklistPrefs(BaseModel):
    status: list[str] = Field(default_factory=list, max_length=10)
    clinic_id: int | None = None

@app.get("/clinician/worklist")
async def worklist(prefs: str | None = Cookie(default=None)):
    try:
        filters = WorklistPrefs.model_validate_json(prefs) if prefs else WorklistPrefs()
    except ValidationError:
        filters = WorklistPrefs()        # bad cookie: fall back to defaults
    return {"filters": filters}

@app.post("/admin/import-config")
async def import_config(file: UploadFile):
    cfg = yaml.safe_load(await file.read())
    return {"keys": list(cfg or {})}
```

JSON plus a Pydantic model means the input can only ever become the shape you declared. If you need the client to be unable to tamper with the value, sign it with an [**HMAC**](/start-here/glossary/#hmac) (for example `itsdangerous`), but still never pickle it: signing only helps until the key leaks. Keep pickle for data your own process wrote and nobody else can touch, such as a local cache.

### XXE when importing a CDA referral

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from lxml import etree
from fastapi import FastAPI, UploadFile

app = FastAPI()
NS = {"hl7": "urn:hl7-org:v3"}

@app.post("/referrals/import-cda")
async def import_cda(file: UploadFile):
    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)
    root = etree.fromstring(await file.read(), parser)
    title = root.findtext("hl7:title", namespaces=NS)
    return {"title": title}
```

This parser loads the DTD, resolves entities and may fetch from the network. Recent lxml versions have tightened some defaults, but code like this turns them back on, and older deployments still have permissive defaults. Never rely on the default; say what you want.

```python
# FIXED
from defusedxml import ElementTree as SafeET
from defusedxml import DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden
from fastapi import FastAPI, UploadFile, HTTPException

app = FastAPI()
NS = {"hl7": "urn:hl7-org:v3"}
MAX_CDA_BYTES = 5 * 1024 * 1024

@app.post("/referrals/import-cda")
async def import_cda(file: UploadFile):
    data = await file.read(MAX_CDA_BYTES + 1)
    if len(data) > MAX_CDA_BYTES:
        raise HTTPException(status_code=413)
    try:
        root = SafeET.fromstring(data, forbid_dtd=True)
    except (DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden):
        raise HTTPException(status_code=400, detail="DTDs and entities are not allowed")
    title = root.findtext("hl7:title", namespaces=NS)
    return {"title": title}
```

`defusedxml` wraps the standard parsers and refuses entity declarations and external references. Real CDA documents do not need a DOCTYPE, so `forbid_dtd=True` costs nothing. If you need lxml features such as XSD schema validation, build the parser explicitly with `etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)`, then validate against the CDA schema. Treat the parsed contents as untrusted too: a CDA's narrative block is HTML-like, so render it through a sanitiser to avoid [**cross-site scripting**](/start-here/glossary/#cross-site-scripting-xss).

### How to test for it

- Grep your codebase. Search for `pickle.loads`, `pickle.load`, `yaml.load(`, `marshal.loads`, `shelve`, `jsonpickle`, `etree.XMLParser`, `xml.dom.minidom` and `resolve_entities`. Each hit needs a reason. [**SAST**](/start-here/glossary/#sast) tools such as Bandit and Semgrep flag most of these; see [SAST, SCA and DAST](/sdlc/sast-sca-dast/).
- Harmless pickle probe, locally: build a payload whose `__reduce__` returns `(print, ("pickle-executed",))` and send it as the cookie to your own dev server. If the server log prints the message, it is vulnerable.
- XXE probe, locally: upload a CDA-shaped file whose DOCTYPE defines an entity pointing at a file you created, such as `file:///tmp/xxe-canary.txt`, and use it in the title. The fixed endpoint must return 400. Also try an entity pointing at `http://localhost:9999/` while running `python -m http.server 9999`; no request should arrive.
- Billion laughs: send nested entities and confirm a quick 400, not a memory spike.
- Prototype pollution: POST `{"__proto__": {"polluted": "yes"}}` to your Next.js route handlers, then check `({}).polluted` in a debug endpoint or test. It must be `undefined`.

## Common mistakes

- "It's behind auth, so it's fine." Admin-only import endpoints still receive files from partners and email. Deserializing them is just as dangerous, and a stolen admin session becomes server takeover.
- Signing pickle instead of replacing it. Signing helps, but if the signing [**secret**](/start-here/glossary/#secret) leaks once, every server is open to code execution. Use a data-only format.
- Trusting library defaults. XML parser defaults differ across languages and versions. Configure entity handling explicitly, and add a test that proves an entity payload is rejected.
- Forgetting other XML entry points. SVG uploads, SAML assertions, DOCX and XLSX files (zipped XML) and SOAP integrations all parse XML. See [file upload](/web/file-upload/).
- Hand-rolled deep merge in Node. Copying user JSON into config objects key by key is the classic prototype pollution sink. Validate with a schema first.
- Machine learning models from unknown sources. Many model file formats use pickle. Loading an untrusted model file can run code; prefer formats like safetensors. This matters for the LLM features in [the AI level](/ai/tool-agent-security/).

## Try it yourself

1. Write a tiny FastAPI app on your laptop with the vulnerable cookie endpoint. Exploit it with the harmless `print` payload, then switch to the Pydantic version and confirm the same cookie is ignored and nothing prints on the server.
2. Work through the PortSwigger Web Security Academy labs on XXE and on insecure deserialization.
3. In OWASP WebGoat (run locally via Docker), complete the XXE lessons, then repeat the attack against the fixed `defusedxml` endpoint above.

## Key terms

- [**Deserialization**](/start-here/glossary/#deserialization): rebuilding in-memory objects from bytes.
- [**XXE**](/start-here/glossary/#xxe): abusing XML entities to read files or make requests.
- [**Prototype pollution**](/start-here/glossary/#prototype-pollution): writing to JavaScript's shared object prototype through user input.
- [**SSRF**](/start-here/glossary/#ssrf): making the server send requests on the attacker's behalf.
- [**HMAC**](/start-here/glossary/#hmac): a keyed checksum proving data was not changed.
- [**SAST**](/start-here/glossary/#sast): tools that scan source code for risky patterns.
- [**Secret**](/start-here/glossary/#secret): a credential or key that must stay private.
- [**CWE**](/start-here/glossary/#cwe): MITRE's catalogue of weakness types.

## Go deeper

- [OWASP Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html)
- [OWASP XML External Entity Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)
- [PortSwigger: XXE injection](https://portswigger.net/web-security/xxe)
- [PortSwigger: Insecure deserialization](https://portswigger.net/web-security/deserialization)
- [CWE-502: Deserialization of Untrusted Data](https://cwe.mitre.org/data/definitions/502.html)
- [CWE-611: Improper Restriction of XML External Entity Reference](https://cwe.mitre.org/data/definitions/611.html)
- [HL7 FHIR specification](https://hl7.org/fhir/)
