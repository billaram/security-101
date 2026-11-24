---
title: Data leakage to LLM providers
description: What leaves your boundary when you call an LLM API, how BAAs, zero-retention settings and an egress gateway help, and how to de-identify PHI before the call.
sidebar:
  order: 3
---

Every call to a hosted model sends your data to someone else's computer. This page covers what actually leaves ClinicLite when the AI service summarises a visit, the contracts and settings that govern it, and a Python pipeline that strips identifiers before the call and puts them back afterwards.

## Why it matters

Picture sending a patient's chart to an outside transcription company. You would want a signed contract, you would want to know how long they keep it, and you would black out what they do not need. Calling an LLM API is the same act, just faster and easier to do without thinking. One engineer pasting a transcript into a consumer chatbot "to test a prompt" is a disclosure of [**PHI**](/start-here/glossary/#phi).

Under [**HIPAA**](/start-here/glossary/#hipaa), a vendor that handles PHI for you is a business associate, and you need a [**business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa) with them before sending any. India's [**DPDP Act**](/start-here/glossary/#dpdp-act) (2023, with the DPDP Rules 2025) similarly expects you to control what your processors do with personal data. Even with the paperwork done, sending less is always safer: what never leaves cannot leak from the provider's logs, a misconfigured prompt cache, or an injection that echoes it back.

This page is the LLM-specific version of [**data minimisation**](/start-here/glossary/#data-minimisation), covered in general on the [privacy by design page](/data/privacy-by-design/).

## How it works

### What leaves your boundary

When the AI service calls a provider, the request typically carries the [**system prompt**](/start-here/glossary/#system-prompt), the user's message, any retrieved documents, tool results from earlier turns, and metadata like your account ID and request IDs. For a visit summary, that is the full transcript: names, dates, symptoms, medications, sometimes addresses spoken aloud.

On the provider's side, that data may be logged for abuse monitoring, kept for a retention period, cached to speed up repeated prompts, or, under some consumer terms, used to improve models. Enterprise and API terms usually differ from consumer terms, and many providers offer [**zero data retention**](/start-here/glossary/#zero-data-retention) arrangements, where inputs and outputs are not stored after the response. These are typically contract or account settings you must request and confirm, not a default, and the details change; read the current terms for your account rather than a blog post.

### The egress gateway

Contracts only help if every call goes to the provider you signed with. An [**egress gateway**](/start-here/glossary/#egress-gateway) is a single internal service that is the *only* path from your network to the LLM API. Everything else is blocked by [**egress control**](/start-here/glossary/#egress-control) at the network layer.

```text
  Kubernetes cluster                                              Internet
 +-------------------------------------------------------------+
 |                                                             |
 |  +------------+     +----------------------------------+    |    +--------------+
 |  | ai-service | --> | llm-gateway                      | ------> | LLM provider |
 |  +------------+     |  - de-identify (redact PHI)      |    |    | (BAA, ZDR)   |
 |                     |  - allowlisted model + endpoint  |    |    +--------------+
 |  +------------+     |  - holds the API key             |    |
 |  | other pods | -X  |  - logs metadata, not content    |    |    other AI APIs
 |  +------------+     |  - re-identify reply             |    |      blocked  X
 |                     +----------------------------------+    |
 |  re-id map stays here (Redis/Postgres, encrypted, short TTL)|
 +-------------------------------------------------------------+
```

The gateway is where you put the API key (so no other service has it), the de-identification step, the model allowlist, rate limits and logging. Logging records who called, which model, how many tokens and how long it took, but not the prompt text, following [logging without leaking](/data/logging-without-leaking/).

### De-identification and re-identification

[**De-identification**](/start-here/glossary/#de-identification) removes or replaces identifiers so the data no longer points to a person. For an LLM call we use *pseudonymisation*: replace "Asha Rao" with `<PERSON_1>` and keep a [**re-identification mapping**](/start-here/glossary/#re-identification-mapping) from placeholder to real value on our own server. The model writes its summary using placeholders, and the gateway swaps the real values back in before returning it to the clinician.

Two techniques combine well. Regular expressions catch identifiers with a fixed shape: phone numbers, emails, ClinicLite medical record numbers (MRNs). [**Named entity recognition (NER)**](/start-here/glossary/#named-entity-recognition-ner) is a machine-learning technique that finds names, places and dates in free text, where shapes vary. Microsoft Presidio is an open-source library that packages both.

## A worked example

The first version of the visit summariser sends everything.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import os
import httpx

def summarise_visit(transcript: str) -> str:
    # Called directly from ai-service; any pod with this env var can call any provider.
    resp = httpx.post(
        os.environ["LLM_API_URL"],
        headers={"Authorization": f"Bearer {os.environ['LLM_API_KEY']}"},
        json={"messages": [{"role": "user", "content": "Summarise:\n" + transcript}]},
        timeout=30,
    )
    print("LLM request:", transcript)   # full PHI in application logs too
    return resp.json()["output_text"]
```

The fixed version runs inside the gateway. It detects identifiers with Presidio plus custom regex, replaces them, calls the provider through the generic wrapper, and re-identifies the reply.

```python
# FIXED
import re
import uuid
from dataclasses import dataclass, field

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer

from app.llm import llm_client          # the gateway's only provider client
from app.reid_store import reid_store   # encrypted, short-TTL storage on our side

mrn = PatternRecognizer(
    supported_entity="CLINICLITE_MRN",
    patterns=[Pattern(name="mrn", regex=r"\bCL-\d{8}\b", score=0.95)],
)
analyzer = AnalyzerEngine()             # uses a spaCy model for PERSON, LOCATION, DATE_TIME
analyzer.registry.add_recognizer(mrn)

ENTITIES = ["PERSON", "PHONE_NUMBER", "EMAIL_ADDRESS", "LOCATION",
            "DATE_TIME", "US_SSN", "CLINICLITE_MRN"]

@dataclass
class Redacted:
    text: str
    mapping: dict[str, str] = field(default_factory=dict)

def redact(text: str) -> Redacted:
    results = analyzer.analyze(text=text, entities=ENTITIES, language="en",
                               score_threshold=0.4)
    # Keep the longest match where spans overlap, then replace from the end backwards.
    results.sort(key=lambda r: (r.start, -(r.end - r.start)))
    kept, last_end = [], -1
    for r in results:
        if r.start >= last_end:
            kept.append(r)
            last_end = r.end
    out, mapping, seen, counters = text, {}, {}, {}
    for r in sorted(kept, key=lambda r: r.start, reverse=True):
        value = text[r.start:r.end]
        if value not in seen:
            counters[r.entity_type] = counters.get(r.entity_type, 0) + 1
            seen[value] = f"<{r.entity_type}_{counters[r.entity_type]}>"
            mapping[seen[value]] = value
        out = out[:r.start] + seen[value] + out[r.end:]
    return Redacted(out, mapping)

PLACEHOLDER = re.compile(r"<[A-Z_]+_\d+>")

def reidentify(text: str, mapping: dict[str, str]) -> str:
    return PLACEHOLDER.sub(lambda m: mapping.get(m.group(0), "[unknown]"), text)

def summarise_visit(transcript: str, visit_id: str) -> str:
    red = redact(transcript)
    request_id = str(uuid.uuid4())
    reid_store.put(request_id, red.mapping, ttl_seconds=900)   # never sent to provider
    reply = llm_client.complete(
        system="Summarise this visit for a clinician. Keep placeholders like "
               "<PERSON_1> exactly as written.",
        messages=[{"role": "user", "content": red.text}],
        metadata={"request_id": request_id},                    # no PHI in metadata
        max_output_tokens=800,
    )
    mapping = reid_store.pop(request_id)
    return reidentify(reply.text, mapping)
```

A transcript line like `Asha Rao, MRN CL-00412345, call 555-201-3344` goes out as `<PERSON_1>, MRN <CLINICLITE_MRN_1>, call <PHONE_NUMBER_1>`. The mapping never leaves the cluster.

Lock the network so only the gateway can reach the internet. Standard Kubernetes NetworkPolicy works on pods and IP ranges, not domain names, so pair it with an egress proxy or cloud firewall that allows only the provider's hostname.

```yaml
# FIXED
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ai-service-egress
  namespace: ai
spec:
  podSelector:
    matchLabels:
      app: ai-service
  policyTypes: ["Egress"]
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: llm-gateway
      ports:
        - protocol: TCP
          port: 8080
    - to:
        - namespaceSelector: {}
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
```

See [network segmentation](/cloud/network-segmentation/) and [Kubernetes security](/cloud/kubernetes/) for the wider pattern.

## Limits of de-identification

Redaction is a filter, and filters miss things. NER models miss unusual names, misspellings and names that are also common words ("Hope", "Faith"). Free text carries indirect identifiers: "the only cardiologist in a small town who had twins last March" names someone without a single name in it. Rare diagnoses, job titles and exact dates can combine to identify a person.

So treat de-identification as a way to *reduce* exposure, not as permission to skip the BAA. Keep the contract, the zero-retention settings and the gateway, and add redaction on top. That is [**defense in depth**](/start-here/glossary/#defense-in-depth) for data.

### Safe Harbor vs Expert Determination

HIPAA's Privacy Rule gives two ways for data to count as de-identified, and therefore no longer PHI.

- [**Safe Harbor**](/start-here/glossary/#safe-harbor) means removing 18 listed kinds of identifiers (names, most geographic units smaller than a state, all date elements except year, phone numbers, emails, record numbers and more) and having no actual knowledge that what remains could identify the person. It is a checklist, which makes it predictable, but free-text transcripts make it hard to be sure every item is gone.
- [**Expert Determination**](/start-here/glossary/#expert-determination) means a qualified statistical expert analyses your specific data and use, concludes the risk of re-identification is very small, and documents how. It is more flexible, and is the usual path for complex datasets.

A pseudonymised prompt where *you* hold the mapping is generally not "de-identified data you can share freely" in the HIPAA sense. Its value here is minimisation. Get privacy counsel involved before relying on either method to drop contractual protections.

## Common mistakes

- *Assuming an API key means a BAA.* Signing up for an API does not create a BAA. It is a separate agreement, often only for certain plans or services.
- *Letting every service call the provider.* If the frontend, a notebook and three microservices each hold an API key, one of them will send raw PHI. Put one gateway in front.
- *Logging prompts for debugging.* Prompt logs are PHI stores. Log sizes, IDs and timings; if you must capture content, redact it and restrict who can read it.
- *Sending the re-identification map to the model.* Placing the mapping in the prompt ("PERSON_1 is Asha Rao") undoes the work. It stays server-side.
- *Trusting redaction blindly.* Measure it. Run your redactor on a labelled set of fake transcripts and track recall, the share of real identifiers it caught.
- *Forgetting retrieved context and tool results.* Redacting the user message while pasting unredacted chart notes from RAG into the same prompt leaks just as much.

## Try it yourself

1. Install Presidio (`pip install presidio-analyzer` and `python -m spacy download en_core_web_lg`) and copy the `redact` function above.
2. Write ten fake visit transcripts with invented names, phone numbers, dates and MRNs in the `CL-` format. Include tricky cases: a name that is also a word, a misspelled name, a date written as "the fifth of May".
3. Run `redact` on each and count which identifiers slipped through. Adjust `score_threshold` and add a recognizer for one miss.
4. Run a local model and check whether it keeps placeholders intact in its summary. Try a prompt that does not mention placeholders and compare.
5. On a local kind or minikube cluster with a NetworkPolicy-capable network plugin, apply the policy above and confirm with `kubectl exec ... -- curl` that the ai-service pod cannot reach the internet directly.

## Key terms

- [**De-identification**](/start-here/glossary/#de-identification): removing or replacing identifiers so data no longer points to a person.
- [**Re-identification mapping**](/start-here/glossary/#re-identification-mapping): the server-side table from placeholders back to real values.
- [**Named entity recognition (NER)**](/start-here/glossary/#named-entity-recognition-ner): ML that finds names, places and dates in text.
- [**Egress gateway**](/start-here/glossary/#egress-gateway): the single approved path from your network to an outside service.
- [**Egress control**](/start-here/glossary/#egress-control): rules restricting outbound network traffic.
- [**Zero data retention**](/start-here/glossary/#zero-data-retention): a provider arrangement not to store prompts and outputs.
- [**Business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa): the HIPAA contract with a vendor handling PHI.
- [**Safe Harbor**](/start-here/glossary/#safe-harbor): HIPAA de-identification by removing 18 identifier types.
- [**Expert Determination**](/start-here/glossary/#expert-determination): HIPAA de-identification certified by a qualified expert.
- [**Data minimisation**](/start-here/glossary/#data-minimisation): collect and send only what you need.

## Go deeper

- [HHS: Guidance on de-identification of PHI](https://www.hhs.gov/hipaa/for-professionals/special-topics/de-identification/index.html)
- [HHS: Business associates](https://www.hhs.gov/hipaa/for-professionals/privacy/guidance/business-associates/index.html)
- [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/)
- [Kubernetes: Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [NIST SP 800-188: De-Identifying Government Datasets](https://csrc.nist.gov/pubs/sp/800/188/final)
