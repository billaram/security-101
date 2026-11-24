---
title: "TLS and HTTPS: what the padlock promises"
description: How TLS protects traffic, how certificates and the chain of trust work, what the browser padlock does and does not guarantee, and how to inspect it all with openssl.
sidebar:
  order: 4
---

HTTPS is HTTP sent inside a TLS tunnel. This page explains what that tunnel protects, how your browser decides to trust a server, and the limits of the padlock icon.

## Why it matters

Imagine a patient phones ClinicLite to get lab results. Two things have to be true for that call to be safe. Nobody on the line can listen in or change the words, *and* the person who picked up really is ClinicLite and not someone who rerouted the number.

[**TLS**](/start-here/glossary/#tls) (Transport Layer Security) gives you both, for network connections. It encrypts the conversation so eavesdroppers on café Wi-Fi or a compromised router see only noise, and it uses certificates so the browser can check it is talking to the real `app.cliniclite.example`. Without TLS, every cookie, password and lab result crosses the network as readable text (see the packet diagram in [networking basics](/systems/networking-basics/)).

But the padlock is often misunderstood. It says "this connection is private and goes to the site named in the address bar". It does not say "this site is honest", "this site is secure", or "your data is safe once it arrives".

## How it works

### Three promises

TLS provides three properties for data in motion:

- [**Confidentiality**](/start-here/glossary/#confidentiality): outsiders cannot read the traffic.
- [**Integrity**](/start-here/glossary/#integrity): outsiders cannot change it without being detected.
- [**Authenticity**](/start-here/glossary/#authenticity): the client knows which server it reached (and optionally, with mutual TLS, the server knows which client).

It does this by combining the building blocks from the crypto level: [asymmetric crypto](/crypto/asymmetric-crypto/) to agree on keys and prove identity, and [symmetric encryption](/crypto/symmetric-encryption/) to protect the bulk data.

### The TLS 1.3 handshake

TLS 1.3 (RFC 8446, 2018) is the current version; TLS 1.2 is still common and acceptable when configured well. Older versions are deprecated. A simplified TLS 1.3 handshake:

```text
  Browser                                                   app.cliniclite.example
     |                                                                |
     |  ClientHello: TLS versions, cipher suites, key share,          |
     |               SNI = "app.cliniclite.example"                   |
     | -------------------------------------------------------------> |
     |                                                                |
     |  ServerHello: chosen cipher, its key share                     |
     |  --- both sides now derive the same secret keys ---            |
     |  {Certificate chain}            (encrypted from here on)       |
     |  {CertificateVerify: signature proving it holds the key}       |
     |  {Finished}                                                    |
     | <------------------------------------------------------------- |
     |                                                                |
     |  browser checks: chain valid? name matches? not expired?       |
     |  {Finished}                                                    |
     | -------------------------------------------------------------> |
     |                                                                |
     |  {HTTP request/response, encrypted with the session keys}      |
     | <============================================================> |
```

The *key share* step is a Diffie-Hellman exchange: each side sends a public value, and both compute the same secret without ever sending it. Fresh keys are made for every connection, which gives *forward secrecy*: stealing the server's long-term private key later does not decrypt old recorded traffic.

Note that *SNI*, the hostname, is usually still visible to observers, as are IP addresses and traffic sizes. TLS hides content, not the fact that you connected.

### Certificates

A [**certificate**](/start-here/glossary/#certificate) is a signed statement: "the public key K belongs to `app.cliniclite.example`, valid from date A to date B". The server sends it, then proves it holds the matching private key by signing part of the handshake. The certificate's names live in the *Subject Alternative Name* field; browsers ignore the old Common Name.

Who signs the certificate? A [**certificate authority (CA)**](/start-here/glossary/#certificate-authority-ca): an organization browsers and operating systems have agreed to trust, such as Let's Encrypt. Before issuing, the CA checks you control the domain, typically by asking you to place a file on the site or a DNS record.

### Chain of trust

Root CAs keep their keys offline, so they sign *intermediate* CAs, which sign your certificate. The browser follows the signatures upward until it reaches a root it already trusts. This is the [**chain of trust**](/start-here/glossary/#chain-of-trust).

```text
  +------------------------------+
  | Root CA                      |  pre-installed in OS / browser trust store
  | signs ->                     |
  +--------------+---------------+
                 |
  +--------------v---------------+
  | Intermediate CA              |  sent by your server
  | signs ->                     |
  +--------------+---------------+
                 |
  +--------------v---------------+
  | Leaf: app.cliniclite.example |  sent by your server
  | public key + SAN + dates     |
  +------------------------------+
```

If any link is missing, expired, or for the wrong name, the browser shows a full-page warning. A common bug is a server that sends only the leaf, not the intermediate: some clients fill the gap from cache, others fail.

### What the padlock does not promise

- It does not mean the site is legitimate. A phishing site at `cliniclite-login.example` can get a valid certificate in minutes.
- It does not protect data once it reaches the server: logs, databases and backups need their own protection ([encryption at rest](/data/encryption-at-rest-in-transit/)).
- It does not protect against code running in the page, such as XSS.
- It does not cover hops behind your load balancer unless you add TLS there too.

### HSTS

If a user types `cliniclite.example`, the browser first tries plain `http://`. An attacker on the network can intercept that first request and keep the user on HTTP forever (*SSL stripping*). [**HSTS**](/start-here/glossary/#hsts) (HTTP Strict Transport Security, RFC 6797) fixes this: the server sends `Strict-Transport-Security: max-age=31536000; includeSubDomains`, and the browser refuses plain HTTP to that domain for the next year. Adding `preload` and submitting to the browser preload list protects even the very first visit.

## A worked example

ClinicLite's FastAPI service calls the FHIR server over HTTPS inside the cluster. During development, someone hit a certificate error and "fixed" it.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import httpx

client = httpx.Client(base_url="https://fhir.internal.cliniclite.example", verify=False)

def get_patient(patient_id: str) -> dict:
    return client.get(f"/fhir/Patient/{patient_id}").json()
```

`verify=False` keeps the encryption but throws away authenticity. Anyone who can intercept traffic, for example a compromised pod spoofing DNS, can present any certificate and read or alter PHI in both directions. Encryption to an unknown party is not security.

```python
# FIXED
import httpx

# Trust the cluster's internal CA explicitly instead of disabling checks
client = httpx.Client(
    base_url="https://fhir.internal.cliniclite.example",
    verify="/etc/cliniclite/ca/internal-ca.pem",
    timeout=10.0,
)

def get_patient(patient_id: str) -> dict:
    resp = client.get(f"/fhir/Patient/{patient_id}")
    resp.raise_for_status()
    return resp.json()
```

On the public edge, the Next.js app sends HSTS from `next.config.js`:

```ts
// FIXED
// next.config.js
module.exports = {
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
        ],
      },
    ];
  },
};
```

Start with a short `max-age` (say 300 seconds) while testing, because a mistake locks users out of HTTP subdomains for the whole duration.

## Common mistakes

- *Disabling verification.* `verify=False`, `curl -k`, `NODE_TLS_REJECT_UNAUTHORIZED=0` and `InsecureSkipVerify` turn TLS into encryption with a stranger. Fix the trust store instead.
- *Letting certificates expire.* Expiry outages are common and avoidable. Automate renewal with ACME (Let's Encrypt, cert-manager in Kubernetes) and alert well before the date.
- *Serving an incomplete chain.* Send the intermediate certificate along with the leaf.
- *Plain HTTP behind the load balancer.* If TLS ends at the edge, traffic inside the network is readable to anyone on a compromised node. For PHI, encrypt internal hops too.
- *Allowing old protocol versions.* TLS 1.0 and 1.1 are deprecated (RFC 8996, 2021). Allow TLS 1.2 and 1.3 only.
- *Treating the padlock as a trust badge.* Teach users and staff that HTTPS says nothing about whether the site is the one they meant.

## Try it yourself

Use a local server or a domain you control.

1. Create a local CA and a server certificate with the open-source `mkcert` tool (`mkcert -install && mkcert localhost`), then serve over TLS:
   ```sh
   uvicorn main:app --port 8443 --ssl-keyfile localhost-key.pem --ssl-certfile localhost.pem
   ```
2. Inspect the handshake and chain with `openssl`:
   ```sh
   openssl s_client -connect localhost:8443 -servername localhost -showcerts </dev/null
   ```
   Find the `Protocol`, `Cipher`, the certificate chain (`s:` subject and `i:` issuer for each), and `Verify return code`.
3. Decode the leaf: `openssl x509 -in localhost.pem -noout -subject -issuer -dates -ext subjectAltName`.
4. Watch verification fail: `curl https://127.0.0.1:8443/` (name mismatch) versus `curl https://localhost:8443/`.
5. Against your own production domain, run `curl -sI https://app.yourdomain.example | grep -i strict` to confirm HSTS.

## Key terms

- [**TLS**](/start-here/glossary/#tls): the protocol that encrypts and authenticates network connections.
- [**Certificate**](/start-here/glossary/#certificate): a CA-signed statement binding a public key to a domain name.
- [**Certificate authority (CA)**](/start-here/glossary/#certificate-authority-ca): an organization trusted to sign certificates.
- [**Chain of trust**](/start-here/glossary/#chain-of-trust): signatures linking a site's certificate back to a trusted root.
- [**Forward secrecy**](/start-here/glossary/#forward-secrecy): per-connection keys so a later key theft cannot decrypt old traffic.
- [**HSTS**](/start-here/glossary/#hsts): a header telling browsers to use only HTTPS for a domain.
- [**Confidentiality**](/start-here/glossary/#confidentiality): only intended parties can read the data.
- [**Integrity**](/start-here/glossary/#integrity): data cannot be changed without detection.
- [**Authenticity**](/start-here/glossary/#authenticity): you can confirm who you are talking to.
- [**Encryption in transit**](/start-here/glossary/#encryption-in-transit): protecting data as it crosses a network.

## Go deeper

- [RFC 8446: TLS 1.3](https://datatracker.ietf.org/doc/html/rfc8446)
- [RFC 6797: HTTP Strict Transport Security](https://datatracker.ietf.org/doc/html/rfc6797)
- [OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security)
- [NIST SP 800-52 Rev. 2: TLS guidelines](https://csrc.nist.gov/pubs/sp/800/52/r2/final)
