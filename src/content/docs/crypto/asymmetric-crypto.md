---
title: Asymmetric crypto, key exchange and signatures
description: Public and private keys explained without math, how two strangers agree on a secret (ECDH/X25519), and how digital signatures with Ed25519 prove who sent a message.
sidebar:
  order: 3
---

Symmetric encryption is fast, but it has a chicken-and-egg problem: both sides need the same secret key, and you cannot safely send that key over the network you are trying to protect. Asymmetric cryptography solves that problem, and gives us digital signatures as a bonus.

## Why it matters

Picture a mailbox with a slot. Anyone walking past can drop a letter through the slot, but only the owner, holding the one key, can open the box and read the letters. Nobody has to meet the owner in advance to send them something private. That is the core idea of [**asymmetric encryption**](/start-here/glossary/#asymmetric-encryption): a [**public key**](/start-here/glossary/#public-key) that you share with the world, and a matching [**private key**](/start-here/glossary/#private-key) that never leaves your hands.

Now flip it around. Imagine a wax seal that only you can make, but that anyone can inspect and recognise as yours. That is a [**digital signature**](/start-here/glossary/#digital-signature): you sign with the private key, and anyone with the public key can check that the signature is genuine and that the document was not altered.

ClinicLite relies on both every day, mostly without anyone writing code for it. Every HTTPS request starts with a key exchange and a certificate signature check (see [TLS and HTTPS](/systems/tls-https/)). The identity provider signs login tokens, and the API verifies them (see [sessions and JWTs](/identity/sessions-tokens-jwt/)). And when ClinicLite sends an e-prescription to a pharmacy, a signature lets the pharmacy prove the order really came from ClinicLite and was not changed on the way.

## How it works

### Key pairs

A key pair is two mathematically linked values. You can derive the public key from the private key easily, but going the other way is computationally infeasible. You publish the public key freely; anyone who learns the private key can impersonate you, so it gets the same care as your most sensitive password.

Asymmetric operations are much slower than symmetric ones, so real systems rarely encrypt bulk data with them directly. Instead they use asymmetric crypto to *agree on* or *deliver* a symmetric key, then switch to fast [**AES-GCM**](/start-here/glossary/#aes-gcm) for the actual data. This hybrid pattern is everywhere: TLS, Signal, SSH and age all work this way.

### Key exchange: the paint-mixing analogy

[**Key exchange**](/start-here/glossary/#key-exchange) lets two parties who have never met agree on a shared secret over a public channel, even if an eavesdropper sees every message. The classic method is Diffie-Hellman; the modern form is [**Elliptic-curve Diffie-Hellman (ECDH)**](/start-here/glossary/#elliptic-curve-diffie-hellman-ecdh), and the most popular curve for it is [**X25519**](/start-here/glossary/#x25519).

The usual analogy uses paint. Mixing paint is easy, but un-mixing it to find the original colours is practically impossible.

```text
      Alice                        public channel                         Bob
  +-------------+                                                  +-------------+
  | common:     |       both agree on a public base colour         | common:     |
  |   yellow    | <----------------------------------------------> |   yellow    |
  +-------------+                                                  +-------------+
  | secret:     |                                                  | secret:     |
  |   red       |                                                  |   blue      |
  +-------------+                                                  +-------------+
  | mix:        |   yellow+red (orange)  -------------------->     |             |
  | yellow+red  |   <--------------------  yellow+blue (green)     | yellow+blue |
  +-------------+                                                  +-------------+
  | add my red  |                                                  | add my blue |
  | to green    |                                                  | to orange   |
  +-------------+                                                  +-------------+
  | = yellow +  |         eavesdropper saw yellow, orange,         | = yellow +  |
  |  red + blue |         green. Cannot un-mix to get red          |  red + blue |
  +-------------+         or blue, so cannot make the final mix.   +-------------+
        |                                                                 |
        +---------------- same shared colour (shared secret) -------------+
```

In X25519, "secret colour" is a private key, "mixed colour" is a public key, and the final mix is a 32-byte shared secret. That raw secret is then fed through a key derivation function (HKDF) to produce a clean symmetric key.

Key exchange alone does not tell you *who* you are talking to. An attacker in the middle could run one exchange with Alice and another with Bob. That is why TLS combines the exchange with a signature from a certificate: the server signs its part of the exchange, proving it holds the private key for the certificate's name.

### Digital signatures

A signature works like this: the signer runs the message and their private key through a signing algorithm and gets a short signature. The verifier runs the message, the signature and the signer's public key through the verify algorithm and gets "valid" or "invalid." Change one byte of the message and verification fails.

Signatures give you [**integrity**](/start-here/glossary/#integrity) (the message was not changed) and [**authenticity**](/start-here/glossary/#authenticity) (it came from the private key holder). Because only the signer holds the private key, they also support [**non-repudiation**](/start-here/glossary/#non-repudiation): the signer cannot easily claim they never signed it. An [**HMAC**](/start-here/glossary/#hmac) cannot do that, because both sides share the same key and either could have produced it.

The modern default for signatures is [**Ed25519**](/start-here/glossary/#ed25519): small keys (32 bytes), small signatures (64 bytes), fast, and designed to be hard to misuse. RSA-PSS and ECDSA P-256 are also fine when a standard requires them (many enterprise and FHIR ecosystems expect RS256 or ES256 in JWTs).

## A worked example

ClinicLite sends signed e-prescription payloads to a partner pharmacy service. The pharmacy must verify that each payload came from ClinicLite.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import base64
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def receive_prescription(body: bytes) -> dict:
    msg = json.loads(body)
    # The sender tells us which public key to verify with. So can an attacker.
    public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(msg["public_key"]))
    signature = base64.b64decode(msg["signature"])
    payload = msg["payload"]
    # Re-serialising JSON may not reproduce the exact bytes that were signed.
    public_key.verify(signature, json.dumps(payload).encode())
    return payload
```

The fatal flaw: the verifier trusts a public key supplied *inside the message*. An attacker generates their own key pair, signs a forged prescription, and includes their own public key. The signature is perfectly valid, just for the wrong signer. A secondary problem is that verification runs over re-serialised JSON, which can differ from what was signed (key order, whitespace), causing random failures that tempt developers to "just skip verification."

Here is the fixed version, with signing on the ClinicLite side and verification on the pharmacy side. The public key is distributed out of band (configuration, not the message), and signatures cover the exact bytes sent.

```python
# FIXED
import base64
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# --- ClinicLite side (holds the private key, loaded from a secrets manager) ---
def load_signing_key() -> Ed25519PrivateKey:
    pem = os.environ["CLINICLITE_RX_SIGNING_KEY_PEM"].encode()
    return serialization.load_pem_private_key(pem, password=None)

def sign_prescription(payload: dict, key: Ed25519PrivateKey) -> dict:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    return {
        "body": base64.b64encode(body).decode(),         # exact signed bytes
        "signature": base64.b64encode(key.sign(body)).decode(),
        "key_id": "cliniclite-rx-2026-01",               # lets you rotate keys
    }

# --- Pharmacy side (holds only public keys, pinned in config) ---
TRUSTED_KEYS: dict[str, Ed25519PublicKey] = {
    "cliniclite-rx-2026-01": Ed25519PublicKey.from_public_bytes(
        bytes.fromhex(os.environ["CLINICLITE_RX_PUBKEY_2026_01_HEX"])
    ),
}

def receive_prescription(envelope: dict) -> dict:
    public_key = TRUSTED_KEYS.get(envelope.get("key_id", ""))
    if public_key is None:
        raise PermissionError("unknown signing key")
    body = base64.b64decode(envelope["body"])
    try:
        public_key.verify(base64.b64decode(envelope["signature"]), body)
    except InvalidSignature:
        raise PermissionError("bad signature")
    return json.loads(body)  # parse only after verification succeeds
```

The `key_id` lets ClinicLite publish a new key and keep the old one trusted during a changeover. Note that `key_id` only *selects* from the pinned list; it can never introduce a new key. A real deployment would also include an issued-at time and a unique prescription ID in the payload, and reject duplicates, to block a [**replay attack**](/start-here/glossary/#replay-attack) (see [webhooks and replay protection](/api/webhooks-idempotency/)).

### Bonus: X25519 key exchange in a few lines

You rarely need this directly (TLS does it for you), but seeing it makes the paint analogy concrete:

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

alice_private = X25519PrivateKey.generate()   # Alice's secret colour
bob_private = X25519PrivateKey.generate()     # Bob's secret colour

# Each side sends only its public key (the mixed colour).
alice_shared = alice_private.exchange(bob_private.public_key())
bob_shared = bob_private.exchange(alice_private.public_key())
assert alice_shared == bob_shared             # same final colour

def derive(shared: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"cliniclite demo v1"
    ).derive(shared)

assert derive(alice_shared) == derive(bob_shared)  # a 32-byte AES-256 key
```

## Common mistakes

- *Trusting a key that came with the message.* A signature only proves something if you already trust the public key. Pin keys in configuration or fetch them from a trusted, authenticated source (like an identity provider's JWKS URL over HTTPS).
- *Parsing before verifying.* Acting on a payload before checking its signature means your parser and business logic process attacker-controlled data. Verify first, then parse.
- *Using unauthenticated key exchange.* Plain Diffie-Hellman without signatures or certificates is open to a man-in-the-middle. Use TLS, or a vetted protocol, rather than wiring up exchange yourself.
- *Using raw shared secrets as keys.* Always run the ECDH output through HKDF with a context-specific `info` string before using it as an encryption key.
- *Encrypting large data directly with RSA.* RSA can only encrypt small inputs, and textbook RSA without proper padding (OAEP) is insecure. Use hybrid encryption instead.
- *Storing private keys next to the code.* Treat signing keys like the most sensitive [**secret**](/start-here/glossary/#secret) you have. Ideally keep them in a [**key management service (KMS)**](/start-here/glossary/#key-management-service-kms) that signs for you without ever exporting the key.

## Try it yourself

On your own machine with `pip install cryptography`:

1. Run the X25519 snippet above and print both shared secrets in hex to see they match.
2. Generate an Ed25519 key pair with `Ed25519PrivateKey.generate()`, sign `b"take 10mg daily"`, then try verifying `b"take 100mg daily"`. Observe `InvalidSignature`.
3. Recreate the vulnerable receiver locally, then write an "attacker" script that generates its own key pair and forges a prescription the vulnerable receiver accepts. Switch to the fixed receiver and confirm the forgery is rejected.
4. Export a public key with `public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw).hex()` and notice it is just 32 bytes: safe to put in a config file or a README.

## Key terms

- [**Asymmetric encryption**](/start-here/glossary/#asymmetric-encryption): cryptography using a public/private key pair instead of one shared key.
- [**Public key**](/start-here/glossary/#public-key): the half of a key pair you can share with anyone.
- [**Private key**](/start-here/glossary/#private-key): the half you never share; whoever holds it can sign or decrypt as you.
- [**Key exchange**](/start-here/glossary/#key-exchange): a method for two parties to agree on a shared secret over a public channel.
- [**Elliptic-curve Diffie-Hellman (ECDH)**](/start-here/glossary/#elliptic-curve-diffie-hellman-ecdh): the modern, efficient form of Diffie-Hellman key exchange.
- [**X25519**](/start-here/glossary/#x25519): a widely used, safe-by-design ECDH function.
- [**Digital signature**](/start-here/glossary/#digital-signature): proof, checkable with a public key, that a message came from the private key holder unchanged.
- [**Ed25519**](/start-here/glossary/#ed25519): a modern, fast, misuse-resistant signature scheme.
- [**Non-repudiation**](/start-here/glossary/#non-repudiation): the signer cannot plausibly deny having signed.

## Go deeper

- [RFC 7748: Elliptic curves for security (X25519)](https://datatracker.ietf.org/doc/html/rfc7748)
- [RFC 8032: Edwards-curve digital signature algorithm (Ed25519)](https://datatracker.ietf.org/doc/html/rfc8032)
- [RFC 5869: HKDF](https://datatracker.ietf.org/doc/html/rfc5869)
- [NIST FIPS 186-5: Digital Signature Standard](https://csrc.nist.gov/pubs/fips/186-5/final)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [CWE-347: Improper verification of cryptographic signature](https://cwe.mitre.org/data/definitions/347.html)
