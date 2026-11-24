---
title: Common crypto mistakes, and "don't roll your own"
description: A checklist of the cryptography mistakes that show up again and again in real code (hardcoded keys, MD5, ECB, nonce reuse, == on MACs, JWT alg none, homemade protocols) and how to fix each.
sidebar:
  order: 7
---

Cryptography rarely fails because someone broke AES. It fails because of how it was wired up: a key in the repository, a comparison that leaks timing, a JWT library told to trust the token's own opinion of itself. This page collects the mistakes that keep appearing in code reviews, explains why each one hurts, and shows the fix.

:::caution[Only test what you own]
This page shows how forged tokens and timing attacks work. Try them only on systems you own or have written permission to test. Testing someone else's system without permission is illegal in most countries.
:::

## Why it matters

Picture a bank vault door, two tonnes of hardened steel, installed in a wall made of plasterboard. Nobody attacks the door. Cryptographic algorithms are the vault door: decades of public analysis have made AES, SHA-256 and Ed25519 extremely hard to break. Everything around them (key storage, mode choice, comparisons, protocol design) is the wall, and that is where attackers go.

"Don't roll your own crypto" is the security community's shorthand for this. It does not just mean "don't invent a cipher." It means: do not design your own encryption format, token scheme, signature protocol or password hashing loop when a well-reviewed library or standard already does it. Subtle flaws in homemade designs are invisible to the author and to normal tests, because the code *works*: it encrypts, it decrypts, the tests pass. It just is not secure.

For ClinicLite, the stakes are [**PHI**](/start-here/glossary/#phi). A crypto mistake does not usually crash anything. It sits silently until someone finds it, and then every record it was supposed to protect is exposed.

## How it works

### The layers where mistakes happen

```text
  +----------------------------------------------------------+
  | Protocol / design  token formats, handshakes, signing    |  <- homemade bugs
  +----------------------------------------------------------+
  | Usage              modes, nonces, comparisons, checks    |  <- library misuse
  +----------------------------------------------------------+
  | Key management     generation, storage, rotation, access |  <- most real breaches
  +----------------------------------------------------------+
  | Primitives         AES, SHA-256, Ed25519, X25519, Argon2 |  <- rarely the problem
  +----------------------------------------------------------+
```

The safest strategy is to work as high up as possible. Use TLS instead of designing a secure channel. Use your identity provider's tokens instead of minting your own. Use high-level APIs like `AESGCM` or libsodium's `crypto_secretbox` instead of assembling a cipher, a mode and a MAC yourself. Each layer you do not build is a layer you cannot get wrong.

### The checklist

1. *Hardcoded or committed keys.* A key in source code is in every clone, fork, CI log and backup, forever, even after you delete the line, because Git history keeps it. Generate keys with a CSPRNG, keep them in a [**key management service (KMS)**](/start-here/glossary/#key-management-service-kms) or secrets manager, and run secret scanning in CI. See [key management](/crypto/key-management/) and [secrets management](/sdlc/secrets-management/).

2. *MD5 and SHA-1 for security.* Both have practical [**collision**](/start-here/glossary/#collision) attacks, so they cannot guarantee [**integrity**](/start-here/glossary/#integrity) against a deliberate attacker. Use SHA-256 or better for fingerprints, HMAC-SHA-256 for keyed integrity, and a password hash (Argon2id, bcrypt) for passwords.

3. *ECB mode.* [**ECB mode**](/start-here/glossary/#ecb-mode) encrypts identical blocks identically, leaking patterns, and has no tamper detection. Use an authenticated mode such as [**AES-GCM**](/start-here/glossary/#aes-gcm). See [symmetric encryption](/crypto/symmetric-encryption/).

4. *Nonce reuse.* Reusing a [**nonce**](/start-here/glossary/#nonce) with the same key in AES-GCM leaks the XOR of plaintexts and lets attackers forge messages. Generate 12 random bytes per message, and rotate keys long before 2^32 messages.

5. *Comparing MACs, tokens or signatures with `==`.* A normal equality check stops at the first differing byte, so it returns slightly faster when the first byte is wrong than when the first ten are right. That difference enables a [**timing attack**](/start-here/glossary/#timing-attack): measure enough responses and you can recover a valid [**HMAC**](/start-here/glossary/#hmac) one byte at a time. Use a [**constant-time comparison**](/start-here/glossary/#constant-time-comparison) such as Python's `hmac.compare_digest` or Node's `crypto.timingSafeEqual`.

6. *JWT `alg: none` and algorithm confusion.* A [**JWT**](/start-here/glossary/#jwt) header says which algorithm signed it, and that header is attacker-controlled. Libraries that trust it can be tricked into accepting `"alg": "none"` (no signature at all), or into verifying an RS256 token as HS256 using the *public* key as an HMAC secret. Always pin the allowed algorithms on the server and check `aud`, `iss` and `exp`. See [sessions, tokens and JWTs](/identity/sessions-tokens-jwt/).

7. *Rolling your own protocol.* Examples: "encrypt the user ID with AES and use it as a session token," "sign the JSON after removing the signature field," "concatenate fields and hash them." These designs tend to miss replay protection, canonicalisation, key separation or [**authenticity**](/start-here/glossary/#authenticity). Use standards (TLS, JWT/JWS via a maintained library, OAuth 2.0, the AWS Encryption SDK, Tink, libsodium).

8. *Weak randomness.* `random` or `Math.random()` for tokens, keys or nonces makes them predictable. Use `secrets` or `crypto.randomBytes`. See [randomness and tokens](/crypto/randomness-tokens/).

9. *Fast hashes for passwords.* SHA-256 lets attackers try billions of guesses per second. Use Argon2id or bcrypt; see [password storage](/crypto/password-storage/).

10. *Ignoring verification failures.* Catching `InvalidTag` or `InvalidSignature` and carrying on, or logging the error while still using the data, defeats the check. Fail closed.

## A worked example

ClinicLite receives webhooks from a video-visit provider, signed with HMAC-SHA-256, and verifies JWTs from its identity provider. Here are both, done wrong.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import hashlib
import hmac

import jwt  # PyJWT
from fastapi import FastAPI, HTTPException, Request

app = FastAPI()
WEBHOOK_SECRET = b"whsec_cliniclite_2026"  # hardcoded secret

@app.post("/webhooks/video")
async def video_webhook(request: Request):
    body = await request.body()
    expected = hmac.new(WEBHOOK_SECRET, body, hashlib.md5).hexdigest()  # MD5
    if request.headers.get("X-Signature") != expected:  # timing-unsafe ==
        raise HTTPException(401)
    return {"ok": True}

def current_user(token: str) -> dict:
    # Decodes WITHOUT verifying the signature: any forged token is accepted.
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims
```

Four problems in a few lines: a secret in source control, MD5 inside the HMAC (HMAC-MD5 is not instantly broken, but there is no reason to use it, and many audits will fail you for it), a timing-unsafe comparison, and JWT "verification" that verifies nothing. An attacker can craft `{"sub": "any-clinician", "role": "admin"}`, base64url-encode it with `"alg": "none"`, and walk in.

Here is the fixed version.

```python
# FIXED
import hashlib
import hmac
import os
import time

import jwt  # PyJWT >= 2.x
from fastapi import FastAPI, HTTPException, Request

app = FastAPI()
WEBHOOK_SECRET = os.environ["VIDEO_WEBHOOK_SECRET"].encode()  # from a secrets manager
TOLERANCE_SECONDS = 300

@app.post("/webhooks/video")
async def video_webhook(request: Request):
    body = await request.body()
    timestamp = request.headers.get("X-Timestamp", "")
    signature = request.headers.get("X-Signature", "")
    if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > TOLERANCE_SECONDS:
        raise HTTPException(401)  # stale or missing timestamp: possible replay
    signed = timestamp.encode() + b"." + body
    expected = hmac.new(WEBHOOK_SECRET, signed, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):  # constant-time
        raise HTTPException(401)
    return {"ok": True}

ISSUER = "https://auth.cliniclite.example/"
AUDIENCE = "cliniclite-api"
jwks = jwt.PyJWKClient(f"{ISSUER}.well-known/jwks.json")  # cached key fetcher

def current_user(token: str) -> dict:
    signing_key = jwks.get_signing_key_from_jwt(token)  # picks key by "kid"
    try:
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],  # pinned: "none" and HS256 are rejected
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(401, "invalid token")
```

What changed: the secret is loaded from the environment (populated from a secrets manager), the HMAC uses SHA-256 and covers a timestamp to limit replays, the comparison is constant-time, and the JWT is verified against keys from the issuer's JWKS endpoint with a pinned algorithm list, audience, issuer and required claims. The exact header names and signing format for a real webhook provider come from that provider's documentation; follow it exactly rather than inventing your own. In practice you would also record webhook event IDs to reject duplicates (see [webhooks and idempotency](/api/webhooks-idempotency/)).

## Common mistakes

The checklist above is the main list. A few more that often slip past review:

- *Reusing one key for several purposes.* Using the same key to encrypt data and to sign tokens creates surprising cross-protocol attacks. Derive separate keys per purpose (HKDF with distinct `info` strings) or keep separate keys.
- *Truncating or decoding before comparing.* Comparing only the first 8 characters of a MAC, or comparing after case-folding hex, weakens the check. Compare the full value in one canonical encoding.
- *Logging secrets during debugging.* A `print(token)` or a logged request header puts credentials into a log pipeline with much weaker access control. See [logging without leaking](/data/logging-without-leaking/).
- *Pinning old library versions.* Crypto libraries fix misuse-prone defaults and vulnerabilities over time. Keep `cryptography`, `PyJWT`, `argon2-cffi` and friends current with dependency scanning.
- *Assuming encoding or obfuscation is encryption.* Base64, XOR with a fixed string, or "scrambling" is not protection. See [encoding vs hashing vs encryption](/crypto/encoding-hashing-encryption/).

## Try it yourself

All on your own machine:

1. Write a tiny FastAPI app with the vulnerable `current_user` function. Build an `alg: none` token yourself in Python by base64url-encoding a header and payload and joining them with dots and an empty signature. Confirm the vulnerable function accepts it and the fixed one rejects it (generate a local RSA key pair to test the fixed path, passing the public key directly instead of using the JWKS client).
2. Time `a == b` vs `hmac.compare_digest(a, b)` in a loop of a million iterations, with `b` differing from `a` in the first byte vs the last byte. With `==` you may see a small difference; with `compare_digest` there should be none to speak of.
3. Run `grep -rnE "md5|sha1|ECB|random\.|verify_signature|==.*(sig|mac|token)" .` over a project you own and review each hit.
4. Try the JWT labs in PortSwigger Web Security Academy, which let you practise `alg: none` and algorithm confusion attacks against deliberately vulnerable targets.

## Key terms

- [**Collision**](/start-here/glossary/#collision): two different inputs with the same hash.
- [**ECB mode**](/start-here/glossary/#ecb-mode): a block cipher mode that leaks patterns; never use it.
- [**AES-GCM**](/start-here/glossary/#aes-gcm): the default authenticated encryption mode.
- [**Nonce**](/start-here/glossary/#nonce): a per-message value that must never repeat under one key.
- [**HMAC**](/start-here/glossary/#hmac): a keyed hash proving integrity and origin.
- [**Timing attack**](/start-here/glossary/#timing-attack): recovering secrets by measuring how long operations take.
- [**Constant-time comparison**](/start-here/glossary/#constant-time-comparison): a comparison whose duration does not depend on where inputs differ.
- [**JWT**](/start-here/glossary/#jwt): a signed token format whose header and claims must be verified by the server.
- [**Key management service (KMS)**](/start-here/glossary/#key-management-service-kms): where keys should live instead of source code.

## Go deeper

- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html)
- [OWASP Top 10 (2021) A02: Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
- [PortSwigger Web Security Academy: JWT attacks](https://portswigger.net/web-security/jwt)
- [RFC 8725: JSON Web Token best current practices](https://datatracker.ietf.org/doc/html/rfc8725)
- [CWE-208: Observable timing discrepancy](https://cwe.mitre.org/data/definitions/208.html)
- [CWE-321: Use of hard-coded cryptographic key](https://cwe.mitre.org/data/definitions/321.html)
