---
title: Encoding vs hashing vs encryption
description: The three ways to transform data, what each one protects (and does not), and how to pick the right one in a FastAPI app.
sidebar:
  order: 1
---

Encoding, hashing and encryption all turn readable data into something that looks like gibberish, which is why people mix them up. They solve three completely different problems, and picking the wrong one is one of the most common security mistakes in real codebases.

## Why it matters

Imagine three ways of handling a patient's lab result on paper. You could translate it into Morse code: it looks unreadable, but anyone with a Morse chart can read it back. You could run it through a paper shredder and keep a photo of the confetti pattern: you can never rebuild the page, but if someone hands you a page later you can shred it the same way and check whether the pattern matches. Or you could lock it in a safe: it is unreadable to everyone except the person who holds the key.

Those are encoding, hashing and encryption. In ClinicLite, the telehealth app we use as a running example on this site, all three show up. Images in API responses are Base64-encoded. Passwords and file checksums are hashed. Lab results and visit notes in the database are encrypted. The classic bug is treating the Morse code as if it were the safe: "the API key is stored in Base64, so it's protected." It is not. Anyone can decode it in one line.

Getting this right supports the [**CIA triad**](/start-here/glossary/#cia-triad): encryption protects [**confidentiality**](/start-here/glossary/#confidentiality) (who can read), and hashing (with a key, as we'll see) protects [**integrity**](/start-here/glossary/#integrity) (whether data was changed).

## How it works

### Encoding: changing the format, not hiding anything

[**Encoding**](/start-here/glossary/#encoding) converts data from one representation to another so that a system can carry it safely. There is no secret involved. The rules are public and the transformation is fully reversible by anyone.

Common examples: [**Base64**](/start-here/glossary/#base64) (turns raw bytes into letters, digits, `+` and `/` so binary data fits in JSON or an email), URL encoding (`%20` for a space), hex, and UTF-8 (turns characters into bytes). JWTs use base64url for their header and payload, which is why you can paste any JWT into a decoder and read it.

Use encoding when you need *compatibility*. Never use it when you need *secrecy*.

### Hashing: a one-way fingerprint

A [**hash function**](/start-here/glossary/#hash-function) takes input of any size and produces a fixed-size output called a digest. SHA-256 always produces 32 bytes, whether you feed it one letter or a 4 GB video. A good cryptographic hash has three properties:

- *One-way:* given a digest, you cannot work out the input (except by guessing inputs and checking).
- *Deterministic:* the same input always gives the same digest.
- *Collision-resistant:* it is infeasible to find two different inputs with the same digest. A pair like that is called a [**collision**](/start-here/glossary/#collision), and MD5 and SHA-1 are broken precisely because researchers can now manufacture them.

Hashing is for checking, not for hiding and recovering. You hash a downloaded file to check it was not corrupted. You hash a password (with a special slow hash; see [password storage](/crypto/password-storage/)) so that you can check a login without storing the password itself.

A plain hash has no secret, so anyone can compute it. If you want to prove that *you* produced a fingerprint, you mix in a secret key. That construction is an [**HMAC**](/start-here/glossary/#hmac) (hash-based message authentication code), and it is how webhooks prove they came from the real sender.

### Encryption: a lock and key

[**Encryption**](/start-here/glossary/#encryption) transforms readable [**plaintext**](/start-here/glossary/#plaintext) into unreadable [**ciphertext**](/start-here/glossary/#ciphertext) using a [**key**](/start-here/glossary/#key), and only someone with the right key can turn it back. The algorithm itself is public (AES is a published standard); all of the secrecy lives in the key.

There are two families. In [**symmetric encryption**](/start-here/glossary/#symmetric-encryption) the same key locks and unlocks, like a house key. In [**asymmetric encryption**](/start-here/glossary/#asymmetric-encryption) there is a public key that anyone can use to lock and a private key that only the owner can use to unlock, like a mailbox slot. The next two pages cover [symmetric encryption](/crypto/symmetric-encryption/) and [asymmetric crypto](/crypto/asymmetric-crypto/) in detail.

### Side by side

```text
                 Needs a secret?   Reversible?          Use it for
  +------------+----------------+--------------------+--------------------------------+
  | Encoding   | No             | Yes, by anyone     | Fitting bytes into text/URLs   |
  | Hashing    | No (HMAC: yes) | No                 | Fingerprints, integrity checks |
  | Encryption | Yes (a key)    | Yes, with the key  | Keeping data confidential      |
  +------------+----------------+--------------------+--------------------------------+

  "hello" --Base64-->  aGVsbG8=            (anyone can reverse)
  "hello" --SHA-256--> 2cf24dba5fb0a30e... (nobody can reverse; anyone can recompute)
  "hello" --AES-GCM--> 9f1c...+tag         (only the key holder can reverse)
```

A quick test you can apply to any design: *"If an attacker gets this value, what do they need to recover the original?"* For encoding the answer is "nothing." For a hash, "a good guess." For encryption, "the key." If the honest answer is "nothing," you have not protected anything.

## A worked example

ClinicLite's FastAPI backend stores a third-party pharmacy API key so it can send prescriptions. A developer wants it "not in plaintext" in the database.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import base64
import hashlib

def store_pharmacy_key(db, clinic_id: str, api_key: str) -> None:
    # "Obfuscated" so it isn't plaintext in the DB. Anyone can decode this.
    encoded = base64.b64encode(api_key.encode()).decode()
    db.execute(
        "UPDATE clinics SET pharmacy_key = %s WHERE id = %s", (encoded, clinic_id)
    )

def file_checksum(data: bytes) -> str:
    # MD5 is broken: attackers can craft two different files with the same digest.
    return hashlib.md5(data).hexdigest()
```

Two problems. The Base64 "protection" is reversed by `base64.b64decode` in one line, so a database dump or a [**SQL injection**](/start-here/glossary/#sql-injection) bug leaks every clinic's pharmacy key. And MD5 is not collision-resistant, so it cannot be trusted to detect deliberate tampering.

Here is the fixed version. The key is encrypted with AES-GCM (an [**authenticated encryption**](/start-here/glossary/#authenticated-encryption) mode, explained on the next page), the encryption key comes from outside the database, and checksums use SHA-256. Where we need to prove *who* produced a fingerprint, we use an HMAC.

```python
# FIXED
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# 32-byte key loaded from a secrets manager or KMS at startup, never from the DB.
FIELD_KEY = bytes.fromhex(os.environ["CLINICLITE_FIELD_KEY_HEX"])
aesgcm = AESGCM(FIELD_KEY)

def store_pharmacy_key(db, clinic_id: str, api_key: str) -> None:
    nonce = os.urandom(12)  # fresh 96-bit nonce for every encryption
    aad = f"clinic:{clinic_id}:pharmacy_key".encode()  # binds ciphertext to this row
    ciphertext = aesgcm.encrypt(nonce, api_key.encode(), aad)
    db.execute(
        "UPDATE clinics SET pharmacy_key = %s WHERE id = %s",
        (nonce + ciphertext, clinic_id),
    )

def load_pharmacy_key(blob: bytes, clinic_id: str) -> str:
    nonce, ciphertext = blob[:12], blob[12:]
    aad = f"clinic:{clinic_id}:pharmacy_key".encode()
    return aesgcm.decrypt(nonce, ciphertext, aad).decode()  # raises InvalidTag if altered

def file_checksum(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def sign_export(data: bytes, export_key: bytes) -> str:
    # Only someone holding export_key can produce this value.
    return hmac.new(export_key, data, hashlib.sha256).hexdigest()
```

In a production deployment you would get `FIELD_KEY` from a key management service rather than an environment variable; the [key management](/crypto/key-management/) page shows how. Notice that the Base64 encoding did not disappear entirely in real systems: you might still Base64-encode the ciphertext to put it in JSON. That is fine. Encoding is for transport, and it sits *on top of* encryption, not instead of it.

## Common mistakes

- *Treating Base64 as security.* Base64 strings look scrambled, which tricks people (and some auditors). If a value must be secret, encrypt it; then encode the ciphertext if you need text.
- *Encrypting passwords.* If you can decrypt a password, so can an attacker who steals your key. Passwords should be hashed with a slow password hash such as [**Argon2**](/start-here/glossary/#argon2), not encrypted. See [password storage](/crypto/password-storage/).
- *Using a fast hash for passwords.* SHA-256 is designed to be fast, which is exactly wrong for passwords: an attacker with a GPU can try billions of guesses per second.
- *Using a plain hash to prove authenticity.* Anyone can compute `sha256(body)`. If a webhook only includes a plain hash, an attacker can alter the body and recompute it. Use an HMAC with a shared secret.
- *Using MD5 or SHA-1 for anything security-related.* Both have practical collision attacks. They are still fine as non-security checksums (cache keys, deduplication), but default to SHA-256 so nobody has to think about it.
- *Confusing "hashed" with "anonymised".* Hashing an email address or phone number does not anonymise it, because the set of possible values is small enough to guess. An attacker can hash every phone number in a country in minutes.

## Try it yourself

Do this on your own laptop with Python 3 installed.

1. In a Python shell, Base64-encode your name with `base64.b64encode(b"your name")`, then decode it. Note that you needed no key.
2. Compute `hashlib.sha256(b"hello").hexdigest()` and then change one letter to `b"hellp"`. Compare the two digests: a tiny input change scrambles the entire output (the avalanche effect).
3. Hash a fake 10-digit phone number with SHA-256, then write a loop that tries numbers in a small range until it finds a match. Time it. This shows why hashing low-entropy data is not anonymisation.
4. Install the library with `pip install cryptography`, run the fixed example above with a random key from `AESGCM.generate_key(bit_length=256)`, then flip one byte of the stored blob and try to decrypt. You should get `cryptography.exceptions.InvalidTag`.

## Key terms

- [**Encoding**](/start-here/glossary/#encoding): reversible format conversion with no secret, such as Base64 or URL encoding.
- [**Base64**](/start-here/glossary/#base64): an encoding that represents raw bytes as printable text.
- [**Hash function**](/start-here/glossary/#hash-function): a one-way function that maps any input to a fixed-size fingerprint.
- [**Collision**](/start-here/glossary/#collision): two different inputs that produce the same hash digest.
- [**HMAC**](/start-here/glossary/#hmac): a hash mixed with a secret key, proving who produced it and that it was not changed.
- [**Encryption**](/start-here/glossary/#encryption): reversible scrambling that requires a key to undo.
- [**Key**](/start-here/glossary/#key): the secret value that controls an encryption or signing algorithm.
- [**Plaintext**](/start-here/glossary/#plaintext) / [**ciphertext**](/start-here/glossary/#ciphertext): data before and after encryption.
- [**Symmetric encryption**](/start-here/glossary/#symmetric-encryption) / [**asymmetric encryption**](/start-here/glossary/#asymmetric-encryption): one shared key vs a public/private key pair.
- [**Authenticated encryption**](/start-here/glossary/#authenticated-encryption): encryption that also detects tampering.

## Go deeper

- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [NIST hash functions project (SHA-2, SHA-3)](https://csrc.nist.gov/projects/hash-functions)
- [RFC 4648: Base16, Base32 and Base64 encodings](https://datatracker.ietf.org/doc/html/rfc4648)
- [RFC 2104: HMAC](https://datatracker.ietf.org/doc/html/rfc2104)
- [CWE-327: Use of a broken or risky cryptographic algorithm](https://cwe.mitre.org/data/definitions/327.html)
