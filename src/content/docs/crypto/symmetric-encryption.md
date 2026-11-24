---
title: Symmetric encryption (AES-GCM)
description: How one shared key protects data, why AES-GCM is the sensible default, how to handle nonces and associated data, and why ECB mode leaks your secrets.
sidebar:
  order: 2
---

Symmetric encryption is the workhorse of cryptography: it is what actually scrambles your database fields, backups and network traffic. This page explains how it works, why AES-GCM is the default you should reach for, and the two mistakes (ECB mode and nonce reuse) that quietly undo it.

## Why it matters

Think of a padlock where the same key both locks and unlocks it. That is [**symmetric encryption**](/start-here/glossary/#symmetric-encryption): sender and receiver share one secret [**key**](/start-here/glossary/#key). It is fast (modern CPUs have dedicated AES instructions), so it is used for nearly all bulk data, including the traffic inside every [**TLS**](/start-here/glossary/#tls) connection.

In ClinicLite, symmetric encryption protects the most sensitive [**PHI**](/start-here/glossary/#phi) columns: clinician visit notes, lab results and prescription details. Even with disk-level [**encryption at rest**](/start-here/glossary/#encryption-at-rest) on Postgres, encrypting these fields in the application means a leaked database dump or an over-privileged analytics user sees only ciphertext.

The catch is that "I used AES" says very little. AES is a building block; how you *use* it (the mode, the nonce, the key handling) decides whether the result is secure. Plenty of systems have used AES correctly at the algorithm level and still leaked data.

## How it works

### Block ciphers and modes

AES is a *block cipher*: it encrypts exactly 16 bytes at a time with a 128, 192 or 256-bit key. Real messages are longer than 16 bytes, so you need a rule for chaining blocks together. That rule is the [**block cipher mode**](/start-here/glossary/#block-cipher-mode). The mode matters as much as the cipher.

### ECB, and the penguin

The simplest mode, [**ECB mode**](/start-here/glossary/#ecb-mode) (Electronic Codebook), encrypts each 16-byte block independently with the same key. That sounds harmless until you notice the consequence: *identical plaintext blocks become identical ciphertext blocks*. ECB hides the content of each block but not the pattern.

The famous demonstration uses a picture of the Linux penguin mascot. Encrypt the raw bitmap with AES-ECB and view the result as an image: the colours turn to noise, but the outline of the penguin is still perfectly visible, because every block of flat white background encrypts to the same ciphertext block, and every block of flat black body does too. Here is the same idea in text:

```text
  Plaintext image (each cell = one 16-byte block)    AES-ECB ciphertext
  W = white block, B = black block                   same block in -> same block out

    W W W W W W W W                                    7f 7f 7f 7f 7f 7f 7f 7f
    W W W B B W W W                                    7f 7f 7f c2 c2 7f 7f 7f
    W W B B B B W W            --- AES-ECB --->        7f 7f c2 c2 c2 c2 7f 7f
    W W B B B B W W                                    7f 7f c2 c2 c2 c2 7f 7f
    W W W B B W W W                                    7f 7f 7f c2 c2 7f 7f 7f

  The shape survives. With a good mode (GCM), every block looks random:
                                                       3a 91 e0 5c 1b d7 88 04 ...
```

For ClinicLite this is not academic. If you ECB-encrypt a `diagnosis` column, every patient with the same diagnosis has the same ciphertext. An attacker who learns one patient's diagnosis has learned it for everyone with a matching value.

### AES-GCM: confidentiality plus tamper detection

[**AES-GCM**](/start-here/glossary/#aes-gcm) (Galois/Counter Mode) fixes both problems. It turns AES into a stream: for each message, it encrypts a counter that starts from a unique [**nonce**](/start-here/glossary/#nonce) ("number used once") and XORs the result with your data. Because the nonce is different every time, the same plaintext encrypts to different ciphertext every time.

GCM also computes a 16-byte authentication tag over the ciphertext. On decryption, the tag is checked first; if a single bit of the ciphertext was changed, decryption fails. This is what [**authenticated encryption**](/start-here/glossary/#authenticated-encryption) means: you get [**confidentiality**](/start-here/glossary/#confidentiality) and [**integrity**](/start-here/glossary/#integrity) in one operation.

```text
               key (32 bytes, secret)
                     |
   nonce (12 bytes) -+-> +-----------+
   plaintext ----------> |  AES-GCM  | ----> ciphertext + 16-byte tag
   associated data ----> | encrypt   |
   (not encrypted,       +-----------+
    but authenticated)

   Store / send:  nonce || ciphertext || tag     (nonce is not secret)

   Decrypt needs: key + nonce + ciphertext+tag + the SAME associated data
                  wrong anything -> InvalidTag, no plaintext returned
```

### Associated data

[**Associated data**](/start-here/glossary/#associated-data) (often "AAD") is extra context that is not encrypted but *is* covered by the tag. You use it to bind a ciphertext to where it belongs. If ClinicLite encrypts a lab result with the AAD `"tenant:42|patient:9001|lab_result"`, an attacker with database write access cannot copy that ciphertext into another patient's row: decryption with that row's AAD will fail. Without AAD, swapping encrypted values between rows is invisible.

### The nonce rule

GCM has one rule you must never break: *never encrypt two messages with the same key and the same nonce*. If you do, an attacker can XOR the two ciphertexts to get the XOR of the two plaintexts (often enough to read both), and can recover the internal authentication key, which lets them forge valid tags for messages of their choice.

The practical approach: generate a random 12-byte (96-bit) nonce with a secure random generator for every single encryption, and store it next to the ciphertext. NIST SP 800-38D says that with random 96-bit nonces you should not exceed 2^32 (about 4 billion) encryptions under one key. That is plenty for a field-encryption key, and key rotation (see [key management](/crypto/key-management/)) keeps you well below it.

## A worked example

ClinicLite stores encrypted visit notes. Here is a first attempt that makes both classic mistakes in two variants.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = b"cliniclite-super-secret-key-2026"  # 32 bytes, hardcoded in source

def encrypt_note_ecb(note: str) -> bytes:
    # ECB: identical 16-byte blocks give identical ciphertext. No tamper detection.
    padder = padding.PKCS7(128).padder()
    padded = padder.update(note.encode()) + padder.finalize()
    encryptor = Cipher(algorithms.AES(KEY), modes.ECB()).encryptor()
    return encryptor.update(padded) + encryptor.finalize()

FIXED_NONCE = b"\x00" * 12  # same nonce for every message

def encrypt_note_gcm(note: str) -> bytes:
    # GCM is the right mode, but reusing the nonce breaks it completely.
    return AESGCM(KEY).encrypt(FIXED_NONCE, note.encode(), None)
```

Three bugs: the key is hardcoded (anyone with the repo can decrypt), ECB leaks patterns and allows undetected tampering, and the GCM variant reuses one nonce for every note. Encrypt two notes that both start with "Patient reports" and you can see the identical prefixes in the ciphertext.

Here is the fixed version.

```python
# FIXED
import os
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LEN = 12

def load_key() -> bytes:
    # In production: unwrap a data key via KMS (see the key management page).
    key = bytes.fromhex(os.environ["CLINICLITE_NOTES_KEY_HEX"])
    if len(key) != 32:
        raise RuntimeError("notes key must be 32 bytes (AES-256)")
    return key

aesgcm = AESGCM(load_key())

def _aad(tenant_id: UUID, patient_id: UUID) -> bytes:
    return f"cliniclite|v1|tenant:{tenant_id}|patient:{patient_id}|visit_note".encode()

def encrypt_note(note: str, tenant_id: UUID, patient_id: UUID) -> bytes:
    nonce = os.urandom(NONCE_LEN)  # fresh random nonce every time
    ciphertext = aesgcm.encrypt(nonce, note.encode("utf-8"), _aad(tenant_id, patient_id))
    return nonce + ciphertext  # ciphertext already ends with the 16-byte tag

def decrypt_note(blob: bytes, tenant_id: UUID, patient_id: UUID) -> str:
    nonce, ciphertext = blob[:NONCE_LEN], blob[NONCE_LEN:]
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, _aad(tenant_id, patient_id))
    except InvalidTag:
        # Tampered, wrong key, or moved from another patient's row. Fail closed.
        raise ValueError("visit note failed integrity check")
    return plaintext.decode("utf-8")
```

What changed and why:

- The key comes from outside the code and its length is checked, so a misconfiguration fails at startup rather than silently using a weak key.
- Each call generates a fresh nonce with `os.urandom`, which reads from the operating system's secure random source.
- The AAD ties the ciphertext to a tenant and patient, so ciphertexts cannot be moved between rows or tenants unnoticed. The `v1` lets you change the format later.
- `InvalidTag` is caught and turned into a hard failure. Never fall back to "return whatever bytes we got."

You can generate a suitable key once with `AESGCM.generate_key(bit_length=256).hex()` and put it in your secrets manager.

## Common mistakes

- *Using ECB mode.* It leaks which values are equal and offers no tamper detection. Some libraries default to ECB if you do not name a mode, so always choose explicitly.
- *Reusing a nonce with the same key.* With GCM this exposes plaintext and allows forgery. Do not use counters stored in a database that might roll back, or timestamps that might repeat; use 12 random bytes.
- *Using CBC or CTR without a MAC.* These older modes provide confidentiality only. Without a separate [**MAC**](/start-here/glossary/#message-authentication-code-mac), attackers can flip bits in the ciphertext and sometimes decrypt it entirely using padding-oracle tricks. Prefer an authenticated mode.
- *Ignoring decryption errors.* Catching `InvalidTag` and returning a default value hides tampering. Treat it as a security event and log it (without the data).
- *Hardcoding or committing keys.* A key in source control is a key every contributor, CI system and leaked laptop has. See [secrets management](/sdlc/secrets-management/).
- *Deriving a key from a password with a plain hash.* `sha256("hunter2")` is not a strong key. If a key must come from a password, use a password-based key derivation function like Argon2id or scrypt with a salt.

## Try it yourself

On your own machine, with `pip install cryptography`:

1. Write a script that ECB-encrypts the string `"A" * 64` and prints the ciphertext in hex, 32 hex characters per line. You will see four identical lines. Then do the same with AES-GCM and a random nonce: four different-looking lines.
2. Encrypt two different messages with AES-GCM using the *same* nonce. XOR the two ciphertexts (without the tags) and XOR the result with one of the plaintexts. You will recover the other plaintext, with no key needed.
3. Use the fixed `encrypt_note` above, then try to decrypt with a different `patient_id`. Confirm you get the integrity error.
4. Flip one bit of a GCM ciphertext (`blob[20] ^= 1` on a `bytearray`) and confirm decryption fails.

## Key terms

- [**Symmetric encryption**](/start-here/glossary/#symmetric-encryption): one shared key encrypts and decrypts.
- [**Key**](/start-here/glossary/#key): the secret that controls the algorithm; all security rests on it.
- [**Block cipher mode**](/start-here/glossary/#block-cipher-mode): the rule for applying a block cipher like AES to long messages.
- [**ECB mode**](/start-here/glossary/#ecb-mode): a mode that encrypts blocks independently and leaks patterns; never use it.
- [**AES-GCM**](/start-here/glossary/#aes-gcm): AES in Galois/Counter Mode, an authenticated encryption mode and the sensible default.
- [**Nonce**](/start-here/glossary/#nonce): a value that must be unique per encryption under one key.
- [**Authenticated encryption**](/start-here/glossary/#authenticated-encryption): encryption that also detects tampering.
- [**Associated data**](/start-here/glossary/#associated-data): context that is not encrypted but is protected by the tag.
- [**Message authentication code (MAC)**](/start-here/glossary/#message-authentication-code-mac): a keyed tag proving data has not changed.

## Go deeper

- [NIST SP 800-38D: Recommendation for GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [NIST block cipher modes project](https://csrc.nist.gov/projects/block-cipher-techniques/bcm)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [RFC 5116: An interface and algorithms for authenticated encryption](https://datatracker.ietf.org/doc/html/rfc5116)
- [CWE-323: Reusing a nonce, key pair in encryption](https://cwe.mitre.org/data/definitions/323.html)
- [CWE-327: Use of a broken or risky cryptographic algorithm](https://cwe.mitre.org/data/definitions/327.html)
