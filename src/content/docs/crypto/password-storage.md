---
title: Password storage
description: Why plain SHA-256 is the wrong way to store passwords, and how to use Argon2id or bcrypt in FastAPI with salts, an optional pepper, sensible work factors and rehash-on-login.
sidebar:
  order: 4
---

If ClinicLite stores its own passwords (rather than delegating login to an [**identity provider (IdP)**](/start-here/glossary/#identity-provider-idp)), the password table is one of the most valuable things in the database. This page shows how to store passwords so that a stolen copy of that table is close to useless.

## Why it matters

Assume your database will leak one day: a backup bucket left public, a [**SQL injection**](/start-here/glossary/#sql-injection) bug, a contractor's laptop. The question is what the attacker can do with the password column.

People reuse passwords. If a clinician's ClinicLite password is also their hospital email password, cracking it hands the attacker far more than your app. This is how [**credential stuffing**](/start-here/glossary/#credential-stuffing) works: leaked passwords from one site are tried against hundreds of others.

The goal of good password storage is to make each guess so expensive that cracking even weak passwords takes a long time, and cracking strong ones is hopeless. An analogy: a plain hash is a lock that opens in a microsecond, so a thief can try a billion keys per second. A password hash is a lock with a deliberately stiff mechanism that takes a quarter of a second to turn. Your users never notice the delay at login; an attacker trying billions of guesses certainly does.

## How it works

### Why not just hash with SHA-256?

A [**hash function**](/start-here/glossary/#hash-function) like SHA-256 is one-way, so it seems ideal: store `sha256(password)` and compare at login. Two things go wrong.

First, it is *fast*. SHA-256 is designed to hash gigabytes per second, and a single modern GPU can compute billions of SHA-256 hashes per second. Every 8-character lowercase password can be tried in well under a minute.

Second, it is *deterministic*. Everyone with the password `Summer2026!` gets the same hash, so cracking one cracks them all, and attackers can use precomputed lookup tables, known as a [**rainbow table**](/start-here/glossary/#rainbow-table), built once and reused against every leak.

### Salts defeat precomputation

A [**salt**](/start-here/glossary/#salt) is a random value, unique per user, mixed into the password before hashing and stored alongside the hash. It is not secret. Its job is to make every hash unique, so identical passwords produce different hashes and precomputed tables become worthless. The attacker must attack each user separately.

Modern password hashing libraries generate the salt for you and embed it in the output string, so you never handle it directly.

### Slow, memory-hard hashes defeat brute force

A password hashing function is deliberately slow, with a tunable [**work factor**](/start-here/glossary/#work-factor) (cost) you can raise as hardware gets faster. The good options, in order of preference according to the OWASP Password Storage Cheat Sheet (as of 2025):

1. [**Argon2**](/start-here/glossary/#argon2), specifically the Argon2id variant. Winner of the 2015 Password Hashing Competition. It is *memory-hard*: each guess needs a chunk of RAM, which makes GPU and custom-hardware attacks far more expensive.
2. scrypt, also memory-hard. A good choice where Argon2 is not available.
3. [**bcrypt**](/start-here/glossary/#bcrypt), from 1999 and still solid, though not memory-hard. Only the first 72 bytes of a password are used.
4. PBKDF2, only when FIPS-140 compliance requires it.

### Recommended parameters

These are the OWASP Password Storage Cheat Sheet minimums as of 2025. Treat them as a floor and tune upward until a single hash takes a few hundred milliseconds on your production hardware.

```text
  Algorithm        Minimum recommended settings (OWASP, 2025)
  ---------------  ----------------------------------------------------------------
  Argon2id         m = 19 MiB (19456 KiB), t = 2 iterations, p = 1
                   (equivalent trade-offs: m=46 MiB,t=1 / m=12 MiB,t=3 / m=9 MiB,t=4)
  scrypt           N = 2^17, r = 8, p = 1
  bcrypt           cost (work factor) 10 or more; passwords limited to 72 bytes
  PBKDF2           600,000 iterations of HMAC-SHA-256 (FIPS environments only)
```

The `argon2-cffi` library's default `PasswordHasher()` uses the RFC 9106 "low memory" profile (64 MiB, 3 iterations, 4 lanes), which is stronger than the OWASP minimum and a fine starting point.

### What gets stored

```text
  Signup:   "Summer2026!" --+
                            +--> Argon2id(m=64MiB, t=3, p=4) --> stored string:
  random salt (16 bytes) ---+

  $argon2id$v=19$m=65536,t=3,p=4$<salt in base64>$<hash in base64>
   \______/ \__/ \_____________/  \______________/  \______________/
   algorithm ver   parameters          salt              digest

  Login:    read the stored string -> re-run Argon2id with the SAME salt and
            parameters on the typed password -> compare digests (constant time)
```

Because the algorithm and parameters travel with each hash, you can raise them later. At the next successful login, the library tells you the hash uses old parameters, and you rehash the password (which you have in hand at that moment) with the new ones. This is called rehash-on-login.

### Pepper: an optional extra layer

A [**pepper**](/start-here/glossary/#pepper) is a secret key, the same for all users, that is applied to passwords but stored *outside* the database: in a secrets manager or a [**key management service (KMS)**](/start-here/glossary/#key-management-service-kms). If an attacker steals only the database, they cannot even start guessing without the pepper. The usual approach is to HMAC the password with the pepper and then hash the result with Argon2id. It is defense in depth, not a replacement for a strong hash, and it makes rotation harder (you cannot re-pepper without the original password), so keep a pepper version alongside the hash if you use one.

## A worked example

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import hashlib

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI()
USERS: dict[str, str] = {}  # email -> hex digest (stand-in for a Postgres table)

class Credentials(BaseModel):
    email: str
    password: str

@app.post("/signup")
def signup(c: Credentials):
    # Fast, unsalted hash: identical passwords share a hash, GPUs guess billions/sec.
    USERS[c.email] = hashlib.sha256(c.password.encode()).hexdigest()
    return {"ok": True}

@app.post("/login")
def login(c: Credentials):
    stored = USERS.get(c.email)
    if stored is None:
        raise HTTPException(404, "no such user")  # tells attackers which emails exist
    if hashlib.sha256(c.password.encode()).hexdigest() != stored:
        raise HTTPException(401, "wrong password")
    return {"ok": True}
```

Beyond the fast unsalted hash, the login leaks whether an email is registered (different status codes, and a much faster response for unknown users), which helps attackers build target lists.

Here is the fixed version using `argon2-cffi` (`pip install argon2-cffi`).

```python
# FIXED
import hashlib
import hmac
import os

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, EmailStr, Field

app = FastAPI()
USERS: dict[str, str] = {}  # email -> Argon2id hash string

# Defaults: Argon2id, 64 MiB, t=3, p=4, random 16-byte salt per hash.
ph = PasswordHasher()

# Optional pepper, kept in a secrets manager, never in the database.
PEPPER = bytes.fromhex(os.environ["CLINICLITE_PASSWORD_PEPPER_HEX"])

def _peppered(password: str) -> bytes:
    return hmac.new(PEPPER, password.encode("utf-8"), hashlib.sha256).digest()

# Used for unknown emails so the response takes the same time either way.
_DUMMY_HASH = ph.hash(b"not-a-real-password")

class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=256)

@app.post("/signup")
def signup(c: Credentials):
    USERS[c.email.lower()] = ph.hash(_peppered(c.password))
    return {"ok": True}

@app.post("/login")
def login(c: Credentials):
    email = c.email.lower()
    stored = USERS.get(email)
    try:
        ph.verify(stored or _DUMMY_HASH, _peppered(c.password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        raise HTTPException(401, "invalid email or password")
    if stored is None:
        raise HTTPException(401, "invalid email or password")

    # Rehash on login if parameters were raised since this hash was made.
    if ph.check_needs_rehash(stored):
        USERS[email] = ph.hash(_peppered(c.password))
    return {"ok": True}
```

Key points: `ph.verify` raises an exception on mismatch rather than returning `False`, so a forgotten check fails closed. The same generic error is returned for unknown users and wrong passwords, and both paths do one Argon2 verification so timing does not give the game away. The `EmailStr` type needs `pip install "pydantic[email]"`.

### The bcrypt equivalent

If you prefer bcrypt (`pip install bcrypt`):

```python
import bcrypt

def hash_password(password: str) -> bytes:
    pw = password.encode("utf-8")
    if len(pw) > 72:
        raise ValueError("bcrypt only uses the first 72 bytes; reject or pre-hash")
    return bcrypt.hashpw(pw, bcrypt.gensalt(rounds=12))  # cost 12 = 2^12 rounds

def verify_password(password: str, stored: bytes) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), stored)
```

The 72-byte check matters: depending on the library version, longer input is either silently truncated or rejected with an error, and neither should surprise you in production.

## Common mistakes

- *Fast hashes (MD5, SHA-1, SHA-256) for passwords.* Even salted, they are far too fast. Use Argon2id, scrypt or bcrypt.
- *Encrypting passwords instead of hashing them.* Anything you can decrypt, an attacker with your key can decrypt too.
- *Rolling your own salt-and-iterate scheme.* `sha256(salt + password)` repeated 1,000 times is still weak and easy to get subtly wrong. Use a vetted library that stores algorithm, parameters and salt together.
- *Never raising the work factor.* Parameters that were right in 2018 are weak now. Revisit them yearly and rely on rehash-on-login to upgrade users gradually.
- *Setting costs so high that login becomes a denial-of-service vector.* A 2-second, 1 GiB hash lets a few attackers exhaust your pods' memory. Pair sane costs with [rate limiting](/web/rate-limiting/).
- *Leaking whether accounts exist.* Different messages, status codes or response times for "no such user" vs "wrong password" let attackers enumerate accounts.
- *Arbitrary maximum lengths or character rules.* NIST SP 800-63B recommends allowing long passphrases and checking against known-breached lists instead of forcing composition rules. See [passwords, MFA and passkeys](/identity/passwords-mfa-passkeys/).

## Try it yourself

On your own machine only:

1. Hash `"password123"` with plain SHA-256 twice and confirm the outputs are identical. Then hash it twice with `PasswordHasher().hash` and confirm they differ (different salts).
2. Time both: `timeit` 1,000 SHA-256 hashes, then 10 Argon2id hashes. Compare per-hash cost and multiply out how long a billion guesses would take for each.
3. Create a `PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)`, hash a password, then switch to the default `PasswordHasher()` and confirm `check_needs_rehash` returns `True` for the old hash.
4. Run the fixed FastAPI app with `uvicorn`, then time login requests for an existing and a non-existing email. They should take roughly the same time.

## Key terms

- [**Hash function**](/start-here/glossary/#hash-function): a one-way function producing a fixed-size fingerprint.
- [**Salt**](/start-here/glossary/#salt): a random, non-secret, per-user value that makes identical passwords hash differently.
- [**Rainbow table**](/start-here/glossary/#rainbow-table): a precomputed table for reversing unsalted hashes.
- [**Work factor**](/start-here/glossary/#work-factor): the tunable cost that makes each password guess slow.
- [**Argon2**](/start-here/glossary/#argon2): the memory-hard password hash recommended first by OWASP; use the Argon2id variant.
- [**bcrypt**](/start-here/glossary/#bcrypt): an older, still-solid password hash with a 72-byte input limit.
- [**Pepper**](/start-here/glossary/#pepper): a secret key applied to all passwords and stored outside the database.
- [**Credential stuffing**](/start-here/glossary/#credential-stuffing): trying passwords leaked elsewhere against your login.
- [**Brute-force attack**](/start-here/glossary/#brute-force-attack): trying every possible guess until one works.

## Go deeper

- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [RFC 9106: Argon2](https://datatracker.ietf.org/doc/html/rfc9106)
- [NIST SP 800-63B: Digital identity guidelines, authentication](https://pages.nist.gov/800-63-4/sp800-63b.html)
- [CWE-916: Use of password hash with insufficient computational effort](https://cwe.mitre.org/data/definitions/916.html)
- [CWE-759: Use of a one-way hash without a salt](https://cwe.mitre.org/data/definitions/759.html)
