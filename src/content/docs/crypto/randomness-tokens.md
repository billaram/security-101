---
title: Randomness, nonces and tokens
description: Why Math.random and Python's random module are unsafe for security, how to generate tokens with secrets and Node's crypto module, how much entropy is enough, and why reset tokens should be stored hashed.
sidebar:
  order: 5
---

Almost every security mechanism eventually depends on a random number nobody can guess: session IDs, password reset links, API keys, encryption keys and nonces. This page explains where good randomness comes from, how much you need, and how to handle the tokens you generate.

## Why it matters

Imagine a hotel that issues room key codes by counting up: 1001, 1002, 1003. If you get code 1047, you can guess that 1046 opens the room next door. Now imagine a hotel that prints codes from a random-looking sequence, but the sequence is generated from the time the front desk opened. If you know roughly when that was, you can replay the sequence and print anyone's code. Both hotels have the same problem: their codes are *predictable*.

ClinicLite issues password reset links, email verification links, clinic invitation links and video-visit join tokens. Each is a bearer credential: whoever holds the link gets in. If an attacker can predict the next reset token, they can take over a clinician's account and read every patient they treat. The fix is not complicated, but it requires using the right function, and the wrong function often looks identical in code review.

## How it works

### Two kinds of random

Programming languages ship two kinds of random number generator.

A general-purpose pseudo-random generator, such as Python's `random` module or JavaScript's `Math.random()`, is built for speed and good statistical spread in simulations and games. Python's `random` uses the Mersenne Twister algorithm: after observing 624 consecutive 32-bit outputs, an attacker can reconstruct its internal state and predict every future value. V8's `Math.random()` has similar weaknesses.

A [**cryptographically secure random number generator (CSPRNG)**](/start-here/glossary/#cryptographically-secure-random-number-generator-csprng) is designed so that, even after seeing many outputs, nobody can predict the next one or work out previous ones. Operating systems provide one, seeded from hardware events (`/dev/urandom` and `getrandom()` on Linux, `BCryptGenRandom` on Windows). The safe language APIs are thin wrappers around it:

```text
  Language   Use for security                          Never for security
  ---------  ----------------------------------------  ----------------------------
  Python     secrets.token_urlsafe(), token_bytes(),   random.random(), randint(),
             token_hex(), os.urandom()                 choice(), uuid.uuid1()
  Node.js    crypto.randomBytes(), crypto.randomUUID(), Math.random(),
             crypto.randomInt()                        Date.now()-based IDs
  Browser    crypto.getRandomValues(),                 Math.random()
             crypto.randomUUID()
  Postgres   gen_random_uuid(), gen_random_bytes()     random()
             (pgcrypto)
```

### Entropy: how unguessable is unguessable?

[**Entropy**](/start-here/glossary/#entropy) measures unpredictability in bits. A value with n bits of entropy is one of 2^n equally likely possibilities, so an attacker needs on average 2^(n-1) guesses.

- A 6-digit numeric code has about 20 bits: one million possibilities. Fine for a one-time code that expires in minutes and allows only five attempts; hopeless for a long-lived link.
- A version 4 UUID has 122 random bits.
- `secrets.token_urlsafe(32)` gives 32 random bytes, which is 256 bits, encoded as 43 URL-safe characters.

The OWASP guidance for session identifiers is at least 64 bits of entropy. For tokens that grant access (reset links, invites, API keys), use 128 bits or more; 256 bits costs nothing extra. At 128 bits, an attacker making a billion guesses per second would need far longer than the age of the universe.

Note that entropy comes from how the value was *generated*, not how long it looks. A 40-character string derived from a timestamp and a user ID has almost no entropy.

### Nonces

A [**nonce**](/start-here/glossary/#nonce) is a "number used once." For [**AES-GCM**](/start-here/glossary/#aes-gcm) encryption it must never repeat under the same key (see [symmetric encryption](/crypto/symmetric-encryption/)); the simplest safe approach is 12 bytes from a CSPRNG for every message. In protocols, a nonce is also used to prevent a [**replay attack**](/start-here/glossary/#replay-attack): the server issues a fresh random value and accepts each one only once. OpenID Connect's `nonce` parameter and Content Security Policy script nonces work this way. A nonce usually does not need to be secret, but it must be unique, and for most protocol uses it should be unpredictable too.

### Storing tokens: hash them like passwords (but faster)

A password reset [**token**](/start-here/glossary/#token) in your database is as good as a password. If the `password_resets` table leaks, or an engineer can read it, every pending reset is an account takeover. So store only a hash of the token.

Unlike passwords, high-entropy random tokens do not need a slow hash. Nobody can brute-force 256 random bits, so a single SHA-256 is enough. The slow hashes on the [password storage](/crypto/password-storage/) page exist because humans pick guessable passwords; a CSPRNG does not.

```text
  1. Generate          raw = secrets.token_urlsafe(32)          (256 bits)
  2. Store             token_hash = sha256(raw), user_id, expires_at, used_at=NULL
  3. Send              https://app.cliniclite.example/reset?token=<raw>   (email only)
  4. Redeem            look up sha256(submitted) -> check not expired, not used
                       -> mark used_at = now() in the same transaction -> allow reset

  DB leak shows only hashes. Attacker cannot turn a hash back into a working link.
```

## A worked example

ClinicLite's FastAPI backend issues password reset links.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
import random
import time

def create_reset_token(db, user_id: int) -> str:
    random.seed(int(time.time()))  # seeded with the clock: guessable
    token = "".join(random.choice("0123456789abcdef") for _ in range(32))
    db.execute(
        "INSERT INTO password_resets (user_id, token) VALUES (%s, %s)",
        (user_id, token),  # stored in plaintext, never expires
    )
    return token

def redeem_reset_token(db, token: str) -> int | None:
    row = db.execute(
        "SELECT user_id FROM password_resets WHERE token = %s", (token,)
    ).fetchone()
    return row[0] if row else None  # reusable forever
```

An attacker who requests a reset for a victim's email knows roughly when the token was created. Seeding with `int(time.time())` means there is one possible seed per second, so a one-hour window is only 3,600 candidate seeds, so they can generate every candidate token offline and try them. Even without the seed, the `random` module is not designed to resist prediction. And the token is stored in plaintext with no expiry and no single-use rule.

Here is the fixed version (Python 3.10+, psycopg 3 style).

```python
# FIXED
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

RESET_TTL = timedelta(minutes=30)

def _hash(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()

def create_reset_token(db, user_id: int) -> str:
    token = secrets.token_urlsafe(32)  # 256 bits from the OS CSPRNG
    # Invalidate older pending tokens for this user.
    db.execute(
        "UPDATE password_resets SET used_at = now() WHERE user_id = %s AND used_at IS NULL",
        (user_id,),
    )
    db.execute(
        "INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (%s, %s, %s)",
        (user_id, _hash(token), datetime.now(timezone.utc) + RESET_TTL),
    )
    return token  # goes into the email link only; never logged

def redeem_reset_token(db, token: str) -> int | None:
    # Atomic: mark used and return the user in one statement, so it cannot be reused
    # even by two concurrent requests.
    row = db.execute(
        """
        UPDATE password_resets SET used_at = now()
        WHERE token_hash = %s AND used_at IS NULL AND expires_at > now()
        RETURNING user_id
        """,
        (_hash(token),),
    ).fetchone()
    return row[0] if row else None
```

Looking up by hash also sidesteps timing leaks: the attacker controls the input to SHA-256, not the stored value being compared character by character.

### The Node.js / Next.js side

If a Next.js route handler issues invitation tokens, the same rules apply with Node's built-in `crypto` module:

```ts
// FIXED
import { createHash, randomBytes, randomUUID } from "node:crypto";

export function newInviteToken(): { token: string; tokenHash: string } {
  const token = randomBytes(32).toString("base64url"); // 256 bits
  const tokenHash = createHash("sha256").update(token).digest("hex");
  return { token, tokenHash }; // email `token`, store only `tokenHash`
}

export function newRecordId(): string {
  return randomUUID(); // v4 UUID, 122 random bits: fine as an unguessable ID
}
```

A random UUID is a good database identifier and is hard to guess, but treat it as an identifier, not a credential. Access to a record should still go through an authorization check (see [broken access control](/web/broken-access-control/)).

## Common mistakes

- *Using `random` or `Math.random()` for anything security-related.* They are predictable by design. Lint for them: many [**SAST**](/start-here/glossary/#sast) tools flag `random` in security contexts.
- *Seeding a CSPRNG yourself.* You never need to seed `secrets` or `crypto.randomBytes`; the operating system handles it. Manual seeding usually means you are using the wrong generator.
- *Short tokens for long-lived links.* A 6-digit code is only acceptable with a short expiry and strict attempt limits. Links and API keys need 128+ bits.
- *Storing tokens in plaintext.* Hash them with SHA-256 so a database leak does not hand out working links.
- *Tokens that never expire or can be reused.* Reset and invite tokens should be single-use, short-lived, and invalidated when a newer one is issued or the password changes.
- *Putting tokens where they get logged.* Tokens in URLs end up in access logs, browser history and the `Referer` header. Keep the reset page from loading third-party resources, and redact tokens in logs (see [logging without leaking](/data/logging-without-leaking/)).
- *Using UUIDv1 or time-ordered IDs as secrets.* UUIDv1 contains a timestamp and MAC address; UUIDv7 contains a timestamp. Neither is suitable as a secret.

## Try it yourself

On your own machine:

1. In Python, run `[secrets.token_urlsafe(32) for _ in range(3)]` and `[random.random() for _ in range(3)]`. Then `random.seed(1234)` twice and observe the second run produces identical numbers.
2. Recreate the vulnerable token generator, create a token, and write a script that tries every seed in a 10-second window around the current time until it reproduces the token. Count how many attempts it takes.
3. In Node, run `node -e "const c=require('node:crypto');console.log(c.randomBytes(32).toString('base64url'), c.randomUUID())"`.
4. Calculate entropy: a 6-character token from 36 lowercase letters and digits has `6 * log2(36)`, about 31 bits. How many characters do you need for 128 bits?

## Key terms

- [**Cryptographically secure random number generator (CSPRNG)**](/start-here/glossary/#cryptographically-secure-random-number-generator-csprng): a generator whose output cannot be predicted even after observing it.
- [**Entropy**](/start-here/glossary/#entropy): a measure, in bits, of how unpredictable a value is.
- [**Nonce**](/start-here/glossary/#nonce): a value used only once, for encryption or to stop replays.
- [**Token**](/start-here/glossary/#token): a string that proves something, often acting as a bearer credential.
- [**Replay attack**](/start-here/glossary/#replay-attack): re-sending a previously valid message to repeat its effect.
- [**AES-GCM**](/start-here/glossary/#aes-gcm): authenticated encryption that requires a unique nonce per message.
- [**SAST**](/start-here/glossary/#sast): static analysis that scans source code for risky patterns.

## Go deeper

- [RFC 4086: Randomness requirements for security](https://datatracker.ietf.org/doc/html/rfc4086)
- [MDN: Crypto.getRandomValues()](https://developer.mozilla.org/en-US/docs/Web/API/Crypto/getRandomValues)
- [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)
- [NIST SP 800-90A Rev. 1: Random number generation using deterministic random bit generators](https://csrc.nist.gov/pubs/sp/800/90/a/r1/final)
- [CWE-338: Use of cryptographically weak PRNG](https://cwe.mitre.org/data/definitions/338.html)
