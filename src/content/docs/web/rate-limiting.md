---
title: Rate limiting, brute force and enumeration
description: Stop login brute force, credential stuffing, OTP guessing and user enumeration with token-bucket rate limits, uniform responses and sensible lockouts in FastAPI.
sidebar:
  order: 10
---

A login form that lets anyone try a million passwords is not protected by a password; it is protected by patience. This page explains how attackers guess at scale, how they learn which accounts exist, and how to slow them down without locking out real patients.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries.
:::

## Why it matters

A bank vault with a four-digit combination is safe only because the guard notices someone spinning the dial for an hour. Remove the guard and any combination falls in an afternoon. [**Rate limiting**](/start-here/glossary/#rate-limiting) is that guard: a cap on how many attempts a client can make in a period of time.

ClinicLite has several dials. The login form. The six-digit one-time code sent by SMS for [**MFA**](/start-here/glossary/#mfa), which has only a million possible values. The "forgot password" form. The invitation-code form clinics use to onboard patients. Each one, without limits, can be guessed by a script.

Attacks come in a few shapes. A [**brute-force attack**](/start-here/glossary/#brute-force-attack) tries many passwords against one account. [**Credential stuffing**](/start-here/glossary/#credential-stuffing) tries username and password pairs leaked from other sites, one or two attempts per account across thousands of accounts, because people reuse passwords. And [**user enumeration**](/start-here/glossary/#user-enumeration) uses differences in your responses to learn which emails have accounts, which in a clinic app reveals who is a patient, which is itself sensitive.

In the OWASP Top 10 (2021) this is A07 Identification and Authentication Failures. Main [**CWE**](/start-here/glossary/#cwe) ids are CWE-307 (improper restriction of excessive authentication attempts), CWE-204 (observable response discrepancy), CWE-208 (observable timing discrepancy) and CWE-799 (improper control of interaction frequency). The OWASP API Security Top 10 (2023) lists the broader problem as API4 Unrestricted Resource Consumption.

## How it works

### The token bucket

The most common algorithm is the [**token bucket**](/start-here/glossary/#token-bucket). Each client (say, each IP address, or each account) has a bucket that holds up to N tokens. Every request spends one token. Tokens drip back in at a fixed rate. If the bucket is empty, the request is refused with HTTP 429 Too Many Requests.

```text
             refill: 1 token every 12 s  (5 per minute)
                         |
                         v
                 +---------------+
                 | o  o  o  o  o |   capacity 5  (allows a short burst)
                 +-------+-------+
                         |
   request --> take 1 token? --yes--> handle request
                         |
                         no
                         v
              429 Too Many Requests,  Retry-After: 12
```

A burst of five quick logins is fine (a patient who mistypes), but a sustained attack gets one try every 12 seconds, about 7,200 a day instead of millions. A fixed window ("5 per minute, counter resets on the minute") is simpler but allows 10 attempts across a minute boundary; sliding windows and token buckets avoid that.

### What to key the limit on

One key is never enough:

- Per IP address stops a single noisy machine, but attackers rotate through thousands of IPs, and a whole hospital may share one IP.
- Per account (the username being tried) stops brute force on one person no matter how many IPs are used.
- Global or per-endpoint limits catch credential stuffing, which looks like a low rate per IP and per account but a high total failure rate.

Layer them: a loose per-IP limit, a tighter per-account limit, and alerts on overall failed-login rate. See [logging and monitoring](/detection/logging-monitoring/).

### Enumeration through messages and timing

If login says "No account with that email" for one input and "Wrong password" for another, an attacker can test a list of emails and learn which are patients. The same leak appears on signup ("email already registered") and password reset.

Timing leaks too. If the server returns quickly when the user does not exist but spends 200 ms running [**Argon2**](/start-here/glossary/#argon2) when it does, a script measuring response times can tell the difference. See [password storage](/crypto/password-storage/).

```text
  POST /login  unknown@x.example  --> 404 "no such user"   in   3 ms   <- leaks
  POST /login  real@x.example     --> 401 "wrong password" in 210 ms   <- leaks
  -------------------------------------------------------------------------------
  fixed: both --> 401 "Email or password is incorrect"      in ~210 ms
```

## A worked example

### The vulnerable login

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

app = FastAPI()
ph = PasswordHasher()

class Login(BaseModel):
    email: str
    password: str

@app.post("/auth/login")
async def login(body: Login):
    user = await find_user_by_email(body.email)
    if user is None:
        raise HTTPException(404, "No account with that email")   # enumeration
    try:
        ph.verify(user.password_hash, body.password)              # only for real users
    except VerifyMismatchError:
        raise HTTPException(401, "Wrong password")
    return issue_session(user)

@app.post("/auth/otp/verify")
async def verify_otp(user_id: int, code: str):
    if code == await get_pending_otp(user_id):                    # unlimited guesses
        return issue_session(await get_user(user_id))
    raise HTTPException(401, "Invalid code")
```

No limits anywhere, different messages and status codes for unknown and known users, a timing gap because only real users hit Argon2, and a one-time code that can be guessed a million times.

### The fixed login

First, a coarse per-IP limit using slowapi with a shared Redis store, so the limit holds across all API pods:

```python
# FIXED
from fastapi import FastAPI, Request
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address, storage_uri="redis://redis:6379/0")
app = FastAPI()
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
```

Behind a load balancer, `get_remote_address` sees the proxy's IP. Configure your server to trust `X-Forwarded-For` only from your own proxy (for example Uvicorn's `--forwarded-allow-ips`), or attackers can set the header themselves and pick any IP.

Next, a per-account token bucket in Redis. The Lua script runs atomically inside Redis, so parallel requests cannot race past it (see [race conditions](/web/business-logic-race-conditions/)):

```python
# FIXED
import time
import redis.asyncio as redis

r = redis.from_url("redis://redis:6379/0")

TOKEN_BUCKET = r.register_script("""
local key, cap, rate, now = KEYS[1], tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3])
local b = redis.call('HMGET', key, 'tokens', 'ts')
local tokens = tonumber(b[1]) or cap
local ts = tonumber(b[2]) or now
tokens = math.min(cap, tokens + (now - ts) * rate)
local allowed = 0
if tokens >= 1 then tokens = tokens - 1; allowed = 1 end
redis.call('HSET', key, 'tokens', tokens, 'ts', now)
redis.call('EXPIRE', key, math.ceil(cap / rate) * 2)
return allowed
""")

async def take_token(key: str, capacity: int, per_second: float) -> bool:
    return bool(await TOKEN_BUCKET(keys=[key], args=[capacity, per_second, time.time()]))
```

Now the login itself, with uniform responses and constant work:

```python
# FIXED
from fastapi import HTTPException
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ph = PasswordHasher()
DUMMY_HASH = ph.hash("not-a-real-password-used-for-timing")
GENERIC = "Email or password is incorrect"

@app.post("/auth/login")
@limiter.limit("20/minute")                       # per IP, loose
async def login(request: Request, body: Login):
    email = body.email.strip().lower()
    if not await take_token(f"rl:login:acct:{email}", capacity=5, per_second=5 / 900):
        await record_security_event("login_throttled", email=email, ip=request.client.host)
        raise HTTPException(429, "Too many attempts. Try again later.",
                            headers={"Retry-After": "180"})
    user = await find_user_by_email(email)
    try:
        ph.verify(user.password_hash if user else DUMMY_HASH, body.password)
        if user is None:
            raise VerifyMismatchError()
    except VerifyMismatchError:
        await record_security_event("login_failed", email=email, ip=request.client.host)
        raise HTTPException(401, GENERIC)
    return issue_session(user)

@app.post("/auth/otp/verify")
@limiter.limit("10/minute")
async def verify_otp(request: Request, user_id: int, code: str):
    if not await take_token(f"rl:otp:{user_id}", capacity=5, per_second=1 / 600):
        await invalidate_pending_otp(user_id)     # force a fresh code
        raise HTTPException(429, "Too many attempts. Request a new code.")
    if not await check_otp(user_id, code):         # constant-time compare, short expiry
        raise HTTPException(401, "Invalid code")
    return issue_session(await get_user(user_id))
```

The account bucket allows 5 attempts with a refill of 5 per 15 minutes. Unknown and known emails return the same status, message and roughly the same time, because both run Argon2. The OTP is thrown away after five wrong tries, so an attacker gets five guesses out of a million per code, not unlimited. Password reset should always answer "If an account exists, we've sent an email", whether or not it does.

### Lockout tradeoffs

A hard lockout ("account locked after 5 failures until support unlocks it") stops guessing, but it hands attackers a denial-of-service button: anyone who knows a clinician's email can lock them out before a clinic day. Prefer throttling that slows down rather than locks: growing delays, a CAPTCHA or step-up challenge after a few failures, and a notification email to the account owner. Strong defences against credential stuffing are not limits alone but MFA, [**passkeys**](/start-here/glossary/#passkey) and checking new passwords against breached-password lists. See [passwords, MFA and passkeys](/identity/passwords-mfa-passkeys/). If you use an [**identity provider**](/start-here/glossary/#identity-provider-idp), check which of these it does for you; see [identity providers](/identity/identity-providers/).

### How to test for it

Against your own local stack only:

- Per-account limit: send 10 wrong passwords for one test account in a loop with `curl`. From attempt 6 you should get 429 with `Retry-After`.
- Per-IP limit: send 30 logins for 30 different test emails. Expect 429 after 20.
- IP spoofing: repeat with a random `X-Forwarded-For` header each time. The limit must still apply.
- Parallel bypass: fire 50 concurrent attempts with `asyncio.gather` and `httpx` (as on the [race conditions page](/web/business-logic-race-conditions/)). No more than 5 should reach the password check.
- Enumeration by message: compare full responses (status, body, headers, cookies) for an unknown email and a known one. They must be identical. Do the same for signup and password reset.
- Enumeration by timing: time 100 requests of each kind and compare medians. They should be within noise.
- OTP: after 5 wrong codes, confirm the right code no longer works.

Burp Suite Intruder or OWASP ZAP's fuzzer automates these; see [Burp Suite and ZAP](/offensive/burp-zap/).

## Common mistakes

- Limiting in process memory. A Python dict counter resets on deploy and is separate in every pod, so 10 pods means 10 times the limit. Use a shared store such as Redis.
- Trusting `X-Forwarded-For` from anyone. If the app reads the first value of the header blindly, the attacker chooses their own IP and never hits the limit.
- Limiting only the login form. OTP verification, password reset, invitation codes, signup and any lookup-by-identifier endpoint need limits too.
- Fixing the message but not the timing. Uniform text with a 200 ms difference still enumerates users. Run the same expensive work on both paths.
- Hard lockouts for everyone. They turn brute force into denial of service against clinicians. Throttle, challenge and notify instead.
- No logging. Throttled and failed logins are some of the most useful security signals you have. Log them, without the password, and alert on spikes. See [logging without leaking](/data/logging-without-leaking/).

## Try it yourself

1. Run OWASP Juice Shop locally and solve its login brute-force and password reset challenges, then note which protections were missing.
2. Work through the PortSwigger Web Security Academy authentication labs, which cover username enumeration via messages and response timing and bypassing brute-force protection.
3. Add the slowapi and Redis bucket code above to a local FastAPI app with Redis in Docker, then run each test from "How to test for it" and record the results.
4. Try crAPI (run locally via Docker) and look for its OTP brute-force weakness.

## Key terms

- [**Rate limiting**](/start-here/glossary/#rate-limiting): capping how many requests a client may make per period.
- [**Token bucket**](/start-here/glossary/#token-bucket): an algorithm that allows short bursts but a fixed average rate.
- [**Brute-force attack**](/start-here/glossary/#brute-force-attack): trying many guesses until one works.
- [**Credential stuffing**](/start-here/glossary/#credential-stuffing): replaying passwords leaked from other sites.
- [**User enumeration**](/start-here/glossary/#user-enumeration): learning which accounts exist from response differences.
- [**MFA**](/start-here/glossary/#mfa): requiring a second factor beyond the password.
- [**Passkey**](/start-here/glossary/#passkey): a phishing-resistant, device-held login credential.
- [**Argon2**](/start-here/glossary/#argon2): a slow, memory-hard password hashing function.
- [**Identity provider (IdP)**](/start-here/glossary/#identity-provider-idp): a service that handles login for your app.
- [**CWE**](/start-here/glossary/#cwe): MITRE's catalogue of weakness types.

## Go deeper

- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [OWASP Credential Stuffing Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)
- [OWASP Top 10 (2021): A07 Identification and Authentication Failures](https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/)
- [PortSwigger: Authentication vulnerabilities](https://portswigger.net/web-security/authentication)
- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html)
- [NIST SP 800-63B Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [MDN: 429 Too Many Requests](https://developer.mozilla.org/en-US/docs/Web/HTTP/Status/429)
