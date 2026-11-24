---
title: Using Burp Suite or OWASP ZAP against a local lab
description: Set up an intercepting proxy against OWASP Juice Shop in Docker, then intercept, replay and fuzz requests, and automate a ZAP baseline scan.
sidebar:
  order: 3
---

An intercepting proxy lets you pause, read and rewrite every request your browser sends. It is the
single most useful tool in web security testing. This page walks you through Burp Suite Community
Edition and OWASP ZAP, step by step, against a deliberately vulnerable app running on your own laptop.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone
else's system without permission is illegal in most countries. Every target on this page is OWASP
Juice Shop or your own app, running locally.
:::

## Why it matters

Think of your browser and your server as two people passing notes through a mail slot. Normally you
only see the polished letter the browser shows you. A proxy is like standing at the mail slot with a
pen: you can read each note, change a word, and send it on, or send the same note ten times with
small changes.

That matters because attackers never use your frontend the way you designed it. Your Next.js form
may only offer "Dr. Mehta" in a dropdown, but an attacker can send any clinician ID they like. Your
UI may hide the "delete" button for patients, but the `DELETE` request still exists. An
[**intercepting proxy**](/start-here/glossary/#intercepting-proxy) shows you your app the way an
attacker sees it: as raw HTTP requests that can be edited freely.

Both tools are legal to download and use. Using them against systems you are not authorized to test
is not. Laws such as the US CFAA, the UK Computer Misuse Act and India's IT Act 2000 make no
exception for "I was only looking". Keep every target on this page on `localhost`.

## How it works

```text
  +-----------+      +-------------------------+      +--------------------------+
  |  Browser  | ---> |  Proxy (Burp or ZAP)    | ---> |  Juice Shop in Docker    |
  |           | <--- |  127.0.0.1:8080         | <--- |  http://localhost:3000   |
  +-----------+      |  - Intercept (pause)    |      +--------------------------+
                     |  - History (log)        |
                     |  - Repeater (replay)    |
                     |  - Intruder/Fuzzer      |
                     +-------------------------+
```

The proxy listens on `127.0.0.1:8080`. Your browser is configured to send traffic through it. For
HTTPS sites, the proxy creates its own [**certificate authority**](/start-here/glossary/#certificate-authority-ca)
so it can decrypt and re-encrypt traffic; that is why you install its certificate in a *testing*
browser only. For our local lab over plain HTTP, no certificate is needed.

The core features are the same in both tools:

- Intercept pauses each request so you can edit it before it is sent.
- History records every request and response for later reading.
- Repeater (Burp) or Requester (ZAP) lets you edit one request and resend it as often as you want.
- Intruder (Burp) or Fuzzer (ZAP) sends many variations of a request, swapping a marked position
  with values from a list. This is [**fuzzing**](/start-here/glossary/#fuzzing). Burp Community
  Edition throttles Intruder, so ZAP's Fuzzer is often handier for free use.
- Scanners. ZAP includes a passive scanner (reads traffic) and an active scanner (sends attacks).
  Automated scanning of a running app is called [**DAST**](/start-here/glossary/#dast).

## A worked example

### Step 1: start the lab

```sh
docker network create zaplab
docker run --rm -d --name juice --network zaplab -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

Binding to `127.0.0.1` means only your machine can reach Juice Shop. Open `http://localhost:3000`
to confirm it loads.

### Step 2: set up the proxy

Burp Suite Community Edition:

1. Install and start Burp, choose "Temporary project" and "Use Burp defaults".
2. Go to Proxy, then Intercept, and click "Open browser". Burp's built-in Chromium is already wired to the proxy.
3. Browse to `http://localhost:3000`. Turn "Intercept" off while you click around; requests still appear in HTTP history.

OWASP ZAP:

1. Install and start ZAP. Choose "No, I do not want to persist this session".
2. Click "Manual Explore", enter `http://localhost:3000`, pick Firefox or Chrome, and "Launch Browser".
3. In the Sites tree, right-click `http://localhost:3000` and choose "Include in Context". Then use the target icon to show only in-scope traffic.

### Step 3: intercept and edit a login

Turn intercept on and log in to Juice Shop with any email and password. The paused request looks like:

```http
POST /rest/user/login HTTP/1.1
Host: localhost:3000
Content-Type: application/json

{"email":"test@example.com","password":"wrongpassword"}
```

Change the email to `' OR 1=1--` and forward it. Juice Shop deliberately builds its login SQL by
string concatenation, so you are logged in as the first user, the administrator. This is
[**SQL injection**](/start-here/glossary/#sql-injection), explained fully on the
[injection page](/web/injection/).

### Step 4: replay with Repeater

After logging in as a normal user you created, add an item to your basket. In history, find a request
like `GET /rest/basket/6` with an `Authorization: Bearer ...` header. Send it to Repeater (right-click,
"Send to Repeater"). Change `6` to `1` and click Send. If you see another user's basket, you have
found an [**IDOR**](/start-here/glossary/#idor): the server trusted the ID without checking ownership.
In ClinicLite, the same pattern on `/appointments/{id}` would expose a different patient's visit.

### Step 5: fuzz a parameter

In ZAP, right-click the search request (`GET /rest/products/search?q=apple`) and choose "Attack", then
"Fuzz". Highlight `apple`, click "Add", and choose a built-in payload list such as the File Fuzzers
injection lists. Start the fuzzer and sort results by response size or status code. Responses that
differ from the rest, such as a 500 error showing a database message, are where to look closer.
Keep the thread count low; even local apps can fall over.

### Step 6: automate a ZAP baseline scan

A baseline scan spiders the target and runs passive checks only, so it is gentle. The common mistake
is a scan plan that is not limited to your own target.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE: ZAP automation plan with an unlimited scope and an active scan
env:
  contexts:
    - name: lab
      urls: ["http://juice:3000"]
      includePaths: [".*"]          # matches ANY site the spider finds links to
jobs:
  - type: spider
    parameters: { context: lab, maxDuration: 30 }
  - type: activeScan                # sends real attack payloads
    parameters: { context: lab }
```

`includePaths: [".*"]` lets the spider follow links to third-party sites (CDNs, social media, a
vendor's API) and the active scan would then attack them. That is unauthorized testing of systems
you do not own, launched by accident.

```yaml
# FIXED: plan.yaml, scoped to the local lab, passive checks, with a report
env:
  contexts:
    - name: lab
      urls: ["http://juice:3000"]
      includePaths: ["http://juice:3000.*"]
      excludePaths: ["http://juice:3000/rest/user/logout.*"]
  parameters:
    failOnError: true
    progressToStdout: true
jobs:
  - type: spider
    parameters: { context: lab, maxDuration: 2 }
  - type: passiveScan-wait
    parameters: { maxDuration: 5 }
  - type: report
    parameters:
      template: traditional-html
      reportDir: /zap/wrk
      reportFile: zap-report
```

Run it in Docker on the same private network:

```sh
docker run --rm --network zaplab -v "$(pwd)":/zap/wrk:rw \
  ghcr.io/zaproxy/zaproxy:stable zap.sh -cmd -autorun /zap/wrk/plan.yaml
```

Or use the packaged baseline script, which does much the same in one line:

```sh
docker run --rm --network zaplab -v "$(pwd)":/zap/wrk:rw \
  ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://juice:3000 -r baseline.html
```

Open `zap-report.html` or `baseline.html`. Expect missing security headers, cookie flag warnings and
information leaks. The [security misconfiguration page](/web/security-misconfiguration/) explains how
to fix each, and [security testing in CI](/sdlc/security-in-ci/) shows how to run this against your
own staging build on every merge.

## Common mistakes

- Leaving the system proxy on. If you point your everyday browser at Burp, your banking and email go through it too. Use the tool's built-in browser or a separate browser profile.
- Installing the proxy CA in your main browser or OS trust store. Anyone with that CA key could intercept your real traffic. Install it only in a disposable testing profile.
- Scanning without a scope. Spiders follow links. Always define a context or target scope so tools ignore everything that is not yours.
- Running active scans against production. Active scans submit forms, create records and can delete data. Run them against local or staging copies with synthetic data.
- Trusting scanner output blindly. Scanners report false positives and miss logic flaws such as IDOR. Confirm each finding by hand in Repeater.
- Binding the lab to all interfaces. `-p 3000:3000` exposes Juice Shop to your coffee-shop Wi-Fi. Use `-p 127.0.0.1:3000:3000`.

## Try it yourself

Work through these in Juice Shop on your own machine:

1. Complete steps 1 to 4 above. Juice Shop has a hidden score board; find it by reading the JavaScript bundle in your proxy history (hint: search for "score").
2. Use Repeater to change the `quantity` of a basket item to a negative number. What happens to the total? This is a business logic flaw, covered in [business logic and race conditions](/web/business-logic-race-conditions/).
3. Run the FIXED automation plan and read every alert in the report. For each, write one sentence on whether ClinicLite would have the same issue.
4. Point ZAP at your *own* app running on `localhost` and repeat the baseline scan. Compare the results.
5. Clean up: `docker stop juice && docker network rm zaplab`.

PortSwigger's free Web Security Academy labs are another safe target: they are hosted specifically
for you to attack with Burp.

## Key terms

- [**Intercepting proxy**](/start-here/glossary/#intercepting-proxy): a tool between browser and server that lets you view and modify traffic.
- [**Fuzzing**](/start-here/glossary/#fuzzing): sending many unexpected or malformed inputs to find crashes and odd behaviour.
- [**DAST**](/start-here/glossary/#dast): testing a running application from the outside by sending it requests.
- [**SQL injection**](/start-here/glossary/#sql-injection): untrusted input changing the meaning of a database query.
- [**IDOR**](/start-here/glossary/#idor): accessing another user's object by changing an identifier.
- [**Certificate authority**](/start-here/glossary/#certificate-authority-ca): an entity whose signature makes browsers trust a TLS certificate.
- [**OWASP**](/start-here/glossary/#owasp): the open community that publishes ZAP, Juice Shop and many security guides.

## Go deeper

- [OWASP ZAP project page](https://owasp.org/www-project-zap/)
- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
