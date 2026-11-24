---
title: SAST, SCA, secret scanning and DAST
description: What static analysis, dependency scanning, secret scanning and dynamic scanning each catch and miss, with Semgrep, Bandit, CodeQL, pip-audit, gitleaks and OWASP ZAP examples.
sidebar:
  order: 3
---

Security scanners are cheap, tireless reviewers that never get bored. This page explains the four main families, shows how to run each against ClinicLite, and is honest about what each one cannot see.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone else's system without permission is illegal in most countries. Point dynamic scanners only at your own local or staging app.
:::

## Why it matters

A building inspector has several tools. They read the blueprints for design flaws. They check the label on every boiler and wiring panel for recalls. They look for keys taped under the doormat. And they walk around the finished building, rattling doors and windows. Each check finds things the others cannot.

Software scanning works the same way:

- [**SAST**](/start-here/glossary/#sast) (static application security testing) reads your source code, like reading blueprints.
- [**SCA**](/start-here/glossary/#sca) (software composition analysis) checks your third-party packages against lists of known [**vulnerabilities**](/start-here/glossary/#vulnerability), like checking for recalls.
- [**Secret scanning**](/start-here/glossary/#secret-scanning) looks for keys and passwords committed to git, like the key under the mat.
- [**DAST**](/start-here/glossary/#dast) (dynamic application security testing) attacks the running app from outside, like rattling the doors.

A small team cannot review every line by hand. These tools give you a baseline for almost no effort, which frees human reviewers to focus on [business logic and authorization](/sdlc/secure-code-review/).

## How it works

```text
                 code on disk                      running app
  +------------+    +------------+    +---------+    +------------------+
  | your code  |    | lockfiles  |    | git     |    | http://localhost |
  +-----+------+    +-----+------+    | history |    +--------+---------+
        |                 |           +----+----+             |
        v                 v                v                  v
     SAST              SCA            secret scan           DAST
  (Semgrep,        (pip-audit,       (gitleaks,          (OWASP ZAP)
   Bandit,          npm audit,        trufflehog)
   CodeQL)          osv-scanner)
        |                 |                |                  |
        +-----------------+-------+--------+------------------+
                                  v
                      findings: triage, fix, or suppress with a reason
```

*SAST* parses code into a tree and looks for patterns, or follows data from a *source* (user input) to a *sink* (a SQL call). This is called [**taint analysis**](/start-here/glossary/#taint-analysis). It needs no running app, so it is fast and runs on every pull request.

*SCA* reads your lockfiles, lists every package and version, and looks each one up in a vulnerability database such as OSV or the GitHub Advisory Database, matching by [**CVE**](/start-here/glossary/#cve) or advisory ID. It knows nothing about your code, only what you installed.

*Secret scanning* runs regular expressions and entropy checks (how random a string looks) over files and every commit in history. Some tools then *verify* a candidate by trying it against the provider's API.

*DAST* sends real HTTP requests, spidering pages and probing for missing headers, reflected input and error leaks. It sees what an outside attacker sees, but nothing inside.

Every tool produces [**false positives**](/start-here/glossary/#false-positive): findings that are not real problems. Treat findings as leads to triage, not verdicts.

## A worked example

### SAST with a custom Semgrep rule

Generic rules are a good start. The real power of Semgrep is writing rules for *your* mistakes. Suppose a reviewer found SQL built with f-strings in ClinicLite. Here is the kind of code to stop:

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from sqlalchemy import text

def find_patient(db, name: str):
    # ruleid: cliniclite-sqlalchemy-text-fstring
    return db.execute(text(f"SELECT * FROM patients WHERE name = '{name}'")).all()
```

And the fix, which the rule must not flag:

```python
# FIXED
from sqlalchemy import text

def find_patient(db, name: str, clinic_id: int):
    # ok: cliniclite-sqlalchemy-text-fstring
    return db.execute(
        text("SELECT id, name FROM patients WHERE name = :n AND clinic_id = :c"),
        {"n": name, "c": clinic_id},
    ).all()
```

Save the rule as `.semgrep/cliniclite.yml`:

```yaml
rules:
  - id: cliniclite-sqlalchemy-text-fstring
    languages: [python]
    severity: ERROR
    message: >-
      SQL built with an f-string inside text(). Use bound parameters
      such as :name and pass values as a dict.
    pattern-either:
      - pattern: sqlalchemy.text(f"...")
      - pattern: text(f"...")
    metadata:
      cwe: "CWE-89: SQL Injection"
```

The `# ruleid:` and `# ok:` comments turn the example file into a test. Put both files side by side and run:

```sh
semgrep --test .semgrep/                     # checks the rule against annotated examples
semgrep --config .semgrep/ --config p/python --error app/
```

### SAST with Bandit and CodeQL

Bandit is a Python-only scanner with built-in checks such as `subprocess` with `shell=True`, hard-coded passwords and SQL built from strings.

```sh
pip install bandit
bandit -r app/ -ll          # -ll: report medium severity and above
```

CodeQL builds a database of your code and runs deep taint queries across files. It is free for public repositories on GitHub and usually runs through GitHub code scanning. Locally:

```sh
codeql database create cl-db --language=python --source-root=.
codeql database analyze cl-db codeql/python-queries \
  --format=sarif-latest --output=codeql.sarif
```

### SCA with pip-audit, npm audit and osv-scanner

```sh
pip-audit -r requirements.txt                # Python, uses PyPI and OSV advisories
npm audit --audit-level=high                 # Next.js frontend, fails on high or critical
osv-scanner scan source -r .                 # all ecosystems at once (osv-scanner v2 syntax)
```

A finding names the package, the installed version, the advisory and the first fixed version. The fix is usually to upgrade, regenerate the lockfile and rerun the tests. [Supply chain security](/sdlc/supply-chain/) covers lockfiles in depth.

### Secret scanning with gitleaks and trufflehog

```sh
gitleaks git -v .                            # scan full git history (gitleaks v8.19+)
gitleaks dir -v .                            # scan working tree, including untracked files
trufflehog git file://. --results=verified   # only report secrets that still work
```

If either finds a live key, stop and follow the [leaked-secret response](/sdlc/secrets-management/). Deleting the line is not enough; the secret is in history.

### DAST with an OWASP ZAP baseline scan

Run ClinicLite locally on port 3000, then:

```sh
docker run --rm -v "$(pwd)":/zap/wrk:rw -t ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://host.docker.internal:3000 -r zap-report.html
```

The *baseline* scan spiders the site for a minute and only *passively* inspects responses: missing [**Content Security Policy**](/start-here/glossary/#content-security-policy-csp), cookies without `HttpOnly` or `SameSite`, server version banners, and similar. It does not send attack payloads, which makes it safe for CI. ZAP's full scan does attack, so use it only on a disposable environment. See [using Burp or ZAP against a local lab](/offensive/burp-zap/) for hands-on use.

### What each catches and misses

| Tool | Family | Good at catching | Misses |
|---|---|---|---|
| Semgrep | SAST | Your own bad patterns via custom rules; fast on every PR | Logic needing deep cross-file flow; anything you did not write a rule for |
| Bandit | SAST | Common Python foot-guns: `shell=True`, `pickle`, weak hashes | Framework-specific bugs; anything outside Python |
| CodeQL | SAST | Source-to-sink injection across files and functions | Missing authorization checks; slower, needs setup |
| pip-audit, npm audit, osv-scanner | SCA | Known vulnerable package versions | Malicious new packages with no advisory yet; whether the bug is reachable |
| gitleaks, trufflehog | Secrets | Keys and tokens in files and history | Secrets in images, logs or chat; custom formats without a rule |
| ZAP baseline | DAST | Missing headers, insecure cookies, info leaks | Anything behind login unless configured; IDOR; business logic |

The biggest gap in *every* row is authorization. No scanner knows that patient 12 must not read patient 13's labs. That stays a human job, backed by tests.

## Common mistakes

- *Turning everything on, then ignoring it.* A thousand unread findings is worse than ten triaged ones. Start with high-severity rules and fail the build only on those.
- *Suppressing without a reason.* Use `# nosemgrep: rule-id` or `# nosec` with a comment saying why, so the next reviewer can judge it.
- *Scanning only the main branch.* Findings are cheapest at pull request time. Run scanners on every PR; see [security testing in CI](/sdlc/security-in-ci/).
- *Believing "no findings" means secure.* Scanners only find what they know to look for. A clean report is a floor, not a ceiling.
- *Running a full active DAST scan against production.* Attack payloads can create junk records or trigger alerts. Use the baseline scan, or a throwaway environment.

## Try it yourself

1. Run OWASP Juice Shop locally: `docker run --rm -p 3000:3000 bkimminich/juice-shop`.
2. Run the ZAP baseline command above against it and read `zap-report.html`.
3. Clone the Juice Shop source and run `npm audit` and `osv-scanner scan source -r .` on it.
4. In your own FastAPI toy app, add the vulnerable `find_patient`, write the Semgrep rule, and confirm `semgrep --test` passes.
5. Commit a fake key such as `AKIAIOSFODNN7EXAMPLE` (AWS's documented example) to a scratch repo and watch gitleaks catch it.

## Key terms

- [**SAST**](/start-here/glossary/#sast): scanning source code without running it.
- [**SCA**](/start-here/glossary/#sca): checking third-party packages for known flaws.
- [**DAST**](/start-here/glossary/#dast): probing a running app from the outside.
- [**Secret scanning**](/start-here/glossary/#secret-scanning): finding credentials in code and history.
- [**Taint analysis**](/start-here/glossary/#taint-analysis): following untrusted data from source to sink.
- [**False positive**](/start-here/glossary/#false-positive): a finding that is not a real problem.
- [**CVE**](/start-here/glossary/#cve): a public ID for a known vulnerability.

## Go deeper

- [OWASP Source Code Analysis Tools](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [OWASP Vulnerability Scanning Tools](https://owasp.org/www-community/Vulnerability_Scanning_Tools)
- [OWASP Dependency-Check project](https://owasp.org/www-project-dependency-check/)
- [OWASP DevSecOps Guideline](https://owasp.org/www-project-devsecops-guideline/)
- [CWE Top 25 Most Dangerous Software Weaknesses](https://cwe.mitre.org/top25/)
