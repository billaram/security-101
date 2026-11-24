---
title: Security testing in CI
description: A complete GitHub Actions workflow that runs tests, Semgrep, pip-audit, npm audit, gitleaks, Trivy and an OWASP ZAP baseline scan, plus how to lock down the pipeline itself.
sidebar:
  order: 6
---

Continuous integration (CI) is the robot that builds and tests every change. This page turns it into a security checkpoint for ClinicLite, and then secures the robot itself, because a CI system holds the keys to production.

:::caution[Only test what you own]
Everything on this page is for systems you own or have written permission to test. Testing someone else's system without permission is illegal in most countries. The DAST step here scans only a throwaway copy of your own app inside the CI runner.
:::

## Why it matters

An airport does not rely on pilots remembering to check the fuel. Every plane goes through the same checklist before every flight, and the plane does not leave the gate until the list is done. Nobody argues with the checklist at 6 a.m.; it is just how planes leave.

CI gives you that checklist. The scanners from [SAST, SCA and DAST](/sdlc/sast-sca-dast/) are only useful if they run every time, on every pull request, before code merges. Running checks early in the process like this is often called [**shift left**](/start-here/glossary/#shift-left): the earlier a flaw is caught, the cheaper it is to fix.

There is a second half. Your CI pipeline can push images, read [**secrets**](/start-here/glossary/#secret) and deploy to the cluster that holds [**PHI**](/start-here/glossary/#phi). That makes it one of the most attractive targets in your whole system. A pipeline that runs untrusted code with production credentials is a [**supply chain attack**](/start-here/glossary/#supply-chain-attack) waiting to happen.

## How it works

```text
 pull request opened
        |
        v
 +-------------+  +-------------+  +-------------+  +-------------+
 | tests       |  | SAST        |  | SCA         |  | secrets     |
 | pytest, npm |  | Semgrep     |  | pip-audit,  |  | gitleaks    |
 | test        |  |             |  | npm audit   |  | full history|
 +------+------+  +------+------+  +------+------+  +------+------+
        |                |                |                |
        +----------------+-------+--------+----------------+
                                 v
              +-------------------------------------+
              | image: build, then Trivy scan       |
              +------------------+------------------+
                                 v
              +-------------------------------------+
              | DAST: start app + Postgres locally  |
              | in the runner, ZAP baseline scan,   |
              | tear everything down                |
              +------------------+------------------+
                                 v
               merge allowed  -->  on main only: deploy via OIDC
```

Jobs fail the build only on findings worth stopping for, such as high-severity issues, verified secrets or a critical vulnerability with a fix available. Lower-severity findings go to a report.

The DAST job uses an [**ephemeral environment**](/start-here/glossary/#ephemeral-environment): a copy of the app that exists only for the length of the job, with fake data, inside the runner. Nothing on the internet is scanned, and nothing persists.

### Securing the pipeline itself

- *Least-privilege `GITHUB_TOKEN`.* Every job gets an automatic token. Set `permissions: contents: read` at the top, and grant more only to the job that needs it. That is [**least privilege**](/start-here/glossary/#least-privilege) for robots.
- *Pinned action SHAs.* Third-party actions run with your token. Pin each to a full commit SHA, as explained in [supply chain security](/sdlc/supply-chain/).
- *OIDC to the cloud.* Instead of storing a long-lived AWS key in GitHub secrets, the job asks GitHub for a short-lived [**OIDC**](/start-here/glossary/#openid-connect-oidc) token, and AWS (or GCP or Azure) swaps it for temporary credentials. A trust policy limits this to your repository and branch.
- *Beware `pull_request_target`.* Unlike `pull_request`, this trigger runs in the context of *your* base branch, with secrets and a write-capable token, even for pull requests from forks. If the workflow then checks out and runs the fork's code, a stranger's code runs with your secrets.

## A worked example

### The risky workflow

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE
name: ci
on: pull_request_target            # runs with secrets, even for forks
permissions: write-all             # every job can push, edit releases, etc.
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}   # the fork's code
      - run: pip install -r requirements.txt && pytest       # fork controls both
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}         # long-lived key
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
      - uses: some-user/scan-action@master                     # floating branch
```

A fork can add a `conftest.py` or a malicious package to `requirements.txt` that prints the AWS key to a server it controls. The key does not expire.

### The fixed workflow

The SHAs below are the tagged releases named in each comment at the time of writing; verify them on each action's releases page before use. Tools run from Docker images pinned by version, or from a hashed `requirements-ci.txt`.

```yaml
# FIXED
# .github/workflows/ci.yml
name: ci
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read            # default for every job; widen per job only

concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true

jobs:
  tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }
      - uses: actions/setup-python@0b93645e9fea7318ecaed2b359559ac225c90a2b # v5.3.0
        with: { python-version: "3.12" }
      - uses: actions/setup-node@39370e3970a6d050c480ffad4ff0ed4d3fdee5af # v4.1.0
        with: { node-version: "22" }
      - run: pip install --require-hashes -r api/requirements.txt
      - run: pytest -q api/tests
      - run: npm ci --prefix web && npm test --prefix web

  sast-and-deps:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }
      - uses: actions/setup-python@0b93645e9fea7318ecaed2b359559ac225c90a2b # v5.3.0
        with: { python-version: "3.12" }
      - uses: actions/setup-node@39370e3970a6d050c480ffad4ff0ed4d3fdee5af # v4.1.0
        with: { node-version: "22" }
      - run: pip install --require-hashes -r requirements-ci.txt   # semgrep, pip-audit
      - name: Semgrep (registry rules + our own rules)
        run: semgrep scan --config p/python --config p/typescript --config .semgrep/ --error
      - name: pip-audit
        run: pip-audit -r api/requirements.txt --strict
      - name: npm audit
        run: npm ci --prefix web --ignore-scripts && npm audit --prefix web --audit-level=high

  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { fetch-depth: 0, persist-credentials: false }   # full history
      - name: gitleaks
        run: |
          docker run --rm -v "$PWD:/repo" ghcr.io/gitleaks/gitleaks:v8.21.2 \
            git /repo --redact --verbose

  image:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }
      - run: docker build -t cliniclite-api:ci api/
      - name: Trivy image scan
        run: |
          docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
            aquasec/trivy:0.57.1 image --exit-code 1 --ignore-unfixed \
            --severity HIGH,CRITICAL cliniclite-api:ci

  dast:
    runs-on: ubuntu-latest
    needs: [tests]
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }
      - name: Start ephemeral ClinicLite (API + Postgres, fake data)
        run: docker compose -f compose.ci.yml up -d --build --wait
      - name: ZAP baseline scan
        run: |
          mkdir -p zap && chmod 777 zap
          docker run --rm --network host -v "$PWD/zap:/zap/wrk:rw" \
            ghcr.io/zaproxy/zaproxy:stable \
            zap-baseline.py -t http://localhost:8000 -c zap-rules.tsv -r report.html
      - name: Tear down
        if: always()
        run: docker compose -f compose.ci.yml down -v

  deploy:
    if: github.event_name == 'push' && github.ref == 'refs/heads/main'
    needs: [tests, sast-and-deps, secrets, image, dast]
    runs-on: ubuntu-latest
    environment: production          # requires reviewer approval in repo settings
    permissions:
      contents: read
      id-token: write                # allows this job only to request an OIDC token
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with: { persist-credentials: false }
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502 # v4.0.2
        with:
          role-to-assume: arn:aws:iam::111122223333:role/cliniclite-deploy
          aws-region: ap-south-1
      - run: ./scripts/deploy.sh     # temporary credentials, expire in about an hour
```

A few details worth noticing:

- `persist-credentials: false` stops `actions/checkout` from leaving the token in `.git/config`, where later steps could read it.
- `--ignore-scripts` on the audit install stops package install scripts from running in that job.
- `zap-rules.tsv` lets you mark individual ZAP rules as `FAIL`, `WARN` or `IGNORE`, so the build fails only on what you decided matters.
- The `production` environment adds a human approval gate before deploy.

### The OIDC trust policy

On the AWS side, the `cliniclite-deploy` role only trusts tokens from this repository's `production` environment:

```json
{
  "Effect": "Allow",
  "Principal": { "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" },
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {
    "StringEquals": {
      "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
      "token.actions.githubusercontent.com:sub": "repo:cliniclite/app:environment:production"
    }
  }
}
```

Because the job uses `environment: production`, the token's `sub` claim names the environment rather than the branch. A pull request from a fork can never produce that claim.

## Common mistakes

- *Using `pull_request_target` to "make secrets work for forks".* If you truly need it, never check out or run the pull request's code in that workflow. Use plain `pull_request` for anything that executes code.
- *Wildcard OIDC trust.* A condition like `repo:cliniclite/*` lets any repository in the organisation, or any branch, assume the production role. Match the exact repository and environment.
- *Injecting untrusted text into `run:`.* `run: echo "${{ github.event.pull_request.title }}"` lets a PR title become shell code. Pass it through an `env:` variable and quote it.
- *Making every finding a blocker on day one.* Teams then disable the job. Start by blocking only high-severity results and tighten over time.
- *Scanning a shared staging environment with active DAST.* Attack traffic pollutes data others rely on. Keep DAST ephemeral.
- *Self-hosted runners on public repositories.* A fork's job can run on your machine and stay there. Use GitHub-hosted runners for public code.

## Try it yourself

1. Create a new private repository with a small FastAPI app and a `compose.ci.yml` that starts it with Postgres.
2. Add the fixed workflow, adjusted to your paths, and open a pull request that adds an f-string SQL query. Watch Semgrep fail it.
3. Add a fake key like `AKIAIOSFODNN7EXAMPLE` in a commit and watch gitleaks fail the build, then remove it with a new commit and see that history scanning still finds it.
4. Remove a security header from the app and read the ZAP baseline report.
5. Run OpenSSF Scorecard or `zizmor` (a GitHub Actions linter) locally against your workflow files.

## Key terms

- [**Shift left**](/start-here/glossary/#shift-left): moving security checks earlier in development.
- [**SAST**](/start-here/glossary/#sast): scanning source code without running it.
- [**SCA**](/start-here/glossary/#sca): checking dependencies for known vulnerabilities.
- [**DAST**](/start-here/glossary/#dast): scanning a running app from outside.
- [**Ephemeral environment**](/start-here/glossary/#ephemeral-environment): a short-lived copy of the app that is destroyed after use.
- [**OpenID Connect (OIDC)**](/start-here/glossary/#openid-connect-oidc): an identity layer used here for keyless cloud login.
- [**Least privilege**](/start-here/glossary/#least-privilege): giving each identity only the access it needs.

## Go deeper

- [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)
- [OWASP CI/CD Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html)
- [OWASP ZAP project](https://owasp.org/www-project-zap/)
- [AWS: Create an OpenID Connect identity provider in IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html)
- [SLSA specification](https://slsa.dev/spec/v1.0/)
