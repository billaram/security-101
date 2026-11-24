---
title: Secrets management
description: Where API keys and passwords should live, the traps of .env files, using AWS Secrets Manager, GCP Secret Manager or HashiCorp Vault, and exactly what to do when a secret leaks.
sidebar:
  order: 5
---

Every app has a handful of values that act like master keys: database passwords, API keys, signing keys. This page covers where those values should live, how they get into ClinicLite at runtime, and the order of operations when one escapes.

## Why it matters

A hotel does not print the master key code on the welcome brochure, and it does not leave a copy taped inside every room. Keys live in a locked cabinet, staff sign them out, and when one goes missing the locks are changed *before* anyone starts searching the laundry for it.

A [**secret**](/start-here/glossary/#secret) is any value that grants access: the Postgres password, the LLM provider API key, the video vendor's [**webhook**](/start-here/glossary/#webhook) signing key, a JWT signing key. Whoever holds it *is* ClinicLite as far as the other system is concerned. A leaked database password is not "a bug"; it is direct read access to every patient's [**PHI**](/start-here/glossary/#phi).

Secrets leak in boring ways: committed to git, baked into a Docker image, printed in a log, pasted in a chat, bundled into frontend JavaScript. Good secrets management makes those mistakes hard and limits the damage when one happens anyway.

## How it works

### Why .env files are a trap

An [**environment variable**](/start-here/glossary/#environment-variable) is a named value the operating system passes to a process when it starts, like `DATABASE_URL`. A `.env` file is a convenience: a text file of those values that a library loads at startup. That is fine on a laptop with fake values. The trouble starts when the same file holds real production values, because text files get copied everywhere: into git, into `COPY . .` in a Dockerfile, into backups and into screenshares.

Next.js adds a sharper trap. Any variable whose name starts with `NEXT_PUBLIC_` is inlined into the JavaScript sent to every browser. Name a server key that way and you have published it.

### Use a secrets manager

A [**secrets manager**](/start-here/glossary/#secrets-manager) is a service built to be that locked key cabinet. AWS Secrets Manager, GCP Secret Manager and HashiCorp Vault all give you:

- *Central storage*, with [**encryption at rest**](/start-here/glossary/#encryption-at-rest) through a [**key management service**](/start-here/glossary/#key-management-service-kms).
- *Access control per secret*, so the API pod can read the database password but the frontend cannot. That is [**least privilege**](/start-here/glossary/#least-privilege) applied to keys.
- *An access log*, so you can answer "who read this secret, and when?"
- *Versioning and* [**secret rotation**](/start-here/glossary/#secret-rotation): replacing a secret with a new value on a schedule or on demand, ideally without downtime.

Vault can also issue *dynamic secrets*: a fresh Postgres user created per pod, valid for an hour, then dropped. A leaked credential that expires in an hour is a much smaller problem.

### How secrets reach the app

```text
 +----------------------+   1. pod starts with an identity, no stored key
 | Kubernetes pod       |      (workload identity / IRSA / GKE WI)
 | FastAPI container    | ------------------------------------------+
 +----------+-----------+                                           |
            ^                                                       v
            |  3. value held in memory, or in a       +--------------------------+
            |     tmpfs file mounted read-only        | Secrets manager          |
            +-----------------------------------------| (AWS SM / GCP SM / Vault)|
               2. IAM policy allows read of           +--------------------------+
                  cliniclite/prod/db only                 access logged
```

The key idea is [**workload identity**](/start-here/glossary/#workload-identity): the cloud recognises the pod itself through its Kubernetes [**service account**](/start-here/glossary/#service-account), so there is no "key to fetch the keys" sitting in a file. See [cloud IAM](/cloud/cloud-iam/). Two common delivery routes are the app calling the manager's SDK at startup, or a cluster add-on (External Secrets Operator, or the Secrets Store CSI Driver) syncing the value into a Kubernetes Secret or a mounted file.

## A worked example

### The leaky setup

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sh
# VULNERABLE
# .env (committed to git, copied into the image by "COPY . .")
DATABASE_URL=postgresql://cliniclite:Pr0d-P4ss@db.internal:5432/cliniclite
LLM_API_KEY=sk-live-8c1d...
NEXT_PUBLIC_VIDEO_API_SECRET=vs_live_2b7e...   # shipped to every browser
```

Three leaks in three lines: the file is in git history forever, it is inside every image layer, and the video secret is in the public JavaScript bundle.

### The fixed setup

```sh
# FIXED
# .gitignore and .dockerignore both contain:
.env
.env.*
!.env.example
# .env.example (committed) documents names only, with harmless local values:
DATABASE_URL=postgresql://dev:dev@localhost:5432/cliniclite_dev
LLM_API_KEY=
VIDEO_API_SECRET=
```

In production, the API fetches its secrets from AWS Secrets Manager using its workload identity:

```python
# FIXED
# app/secrets.py
import json
from functools import lru_cache
import boto3

@lru_cache(maxsize=None)
def get_secret(secret_id: str) -> dict:
    client = boto3.client("secretsmanager")
    resp = client.get_secret_value(SecretId=secret_id)
    return json.loads(resp["SecretString"])

db = get_secret("cliniclite/prod/db")  # {"username": "...", "password": "..."}
```

On GCP the equivalent call is `secretmanager.SecretManagerServiceClient().access_secret_version(name="projects/cliniclite-prod/secrets/db-password/versions/latest")`, and with Vault it is a read from a KV path or a request for a dynamic database credential. The video secret moves to a server-only variable, and the browser asks the Next.js server for a short-lived room token instead of ever seeing the secret.

### A secret leaked: the response

Say gitleaks flags the committed `LLM_API_KEY` in a public fork. Order matters. Treat it as a small [**incident response**](/start-here/glossary/#incident-response).

1. *Revoke or rotate first.* Assume the secret is already copied; bots scrape public repositories within minutes. Create a new key at the provider, deploy it, then disable the old one. Rewriting history first only wastes the minutes that matter.

   ```sh
   # example for a leaked AWS access key belonging to the CI user
   aws iam create-access-key --user-name cliniclite-ci          # new key, store in the manager
   aws iam update-access-key --user-name cliniclite-ci \
     --access-key-id AKIAEXAMPLEOLDKEY --status Inactive        # old key stops working now
   aws secretsmanager rotate-secret --secret-id cliniclite/prod/db   # if the DB password leaked
   ```

2. *Then clean history.* Remove the file from every commit so it stops spreading, and so scanners stay quiet:

   ```sh
   git filter-repo --path .env --invert-paths   # or --replace-text with a list of values
   git push --force --all && git push --force --tags
   ```

   Tell collaborators to re-clone, and ask your Git host to purge cached views if the repository was public. History cleanup is hygiene, not a fix: the old value must already be dead.

3. *Then audit usage.* Check the provider's logs for the window between the leak and revocation. For AWS that is CloudTrail; for the LLM key it is the provider's usage dashboard; for Postgres it is connection logs and the [**audit log**](/start-here/glossary/#audit-log).

   ```sh
   aws cloudtrail lookup-events \
     --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=AKIAEXAMPLEOLDKEY \
     --start-time 2026-11-20T00:00:00Z
   ```

   If anything touched PHI, escalate to your full [incident response process](/detection/incident-response/), which may include breach notification duties.

4. *Finally, prevent a repeat.* Add a pre-commit gitleaks hook and a CI secret scan (see [security in CI](/sdlc/security-in-ci/)), and write a short note on what happened.

## Common mistakes

- *Deleting the line and calling it fixed.* The value is still in git history, forks, CI caches and anyone's clone. Rotate first, always.
- *One shared secret for every environment.* If dev and prod share a key, a dev laptop leak is a prod incident. Give each environment its own secrets; see [environment separation](/cloud/environment-separation/).
- *Kubernetes Secrets treated as a vault.* By default they are only base64-encoded in etcd. Enable encryption at rest for etcd and restrict who can `get secrets` with RBAC.
- *Secrets in logs and error pages.* Printing settings at startup or dumping request headers leaks tokens. See [logging without leaking](/data/logging-without-leaking/).
- *Never-rotated keys.* A key that has never been rotated is one nobody knows how to rotate. Practise on a calm day.

## Try it yourself

1. Run `gitleaks git -v .` and `gitleaks dir -v .` on your own repository and fix anything real.
2. Search your Next.js code for `NEXT_PUBLIC_` and confirm none of those values is sensitive. Build the app and grep `.next/static` for a known secret value.
3. Start a local Vault dev server (`vault server -dev`), store a fake database password with `vault kv put secret/cliniclite/db password=localonly`, and read it from a small Python script using the `hvac` library.
4. Rehearse the leak drill: create a throwaway key in a sandbox account, commit it to a private scratch repo, then time yourself revoking, cleaning and auditing.

## Key terms

- [**Secret**](/start-here/glossary/#secret): a value that grants access to something.
- [**Secrets manager**](/start-here/glossary/#secrets-manager): a service that stores, controls and logs access to secrets.
- [**Secret rotation**](/start-here/glossary/#secret-rotation): replacing a secret with a new value.
- [**Environment variable**](/start-here/glossary/#environment-variable): a named value passed to a process at start.
- [**Workload identity**](/start-here/glossary/#workload-identity): letting cloud services recognise a pod without stored keys.
- [**Key management service**](/start-here/glossary/#key-management-service-kms): a managed service for encryption keys.
- [**Incident response**](/start-here/glossary/#incident-response): the planned way you handle a security event.

## Go deeper

- [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [AWS Secrets Manager User Guide](https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html)
- [GCP Secret Manager documentation](https://cloud.google.com/secret-manager/docs)
- [Kubernetes: Good practices for Kubernetes Secrets](https://kubernetes.io/docs/concepts/security/secrets-good-practices/)
- [Next.js: Environment variables](https://nextjs.org/docs/app/building-your-application/configuring/environment-variables)
