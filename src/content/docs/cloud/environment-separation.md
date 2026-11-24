---
title: "Environment separation: dev, staging and prod"
description: Why dev, staging and production need separate cloud accounts, credentials and data, and the configuration mistakes (CORS, redirect URIs, debug flags, feature flags) that quietly cross the line.
sidebar:
  order: 7
---

Most teams have a dev, a staging and a production environment. Far fewer keep them truly apart. This page explains what "separate" should mean, and walks through a real-looking config diff where development settings leaked into production.

## Why it matters

A teaching hospital has a skills lab where students practise on mannequins. Mistakes there are expected and harmless. Now imagine the lab shares a door with the intensive care unit, uses the same medicine cabinet, and some of the "mannequins" are real patients. The lab's relaxed rules suddenly become dangerous.

Software environments are the same. Development is where you are supposed to be careless: debug mode on, everyone an admin, `localhost` allowed everywhere. That is fine only if nothing in dev can touch production. [**Environment separation**](/start-here/glossary/#environment-separation) is keeping the lab and the ICU apart: separate accounts, separate credentials, separate data, and configuration that cannot leak across.

When separation fails, a mistake in the least protected environment becomes a production incident. A developer's laptop malware steals a staging key that also works in prod. A staging database restored from a prod backup leaks real patients' [**PHI**](/start-here/glossary/#phi). A redirect URL left over from local testing lets an attacker complete a sign-in flow on a page they control.

## How it works

Separation has four layers. Each one limits the [**blast radius**](/start-here/glossary/#blast-radius), meaning how much damage one failure can cause.

### 1. Separate accounts or projects

The strongest wall a cloud offers is the account boundary. On AWS that is a separate AWS account per environment, grouped with AWS Organizations; on Google Cloud, a separate project (inside folders); on Azure, a separate subscription. IAM permissions, quotas, networks and billing are all scoped to that boundary, so an admin in dev is nobody in prod.

```text
                     +------------------------------+
                     |  Organization (management)   |
                     |  SSO, org policies, billing  |
                     +---------------+--------------+
          +-------------+------------+-------------+--------------+
          |             |                          |              |
   +------v-----+ +-----v------+            +------v-----+ +------v-------+
   | dev        | | staging    |            | prod       | | security /   |
   | account    | | account    |            | account    | | log archive  |
   | synthetic  | | synthetic  |            | real PHI   | | CloudTrail,  |
   | data, wide | | data, prod-|            | few humans,| | read-only to |
   | dev access | | like config|            | CI deploys | | most people  |
   +------------+ +------------+            +------------+ +--------------+
      own VPC,       own VPC,                  own VPC,
      own keys       own keys                  own KMS keys
```

Organization-wide guardrails (AWS service control policies, Google Cloud organization policies, Azure Policy) apply to every account below them: for example "no one may disable CloudTrail" or "resources only in approved regions".

### 2. Separate credentials

Every [**secret**](/start-here/glossary/#secret) should exist once per environment: database passwords, JWT signing keys, Clerk secret keys, LLM API keys, webhook signing secrets. If staging and prod share a JWT signing key, a [**token**](/start-here/glossary/#token) minted in staging is valid in prod. Humans should get far less access in prod than in dev, ideally read-only by default with time-limited elevation for emergencies. That applies [**least privilege**](/start-here/glossary/#least-privilege) per environment.

### 3. Separate data

Production data stays in production. Dev and staging use synthetic data (generated fake patients; the Synthea project produces realistic synthetic FHIR records) or properly [**de-identified**](/start-here/glossary/#de-identification) extracts. Copying a prod backup into staging moves PHI into an environment with weaker controls, more people, and often no [**audit log**](/start-here/glossary/#audit-log) anyone reads.

### 4. Configuration that can't cross

The subtle failures are in config. Settings that are correct for dev become [**vulnerabilities**](/start-here/glossary/#vulnerability) in prod:

- [**CORS**](/start-here/glossary/#cors) rules. If prod's API allows the [**origin**](/start-here/glossary/#origin) `http://localhost:3000` with credentials, any page served from a victim's own machine on that port (a malicious dev tool, a compromised local package) can call the API as the logged-in clinician.
- [**Redirect URIs**](/start-here/glossary/#redirect-uri). In [**OAuth 2.0**](/start-here/glossary/#oauth-20) and OIDC, the identity provider sends the authorization code to a registered redirect URI. A prod client that also allows `http://localhost/callback` or a wildcard lets codes land somewhere you don't control.
- Debug flags. FastAPI's `debug=True`, Next.js development builds and verbose SQL logging leak stack traces, settings and query text.
- [**Feature flags**](/start-here/glossary/#feature-flag). Flags switch code paths on and off at run time. A flag like `allow_impersonation` or `skip_mfa_for_testing` that is "only on in staging" is one wrong toggle away from prod.

## A worked example

ClinicLite keeps one settings file per environment. During a busy release week, someone copied dev's values into prod to fix a sign-in bug. Here is the diff a reviewer should have caught.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```diff
# VULNERABLE: config/prod.yaml after the "quick fix"
 env: prod
-debug: false
+debug: true
 database_url_secret: prod/cliniclite-api/database-url
-jwt_signing_key_secret: prod/cliniclite-api/jwt-key
+jwt_signing_key_secret: shared/cliniclite/jwt-key        # same key as staging
 cors_origins:
   - https://app.cliniclite.example
+  - http://localhost:3000
+  - "*"
 oidc_redirect_uris:
   - https://app.cliniclite.example/auth/callback
+  - http://localhost:3000/auth/callback
 feature_flags:
   visit_summary_llm: true
-  skip_mfa_for_testing: false
+  skip_mfa_for_testing: true
```

Five problems in twelve lines: debug output in prod, a signing key shared with staging, CORS open to localhost and to everyone, a localhost redirect URI, and MFA switched off. Each looks harmless alone in a hurried review.

The fix has two parts: correct config, and code that refuses to start with dangerous prod settings. Here is the corrected file:

```yaml
# FIXED: config/prod.yaml
env: prod
debug: false
database_url_secret: prod/cliniclite-api/database-url
jwt_signing_key_secret: prod/cliniclite-api/jwt-key
cors_origins:
  - https://app.cliniclite.example
oidc_redirect_uris:
  - https://app.cliniclite.example/auth/callback
feature_flags:
  visit_summary_llm: true
```

And here are the guardrails, using pydantic-settings so a bad prod config fails at startup instead of in an incident:

```python
# FIXED: settings.py -- prod refuses unsafe configuration
from typing import Literal

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_ONLY_FLAGS = {"skip_mfa_for_testing", "allow_impersonation", "seed_fake_patients"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CLINICLITE_")

    env: Literal["dev", "staging", "prod"]
    debug: bool = False
    jwt_signing_key_secret: str
    cors_origins: list[str]
    oidc_redirect_uris: list[str]
    feature_flags: dict[str, bool] = {}

    @model_validator(mode="after")
    def prod_guardrails(self) -> "Settings":
        if self.env != "prod":
            return self
        problems = []
        if self.debug:
            problems.append("debug must be false in prod")
        if not self.jwt_signing_key_secret.startswith("prod/"):
            problems.append("prod must use a prod-only signing key")
        for url in self.cors_origins + self.oidc_redirect_uris:
            if url == "*" or not url.startswith("https://") or "localhost" in url \
                    or "127.0.0.1" in url:
                problems.append(f"unsafe origin or redirect URI in prod: {url}")
        for flag in DEV_ONLY_FLAGS & {k for k, v in self.feature_flags.items() if v}:
            problems.append(f"dev-only feature flag enabled in prod: {flag}")
        if problems:
            raise ValueError("; ".join(problems))
        return self


settings = Settings()
app = FastAPI(debug=settings.debug)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)
```

Two more layers back this up. First, the identity provider's prod application is a separate client from the dev one, so its allowed redirect URIs are configured separately, and dev's `localhost` entries never exist there. Second, the prod settings file is protected in git with a CODEOWNERS rule, so any change needs review from a named owner.

## Common mistakes

- One cloud account for everything. Tagging resources `env=prod` is not a wall. Anyone with broad IAM rights in the account can touch every environment.
- Refreshing staging from a prod backup. It is the fastest way to get realistic data, and the fastest way to put PHI where it doesn't belong. Use synthetic data, or a de-identification pipeline reviewed like production code.
- Shared "service" credentials. A single LLM API key or SMTP password for all environments means a leak in dev is a leak in prod, and you can't rotate one without breaking the others.
- Staging that isn't prod-like. If staging has no WAF, no NetworkPolicy and no Pod Security, it can't catch the bugs those controls cause, and it becomes the easy way in.
- Wildcard CORS with credentials. Browsers reject `*` together with credentials, so frameworks often "helpfully" reflect any request origin instead, which is worse. Always list exact origins.
- Feature flags as a security control. A flag that hides an admin page in the UI doesn't stop the API from serving it. Security decisions belong in server-side [**authorization**](/start-here/glossary/#authorization), not in flags.
- CI deploying everywhere with one role. Give the pipeline a separate deploy role per account, and require approval for the prod one.

## Try it yourself

1. Write down every secret your app uses. For each, check whether dev, staging and prod use different values. Any "same" is a task for this week.
2. Save the `Settings` class above with a tiny `main.py`. Start it with `CLINICLITE_ENV=prod CLINICLITE_CORS_ORIGINS='["http://localhost:3000"]'` plus the other required variables, and confirm it refuses to start. Then fix the values until it starts.
3. Run the app locally on two ports. From a page on `http://localhost:3001`, call the API on `http://localhost:8000` with `fetch(..., { credentials: "include" })`. Watch the browser block it until you add that origin to CORS, then remove it again.
4. In your identity provider's dashboard (Clerk, Auth0 or similar), list the redirect URIs and allowed origins on your production application. Remove anything that is `http://`, `localhost` or a wildcard.
5. Generate 100 synthetic patients with Synthea and load them into a local HAPI FHIR server, so you never need real data to test.

## Key terms

- [**Environment separation**](/start-here/glossary/#environment-separation): keeping dev, staging and prod apart in accounts, credentials, data and config.
- [**Blast radius**](/start-here/glossary/#blast-radius): how much damage a single failure or stolen credential can cause.
- [**CORS**](/start-here/glossary/#cors): browser rules that let a server allow specific other origins to call it.
- [**Origin**](/start-here/glossary/#origin): the scheme, host and port a web page comes from.
- [**Redirect URI**](/start-here/glossary/#redirect-uri): the registered address an identity provider sends sign-in results to.
- [**Feature flag**](/start-here/glossary/#feature-flag): a run-time switch that turns code paths on or off.
- [**De-identification**](/start-here/glossary/#de-identification): removing or transforming data so it no longer identifies a person.

## Go deeper

- [AWS: organizing your environment using multiple accounts](https://docs.aws.amazon.com/whitepapers/latest/organizing-your-aws-environment/organizing-your-aws-environment.html)
- [Google Cloud resource hierarchy](https://cloud.google.com/resource-manager/docs/cloud-platform-resource-hierarchy)
- [Azure landing zone design areas](https://learn.microsoft.com/en-us/azure/cloud-adoption-framework/ready/landing-zone/design-areas)
- [MDN: Cross-Origin Resource Sharing (CORS)](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS)
- [RFC 9700: OAuth 2.0 Security Best Current Practice](https://datatracker.ietf.org/doc/html/rfc9700)
- [FastAPI: settings and environment variables](https://fastapi.tiangolo.com/advanced/settings/)
- [HHS: guidance on de-identification of PHI](https://www.hhs.gov/hipaa/for-professionals/special-topics/de-identification/index.html)

Related pages: [browser security and CORS](/systems/browser-security/), [OAuth and OIDC](/identity/oauth-oidc/), [secrets management](/sdlc/secrets-management/), [security misconfiguration](/web/security-misconfiguration/).
