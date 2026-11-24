---
title: Supply chain security
description: How to trust the code you did not write, with lockfiles, hash checking, pinned versions and action SHAs, SBOMs, signed images with cosign, SLSA levels, typosquatting and dependency confusion.
sidebar:
  order: 4
---

Most of the code running in ClinicLite was written by strangers. This page shows how to make sure the packages, base images and build steps you depend on are the ones you meant to use, and that nobody swapped them on the way.

## Why it matters

A restaurant can have a spotless kitchen and still poison its guests if a supplier ships contaminated flour. Good restaurants know their suppliers, check deliveries against the order, and keep batch numbers so they can trace a recall.

Your app is the same. A typical FastAPI plus Next.js project pulls in hundreds of packages, most of them [**transitive dependencies**](/start-here/glossary/#transitive-dependency) you never chose directly. Add a base container image, a dozen GitHub Actions and a few build tools, and you have a long chain of suppliers. A [**supply chain attack**](/start-here/glossary/#supply-chain-attack) compromises one link: a maintainer's account, a package name, a build server. Every app downstream then installs the attacker's code with full trust.

For a healthcare app, that code runs next to [**PHI**](/start-here/glossary/#phi) and your database credentials. You cannot read every dependency, but you can make sure you install exactly what you reviewed, know what is inside what you ship, and prove where it came from.

## How it works

```text
  SOURCE            DEPENDENCIES          BUILD               ARTIFACT          DEPLOY
 +---------+      +--------------+     +-----------+      +------------+     +---------+
 | git     | ---> | PyPI, npm,   | --> | CI runner | ---> | container  | --> | k8s     |
 | repo    |      | base images, |     | + actions |      | image      |     | cluster |
 +---------+      | actions      |     +-----------+      +------------+     +---------+
      ^           +--------------+          ^                   ^                 ^
      |                  ^                  |                   |                 |
  reviewed PRs     lockfile + hashes   pinned SHAs,        SBOM + signature   verify signature
                   pinned versions     SLSA provenance     (syft, cosign)     before running
```

There are five ideas, one per link in the chain.

1. *Pin exactly what you install.* A [**lockfile**](/start-here/glossary/#lockfile) (`package-lock.json`, `poetry.lock`, `uv.lock`, a compiled `requirements.txt`) records the exact version of every package, including transitive ones, and usually a [**hash**](/start-here/glossary/#hash-function) of each file. A hash is a fingerprint: if one byte of the download changes, the hash no longer matches and installation fails.
2. *Pin the build tools too.* A GitHub Action referenced as `@v4` is a tag, and tags can be moved to point at different code. A full 40-character commit SHA cannot.
3. *Know what you ship.* An [**SBOM**](/start-here/glossary/#sbom) (software bill of materials) is an ingredient list for an image or app, in a standard format such as CycloneDX or SPDX. When a new advisory lands, you search your SBOMs instead of guessing.
4. *Sign what you build.* A [**digital signature**](/start-here/glossary/#digital-signature) on your [**container image**](/start-here/glossary/#container-image) lets the cluster check that the image came from your CI and was not altered.
5. *Record how it was built.* [**Provenance**](/start-here/glossary/#provenance) is a signed statement of which source commit, which builder and which steps produced an artifact. [**SLSA**](/start-here/glossary/#slsa) defines levels for how trustworthy that statement is.

### SLSA v1.0 build levels

SLSA (Supply-chain Levels for Software Artifacts) v1.0 (2023) defines a *Build track* with four levels:

| Level | Requirement in plain English |
|---|---|
| Build L0 | No guarantees. Built on a laptop, no record. |
| Build L1 | Provenance exists, describing how the artifact was built. |
| Build L2 | Built on a hosted build platform that generates and signs the provenance. |
| Build L3 | The build platform is hardened: builds are isolated from each other and the signing key cannot be reached by your build steps. |

GitHub Actions with artifact attestations can get a small team to L2 quickly, and to L3 with a reusable, isolated workflow.

### Two naming attacks

[**Typosquatting**](/start-here/glossary/#typosquatting) is publishing a malicious package with a name one typo away from a popular one, such as `fastapi-utlis` for `fastapi-utils`. A tired developer types it, and its install script runs on their laptop.

[**Dependency confusion**](/start-here/glossary/#dependency-confusion) targets private packages. Suppose ClinicLite has an internal package `cliniclite-fhir-client` on a private index. If pip is told to look at *both* the private index and public PyPI, it picks the highest version it can find. An attacker who publishes `cliniclite-fhir-client` version 99.0 to PyPI wins.

## A worked example

### Python and Node installs

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sh
# VULNERABLE
# requirements.txt has loose ranges like "fastapi>=0.100" and no hashes
pip install --extra-index-url https://pypi.internal.cliniclite.example/simple \
  -r requirements.txt
npm install                      # may rewrite package-lock.json with newer versions
```

Three problems: versions float, nothing checks file hashes, and `--extra-index-url` mixes the private and public indexes, which is exactly the dependency confusion setup.

```sh
# FIXED
# requirements.in lists direct deps; compile to a fully pinned, hashed lockfile
pip-compile --generate-hashes requirements.in -o requirements.txt
# one index only: a private proxy that mirrors PyPI and owns the internal names
pip install --require-hashes --no-deps \
  --index-url https://pypi.internal.cliniclite.example/simple \
  -r requirements.txt
npm ci                           # installs exactly package-lock.json, fails if it disagrees
```

`--require-hashes` turns on pip's hash-checking mode: every line must carry a `--hash=sha256:...` and any mismatch aborts. `npm ci` refuses to install if `package.json` and the lockfile disagree, so CI builds exactly what was reviewed. For npm, put internal packages under a scope like `@cliniclite/` and map that scope to your private registry in `.npmrc`, so the public registry is never asked for them. It also helps to register your internal names on the public registries as empty placeholders.

### Base images and actions

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE
# .github/workflows/build.yml (excerpt)
steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-python@v5
  - uses: some-org/docker-build-action@main  # a branch: whatever is pushed today runs
```

```yaml
# FIXED
steps:
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
  - uses: actions/setup-python@0b93645e9fea7318ecaed2b359559ac225c90a2b # v5.3.0
  # unknown third-party action removed; build with a reviewed, SHA-pinned action instead
```

The comment keeps the human-readable version, and tools like Dependabot or Renovate update both the SHA and the comment. Look up the SHA for each release on the action's own releases page rather than copying one from a blog. The same rule applies to base images: `FROM python:3.12-slim@sha256:<digest>` pins the exact bytes, not a tag that changes weekly.

### SBOM with syft

```sh
# ingredient list for the built image, in CycloneDX JSON
syft ghcr.io/cliniclite/api:1.4.2 -o cyclonedx-json=sbom.cdx.json
# later: check that SBOM against today's vulnerability data
grype sbom:./sbom.cdx.json
```

Store the SBOM next to the image (as an attestation, below) so you can answer "do we ship package X?" in seconds.

### Sign and verify with cosign

Cosign, part of the Sigstore project, supports *keyless* signing in CI: the runner proves its identity with an [**OIDC**](/start-here/glossary/#openid-connect-oidc) token, gets a short-lived certificate, and the signature is recorded in a public transparency log. There is no long-lived signing key to leak.

```sh
# in CI, after pushing; always sign the digest, never a tag
IMAGE=ghcr.io/cliniclite/api@sha256:3f1c...e9
cosign sign --yes "$IMAGE"
cosign attest --yes --type cyclonedx --predicate sbom.cdx.json "$IMAGE"

# before deploy, or in a cluster admission policy
cosign verify "$IMAGE" \
  --certificate-identity "https://github.com/cliniclite/api/.github/workflows/release.yml@refs/heads/main" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com"
```

`verify` fails unless the signature was made by *that* workflow on *that* branch. In Kubernetes, an [**admission controller**](/start-here/glossary/#admission-controller) such as Sigstore policy-controller or Kyverno can run this check on every pod. See [Kubernetes security](/cloud/kubernetes/).

## Common mistakes

- *Committing the lockfile but running `npm install` in CI.* `npm install` can update the lockfile. Use `npm ci` so CI fails instead of drifting.
- *Pinning direct dependencies only.* `fastapi==0.115.0` still lets its dependencies float. Only a full lockfile pins the whole tree.
- *Pinning and never updating.* Pins freeze bugs as well as good code. Let Dependabot or Renovate open small update PRs, and let [SCA](/sdlc/sast-sca-dast/) tell you which ones are urgent.
- *Signing tags instead of digests.* A tag can be repointed after signing. Sign and deploy by `@sha256:` digest.
- *Signing but never verifying.* A signature nobody checks is decoration. Enforce verification at deploy or admission.
- *Trusting a package because it has many downloads.* Download counts can be inflated. Check the repository, maintainers and recent ownership changes before adding a new dependency.

## Try it yourself

1. In a scratch Python project, write `requirements.in` with `fastapi` and run `pip-compile --generate-hashes`. Edit one hash by a single character and watch `pip install --require-hashes` refuse.
2. Run `syft dir:. -o cyclonedx-json` on your own repo and count how many packages you actually ship.
3. Build a local image, push it to a local registry (`docker run -d -p 5000:5000 registry:2`), then sign it with `cosign generate-key-pair` and `cosign sign --key cosign.key`, and verify with `--key cosign.pub`.
4. Grep your workflows for `uses:` lines without a 40-character SHA and pin them.

## Key terms

- [**Supply chain attack**](/start-here/glossary/#supply-chain-attack): compromising software through something it depends on.
- [**Lockfile**](/start-here/glossary/#lockfile): a file recording exact versions and hashes of every dependency.
- [**Transitive dependency**](/start-here/glossary/#transitive-dependency): a dependency of a dependency.
- [**SBOM**](/start-here/glossary/#sbom): an ingredient list for software.
- [**Provenance**](/start-here/glossary/#provenance): a signed record of how an artifact was built.
- [**SLSA**](/start-here/glossary/#slsa): levels for trustworthy builds and provenance.
- [**Typosquatting**](/start-here/glossary/#typosquatting): malicious look-alike package names.
- [**Dependency confusion**](/start-here/glossary/#dependency-confusion): a public package hijacking a private name.

## Go deeper

- [SLSA specification v1.0](https://slsa.dev/spec/v1.0/)
- [OWASP Software Supply Chain Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html)
- [OWASP CycloneDX](https://owasp.org/www-project-cyclonedx/)
- [NIST Secure Software Development Framework (SSDF)](https://csrc.nist.gov/projects/ssdf)
- [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)
