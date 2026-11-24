---
title: "Container security: images, non-root users and scanning"
description: How container images work, why running as root with secrets baked in is dangerous, and how to build a small, non-root, scanned image for a FastAPI service.
sidebar:
  order: 4
---

Every ClinicLite service ships as a container image. That image decides what code runs, as which user, with which tools lying around for an attacker. This page builds a safe image for the FastAPI backend, step by step.

## Why it matters

Think of a container image as a packed suitcase you hand to a courier. The courier (Kubernetes) will open it in a hotel room (a server) and use whatever is inside. If you packed a spare house key, a lock pick set and a note with your bank PIN "just in case", anyone who opens the suitcase gets those too.

Images are often packed exactly like that. They include the whole operating system, compilers, shells and network tools; they run as the all-powerful root user; and they carry database passwords in environment variables. When an attacker finds a remote code execution bug in your app, the image decides how bad the next hour is. A lean image with no shell, no root and no secrets gives them very little to work with.

Images are also a [**supply chain attack**](/start-here/glossary/#supply-chain-attack) surface. Every package in the base image is code you ship, and every known [**CVE**](/start-here/glossary/#cve) in those packages is yours to fix.

## How it works

A [**container**](/start-here/glossary/#container) is an ordinary Linux process that the kernel isolates: it gets its own view of the filesystem, process list and network, and limits on CPU and memory. It is not a virtual machine. All containers on a host share one kernel, so isolation is only as good as the kernel and the settings you choose.

A [**container image**](/start-here/glossary/#container-image) is the filesystem and settings that the container starts from. It is built from a Dockerfile, one instruction at a time, and each instruction that changes files creates an [**image layer**](/start-here/glossary/#image-layer). Layers are stacked, and the final image is all of them combined.

```text
  Dockerfile instruction                 Layer contents (kept forever in the image)
  -------------------------------------  ---------------------------------------------
  FROM python:3.12                        Debian + Python + gcc + git + shells (~1 GB)
  COPY . /app                             your code AND .env AND .git
  RUN rm /app/.env                        a "whiteout" marker hiding .env ...
                                          ... but the .env bytes are still in layer 2
  CMD uvicorn ...                         metadata only
```

That last point surprises people. Deleting a file in a later layer only hides it. Anyone with the image can run `docker save` and unpack the earlier layer to read it. Environment variables set with `ENV` are visible to anyone with `docker inspect`.

### The root user problem

Unless the Dockerfile says otherwise, the process inside a container runs as the [**root user**](/start-here/glossary/#root-user), user ID 0. Container isolation limits what that root can do, but root inside a container is still much closer to root on the host. A kernel bug, a mounted host directory or an overly permissive Kubernetes setting can turn "root in the container" into "root on the node". Running as an unprivileged user removes a whole category of escapes. See [Linux processes and permissions](/systems/linux-processes-permissions/) for how user IDs work.

### Small images

A [**multi-stage build**](/start-here/glossary/#multi-stage-build) uses one image with compilers and build tools to prepare the app, then copies only the results into a second, minimal image. Tools you needed to build (gcc, pip caches, git) never reach production.

For the final stage you have two good choices. A slim image such as `python:3.12-slim-bookworm` keeps a small Debian base with a shell, which makes debugging easier. A [**distroless image**](/start-here/glossary/#distroless-image) such as `gcr.io/distroless/python3-debian12` contains the language runtime and almost nothing else: no shell, no package manager. Distroless is smaller and harder to abuse, but the Python version is fixed by the base, so your build stage must use the same version.

### Scanning

[**Image scanning**](/start-here/glossary/#image-scanning) lists every package in an image and checks each against vulnerability databases. Trivy, Grype and the scanners built into registries (Amazon ECR, Google Artifact Registry, Azure Container Registry) all do this. Trivy also spots secrets and misconfigurations, and can output an [**SBOM**](/start-here/glossary/#sbom).

## A worked example

Here is the Dockerfile ClinicLite's API started with.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```dockerfile
# VULNERABLE: root, huge base, secrets baked in, dev server in prod
FROM python:latest
WORKDIR /app
COPY . /app
ENV DATABASE_URL=postgresql://postgres:Summer2024!@prod-db:5432/cliniclite
ENV LLM_API_KEY=sk-live-4f9a0c1e2b3d
RUN apt-get update && apt-get install -y curl netcat-traditional vim gcc
RUN pip install -r requirements.txt
RUN rm -f .env
EXPOSE 80
CMD uvicorn app.main:app --host 0.0.0.0 --port 80 --reload
```

Count the problems:

- `python:latest` changes under you on every build, so two builds of the same commit can differ.
- `COPY . /app` copies `.env`, `.git` (with full history) and test fixtures. `rm -f .env` later does nothing useful, because the file is still in the earlier layer.
- Both `ENV` lines put production [**secrets**](/start-here/glossary/#secret) into image metadata. Anyone who can pull the image (CI logs, a teammate's laptop, a misconfigured registry) has the database password and LLM key.
- No `USER` line, so uvicorn runs as root. Port 80 needs root privileges by default, which is another reason it was never fixed.
- `curl`, `netcat` and `vim` are a gift to an attacker who gets code execution.
- `--reload` is a development feature that watches files and restarts on change.

Here is the fixed version, with a `.dockerignore` first.

```text
# .dockerignore -- FIXED: keep secrets and history out of the build context
.env
.env.*
.git
__pycache__/
tests/
*.pem
```

```dockerfile
# syntax=docker/dockerfile:1
# FIXED: multi-stage, pinned base, no secrets, non-root
FROM python:3.12-slim-bookworm AS build
ENV PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
WORKDIR /src
COPY requirements.txt .
# Private package index token is mounted only for this step, never stored
RUN --mount=type=secret,id=pip_index_url \
    PIP_INDEX_URL="$(cat /run/secrets/pip_index_url 2>/dev/null || echo https://pypi.org/simple)" \
    pip install --require-hashes -r requirements.txt
COPY app/ ./app/

FROM python:3.12-slim-bookworm AS runtime
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app
WORKDIR /app
COPY --from=build /opt/venv /opt/venv
COPY --from=build /src/app ./app
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
```

What changed and why:

- Both stages use the same pinned tag. In CI, pin by digest too (`python:3.12-slim-bookworm@sha256:...`) so the base can't change silently, and let a bot such as Renovate or Dependabot propose updates.
- `pip install --require-hashes` refuses any package whose hash isn't in `requirements.txt` (generate it with `pip-compile --generate-hashes` or `uv pip compile --generate-hashes`).
- The build-time secret uses BuildKit's `--mount=type=secret`. It exists only while that one `RUN` executes and is never written to a layer.
- The app files are owned by root but the process runs as user 10001, so the app cannot modify its own code.
- Port 8000 needs no privileges. The Kubernetes Service maps 443 on the load balancer to 8000 on the pod.
- Runtime secrets (`DATABASE_URL`, `LLM_API_KEY`) are not in the image at all. Kubernetes injects them at run time from a secrets manager; see [secrets management](/sdlc/secrets-management/) and [Kubernetes security](/cloud/kubernetes/).

### Scan it and run it locked down

```sh
docker build -t cliniclite-api:1.4.0 .

# Fail the build on serious, fixable issues
trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 cliniclite-api:1.4.0

# Also look for secrets that slipped into any layer
trivy image --scanners secret cliniclite-api:1.4.0

# Run with a read-only root filesystem, no Linux capabilities, no privilege gain
docker run --rm -p 8000:8000 \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  -e DATABASE_URL="postgresql://app@host.docker.internal:5432/cliniclite_dev" \
  cliniclite-api:1.4.0
```

A [**read-only root filesystem**](/start-here/glossary/#read-only-root-filesystem) means an attacker who gets code running cannot drop a tool into `/usr/bin` or edit your code. The app still gets a writable `/tmp` for scratch files. If something breaks under `--read-only`, it tells you exactly where your app writes, which is worth knowing anyway.

## Common mistakes

- Using `latest` tags. You lose reproducibility and you can't tell which image is running. Tag with the git commit or a version, and record the digest at deploy time.
- Thinking `rm` in a later layer removes a secret. It doesn't. If a secret was ever in a layer, treat it as leaked: rotate it and rebuild without it.
- Scanning once and forgetting. New CVEs are published daily against packages that were clean yesterday. Rescan images in the registry on a schedule, not only at build time.
- Chasing zero findings. A scanner may report hundreds of low-severity issues in OS packages your app never calls. Fix critical and high fixable ones first, use a smaller base to make the list shorter, and record decisions for the rest.
- Running as non-root but writable everywhere. A non-root user that owns the app directory can still replace your code. Keep code owned by root and only make specific directories writable.
- Adding debugging tools "just in case". Use `kubectl debug` with an ephemeral debug container when you need a shell, rather than shipping one in every image.

## Try it yourself

Everything here runs on your own laptop with Docker and Trivy installed.

1. Build the vulnerable Dockerfile above against a tiny FastAPI app (use a fake key like `sk-live-test`). Run `docker history --no-trunc` and `docker inspect` on it. Find the "secret" in the output.
2. Run `docker save cliniclite-api:bad -o bad.tar`, extract it, and find the layer that still contains `.env` even though you deleted it.
3. Run `trivy image cliniclite-api:bad` and note the count of HIGH and CRITICAL findings and the image size.
4. Build the fixed Dockerfile, rescan, and compare size and findings. Then run it with `--read-only` and confirm `docker exec <id> touch /app/x` fails.
5. Bonus: rewrite the runtime stage on `gcr.io/distroless/python3-debian12:nonroot` and work out what you have to change to make the virtual environment's Python path match.

## Key terms

- [**Container**](/start-here/glossary/#container): an isolated Linux process with its own filesystem view, sharing the host kernel.
- [**Container image**](/start-here/glossary/#container-image): the packaged filesystem and settings a container starts from.
- [**Image layer**](/start-here/glossary/#image-layer): one stacked filesystem change in an image; earlier layers keep their contents.
- [**Root user**](/start-here/glossary/#root-user): user ID 0, which bypasses normal permission checks on Linux.
- [**Multi-stage build**](/start-here/glossary/#multi-stage-build): building in one image and copying only the results into a smaller one.
- [**Distroless image**](/start-here/glossary/#distroless-image): a base image with the runtime only, no shell or package manager.
- [**Image scanning**](/start-here/glossary/#image-scanning): checking an image's packages against known vulnerabilities.
- [**Read-only root filesystem**](/start-here/glossary/#read-only-root-filesystem): running a container whose files cannot be changed.

## Go deeper

- [OWASP Docker Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html)
- [CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker)
- [NIST SP 800-190: application container security guide](https://csrc.nist.gov/pubs/sp/800/190/final)
- [Kubernetes: configure a security context for a pod](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
- [FastAPI in containers (Docker)](https://fastapi.tiangolo.com/deployment/docker/)
- [Amazon ECR image scanning](https://docs.aws.amazon.com/AmazonECR/latest/userguide/image-scanning.html)

Related pages: [supply chain security](/sdlc/supply-chain/), [SAST, SCA and DAST](/sdlc/sast-sca-dast/), [security testing in CI](/sdlc/security-in-ci/).
