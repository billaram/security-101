---
title: CIS Benchmarks and CIS Controls
description: How CIS Benchmarks (Level 1 and 2) and CIS Controls v8.1 help you harden systems, with kube-bench against a local kind cluster and Prowler for cloud accounts.
sidebar:
  order: 3
---

ASVS tells you how to build a secure application. CIS Benchmarks tell you how to configure the things it runs on: operating systems, Kubernetes, databases and cloud accounts. This page explains both CIS products and shows how to scan a local Kubernetes cluster with a free tool.

## Why it matters

When you move into a new flat, you check that the locks work, the smoke alarm has a battery, and the gas is off. Nobody invents that list from scratch; you use the one the landlord or a friend gave you. Servers and clusters are the same. Every new Ubuntu VM, Postgres database or Kubernetes node arrives with defaults chosen for convenience, not safety.

The Center for Internet Security (CIS) publishes those move-in checklists. A [**CIS Benchmark**](/start-here/glossary/#cis-benchmark) is a consensus-built, step-by-step hardening guide for one product, with a rationale and an audit command for each item. Many [**security misconfiguration**](/start-here/glossary/#security-misconfiguration) bugs, such as an anonymous kubelet or a public storage bucket, are exactly what a Benchmark item would have caught.

For ClinicLite, the payoff is twofold. Scanning against a Benchmark finds real weaknesses in minutes. And auditors for SOC 2 or ISO/IEC 27001 accept "we harden to CIS Level 1 and scan weekly" as a clear, testable configuration standard.

## How it works

### CIS Benchmarks

There are Benchmarks for operating systems (Ubuntu, Windows, macOS), container platforms (Docker, Kubernetes, and managed flavours such as EKS, GKE and AKS), databases (PostgreSQL and others) and cloud accounts (AWS, Google Cloud, Azure foundations). Each recommendation has:

- a *profile level*;
- a description and rationale;
- an *audit* procedure (how to check);
- a *remediation* procedure (how to fix);
- an "automated" or "manual" tag saying whether a tool can check it.

The two main profile levels are:

| Profile | Intent | Typical use |
|---|---|---|
| Level 1 | Practical, low-risk settings that rarely break anything | Baseline for every system |
| Level 2 | Stricter [**defense in depth**](/start-here/glossary/#defense-in-depth) settings that may reduce functionality or need testing | Systems holding sensitive data, after testing |

A sensible start for a startup is Level 1 everywhere, then Level 2 items selectively for systems that hold [**PHI**](/start-here/glossary/#phi).

### CIS Controls v8.1

The [**CIS Controls**](/start-here/glossary/#cis-controls) are a different product: a prioritised list of 18 security practices for a whole organisation, not one product. Version 8.1 (2024) aligned them with NIST CSF 2.0, including a governance function. Each Control contains *safeguards*, grouped into three Implementation Groups:

```text
 +---------------------------------------------------------------+
 | IG3  mature security team, high-value targets                  |
 |  +----------------------------------------------------------+ |
 |  | IG2  more data, more systems, some security staff         | |
 |  |  +-----------------------------------------------------+ | |
 |  |  | IG1  "essential cyber hygiene": every organisation   | | |
 |  |  |      asset inventory, MFA, backups, patching, logs   | | |
 |  |  +-----------------------------------------------------+ | |
 |  +----------------------------------------------------------+ |
 +---------------------------------------------------------------+
```

IG1 is the right first target for a small startup. Think of the Controls as *what to do* and Benchmarks as *how to configure each system while doing it*. CIS Control 4 (secure configuration of assets) literally points you at Benchmarks.

### Scanners

Reading a 300-page PDF by hand is not realistic, so use scanners that encode the audit steps:

- *kube-bench* (open source, from Aqua Security) runs the CIS Kubernetes Benchmark checks on a cluster's nodes.
- *Prowler* (open source) checks AWS, Azure, Google Cloud and Kubernetes against CIS and other frameworks.
- Cloud-native services such as AWS Security Hub, Google Cloud Security Command Center and Microsoft Defender for Cloud offer CIS foundations checks built in.

Remember that managed Kubernetes changes the picture. On EKS or GKE the provider runs the control plane, so you use that provider's own CIS Benchmark and only check what you control, which is the [**shared responsibility model**](/start-here/glossary/#shared-responsibility-model) in practice.

## A worked example

ClinicLite's team built a self-managed test cluster and wanted the kubelet (the agent on each node) "easy to debug". Here is the kubelet configuration they ended up with.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: true          # anyone who reaches port 10250 is "system:anonymous"
  webhook:
    enabled: false
authorization:
  mode: AlwaysAllow        # and anonymous can do anything: exec into pods, read logs
readOnlyPort: 10255        # unauthenticated read-only API with pod details
```

Anyone who can reach a node on the network could list pods and run commands inside them, including the pod holding the FHIR server. The CIS Kubernetes Benchmark has worker-node items for exactly these settings: disable anonymous auth, do not use `AlwaysAllow`, and disable the read-only port. (Item numbers vary between Benchmark versions, so check the version kube-bench reports.)

```yaml
# FIXED
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  anonymous:
    enabled: false
  webhook:
    enabled: true          # ask the API server to validate bearer tokens
  x509:
    clientCAFile: /etc/kubernetes/pki/ca.crt
authorization:
  mode: Webhook            # ask the API server whether the caller is allowed
readOnlyPort: 0            # disabled
protectKernelDefaults: true
rotateCertificates: true
```

### Scanning a local kind cluster with kube-bench

kind runs Kubernetes nodes as Docker containers on your laptop, so it is a safe place to practise. kube-bench runs as a Kubernetes Job that reads the node's config files.

```sh
# Create a throwaway local cluster
kind create cluster --name cis-lab

# Run kube-bench as a Job using the project's published manifest
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
kubectl wait --for=condition=complete job/kube-bench --timeout=120s

# Read the results
kubectl logs job/kube-bench > kube-bench.txt
grep -E '^\[(FAIL|WARN)\]' kube-bench.txt | head -20
```

The output is grouped into sections such as control plane, etcd, worker node and policies. Each line is `[PASS]`, `[FAIL]`, `[WARN]` (usually a manual check) or `[INFO]`, followed by remediation advice at the end of each section. kind's defaults are aimed at development, so expect some findings. Treat each one as a question: does this apply to my production cluster, and if so, which config file changes it?

### Scanning a cloud account with Prowler

```sh
pip install prowler
prowler aws --list-compliance          # shows the exact CIS framework names available
prowler aws --compliance <name-from-the-list> --output-formats html
```

Run this only against an account you own, ideally a sandbox account first. Prowler uses read-only API calls, but it still needs credentials, so give it a dedicated read-only role rather than your admin keys (see [cloud IAM](/cloud/cloud-iam/)).

## Common mistakes

- *Applying Level 2 everywhere in one go.* Level 2 items can break things, such as disabling services an app needs. Test in staging and roll out gradually.
- *Chasing a 100% score.* Some items do not apply to your setup. Record the exception and the reason; auditors accept documented exceptions, not silent gaps.
- *Running the self-managed Benchmark against a managed cluster.* Control-plane checks on EKS or GKE will fail or be meaningless. Use the provider-specific Benchmark.
- *Scanning once.* Configuration drifts as people make console changes. Schedule scans and compare results over time, as in [infrastructure as code security](/cloud/infrastructure-as-code/).
- *Confusing Benchmarks with Controls.* Benchmarks harden one product; Controls describe an organisation's program. You will likely use both.
- *Giving the scanner admin rights.* A compromised scanner credential with admin access is a gift to attackers. Read-only is enough.

## Try it yourself

1. Install Docker, kind and kubectl. Create the `cis-lab` cluster above.
2. Run kube-bench and count the `[FAIL]` lines in the worker-node section.
3. Pick one failing item, read its remediation, and decide whether it would apply to a production ClinicLite cluster. Write one sentence explaining why.
4. Delete the cluster when done: `kind delete cluster --name cis-lab`.
5. Bonus: scan a Docker host with the CIS Docker Benchmark tool `docker-bench-security`, or read the [Kubernetes security](/cloud/kubernetes/) page and compare its advice with kube-bench's policy section.

## Key terms

- [**CIS Benchmark**](/start-here/glossary/#cis-benchmark): a hardening guide for one product, with Level 1 and Level 2 profiles.
- [**CIS Controls**](/start-here/glossary/#cis-controls): 18 prioritised practices for a whole organisation, in three Implementation Groups.
- [**Security misconfiguration**](/start-here/glossary/#security-misconfiguration): an unsafe setting, default or missing hardening step.
- [**Defense in depth**](/start-here/glossary/#defense-in-depth): several independent layers so one failure is not fatal.
- [**Shared responsibility model**](/start-here/glossary/#shared-responsibility-model): which security tasks the cloud provider owns and which you own.
- [**PHI**](/start-here/glossary/#phi): health information linked to an identifiable person.

## Go deeper

- [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks)
- [CIS Controls](https://www.cisecurity.org/controls)
- [Kubernetes: Kubelet authentication and authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/)
- [Kubernetes security concepts](https://kubernetes.io/docs/concepts/security/)
- [AWS Security Hub CIS AWS Foundations Benchmark](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html)
