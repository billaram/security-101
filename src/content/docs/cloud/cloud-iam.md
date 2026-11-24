---
title: "Cloud IAM: least privilege and workload identity"
description: How cloud identity and access management works, why wildcard policies and static access keys are dangerous, and how workload identity on EKS, GKE and AKS replaces them.
sidebar:
  order: 2
---

In the cloud, the most powerful thing an attacker can steal is not a server. It is an identity that is allowed to call the cloud's API. This page explains how cloud permissions work, how to scope them tightly, and how to get rid of long-lived keys entirely.

## Why it matters

Imagine a hospital that gives every employee a master key that opens every door, including the pharmacy and the records room. It is convenient. Nobody is ever locked out. But when one key is lost on a bus, every door in the building is exposed, and nobody can say which doors the finder opened.

Cloud accounts are often set up exactly like that. A developer creates one access key with full admin rights, puts it in the app's environment variables, and moves on. If that key leaks through a log line, a public repository, or an [**SSRF**](/start-here/glossary/#ssrf) bug in the app, the attacker can read every bucket, snapshot every database and create new users to come back later.

[**IAM**](/start-here/glossary/#iam) (identity and access management) is the cloud's system for deciding who can do what. Getting it right is the single highest-value thing ClinicLite can do in its cloud account, because almost every other control (encryption keys, network rules, logging) can be switched off by an identity with enough permissions.

## How it works

Every request to a cloud API answers three questions:

1. Who is calling? This is the principal: a human user, a role, or a [**service account**](/start-here/glossary/#service-account) used by software.
2. What do they want to do, to which resource? For example, `s3:GetObject` on `arn:aws:s3:::cliniclite-lab-results/clinic-17/report.pdf`.
3. Does any policy allow it, and does none deny it?

An [**IAM policy**](/start-here/glossary/#iam-policy) is a document listing allowed or denied actions on resources, optionally with conditions. In AWS it is JSON; Google Cloud and Azure use role bindings, but the idea is the same. Policies are default-deny: if nothing says "Allow", the answer is no. An explicit "Deny" beats any "Allow".

The goal is [**least privilege**](/start-here/glossary/#least-privilege): each identity gets only the actions it needs, on only the resources it needs, under only the conditions it needs.

### Static keys vs workload identity

There are two ways a program can prove who it is to the cloud.

A [**static access key**](/start-here/glossary/#static-access-key) is a long-lived ID and [**secret**](/start-here/glossary/#secret) pair, like `AKIA...` plus a 40-character secret on AWS, or a JSON key file on Google Cloud. It works until someone deletes it, from anywhere in the world. Anyone who copies it *is* your app as far as the cloud is concerned.

[**Workload identity**](/start-here/glossary/#workload-identity) replaces the stored key with a short-lived [**token**](/start-here/glossary/#token) issued to the running workload. In Kubernetes, the cluster signs a token for a pod's service account; the cloud trusts the cluster's signer and swaps that token for temporary credentials that expire in about an hour.

```text
  Static key                              Workload identity
  ----------                              -----------------
  +---------+   AKIA... (forever)         +---------+  1. projected SA token (short-lived)
  |   Pod   |------------------+          |   Pod   |------------------+
  +---------+                  |          +---------+                  |
       ^                       v               ^                       v
       |                 +-----------+         |                 +-----------+
  key stored in env,     | Cloud API |    2. temp creds         |  Cloud STS |
  CI, laptops, logs      +-----------+       (about 1 hour)      +-----------+
                                               |                       |
                                               +------- 3. call -----> Cloud API
```

The three big clouds each have a version for Kubernetes:

- AWS EKS: IAM Roles for Service Accounts (IRSA) or the newer EKS Pod Identity. Both map a Kubernetes service account to an IAM role.
- Google GKE: Workload Identity Federation for GKE. A Kubernetes service account is granted IAM roles directly, or allowed to impersonate a Google service account.
- Azure AKS: Microsoft Entra Workload ID. A Kubernetes service account is federated with a managed identity or app registration.

### Condition keys

A [**condition key**](/start-here/glossary/#condition-key) is an extra test in a policy, evaluated on the request's context. Some useful AWS ones:

- `aws:SourceVpce`: only allow if the request came through a specific private endpoint in your network.
- `aws:SecureTransport`: only allow over [**TLS**](/start-here/glossary/#tls).
- `aws:MultiFactorAuthPresent`: only allow humans who signed in with MFA.
- `aws:PrincipalTag/clinic` with `${aws:PrincipalTag/clinic}` in a resource ARN: scope access by a tag on the caller.

Conditions turn "this role can read lab results" into "this role can read lab results, from inside our network, over TLS".

## A worked example

ClinicLite's FastAPI backend needs to read and write lab result PDFs in one S3 bucket, and decrypt them with one KMS key. Here is the policy the first developer wrote.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```json
{
  "_comment": "VULNERABLE: wildcard actions on wildcard resources",
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:*", "kms:*", "iam:PassRole"],
      "Resource": "*"
    }
  ]
}
```

This grants every S3 action (including `s3:DeleteBucket` and `s3:PutBucketPolicy`, which can make a bucket public) on every bucket in the account, every KMS action on every key (including scheduling key deletion, which would make encrypted data unrecoverable), and `iam:PassRole` on any role, which often leads to full admin. It was attached to an IAM user whose access key sat in a Kubernetes Secret.

Here is the scoped version. It lists only the actions the code calls, on only the ClinicLite bucket and key, and only through the VPC endpoint over TLS.

```json
{
  "_comment": "FIXED: specific actions, specific resources, conditions",
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "LabResultObjects",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::cliniclite-prod-lab-results/*",
      "Condition": {
        "StringEquals": { "aws:SourceVpce": "vpce-0a1b2c3d4e5f67890" },
        "Bool": { "aws:SecureTransport": "true" }
      }
    },
    {
      "Sid": "UseDataKey",
      "Effect": "Allow",
      "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
      "Resource": "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    }
  ]
}
```

AWS JSON policies don't allow comments, so the `_comment` field above is only for this page; remove it before use.

### Wiring it to the pod without a key

Next, remove the static key. With EKS Pod Identity, you create a role that trusts the EKS Pod Identity service, attach the policy above, and associate it with the backend's service account:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "Service": "pods.eks.amazonaws.com" },
      "Action": ["sts:AssumeRole", "sts:TagSession"]
    }
  ]
}
```

```sh
# FIXED: map the Kubernetes service account to the role; no keys anywhere
aws eks create-pod-identity-association \
  --cluster-name cliniclite-prod \
  --namespace api \
  --service-account cliniclite-api \
  --role-arn arn:aws:iam::111122223333:role/cliniclite-api-prod
```

With IRSA instead, you annotate the service account and the role's trust policy checks the token's `sub` claim equals `system:serviceaccount:api:cliniclite-api`:

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cliniclite-api
  namespace: api
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::111122223333:role/cliniclite-api-prod
```

On GKE and AKS the shape is similar:

```yaml
# GKE: let this KSA impersonate a Google service account
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cliniclite-api
  namespace: api
  annotations:
    iam.gke.io/gcp-service-account: cliniclite-api@cliniclite-prod.iam.gserviceaccount.com
---
# AKS: federate this KSA with a managed identity (pods also need the
# label azure.workload.identity/use: "true")
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cliniclite-api
  namespace: api
  annotations:
    azure.workload.identity/client-id: 00000000-1111-2222-3333-444444444444
```

On GKE you also grant `roles/iam.workloadIdentityUser` to the member `serviceAccount:cliniclite-prod.svc.id.goog[api/cliniclite-api]`. On Azure you create a federated identity credential on the managed identity, naming the cluster's OIDC issuer and the same `system:serviceaccount:api:cliniclite-api` subject.

The Python code doesn't change at all. `boto3` (and the Google and Azure SDKs) find the workload credentials automatically:

```python
import boto3

s3 = boto3.client("s3")  # no keys passed; credentials come from the pod identity

def fetch_lab_pdf(clinic_id: str, result_id: str) -> bytes:
    key = f"{clinic_id}/{result_id}.pdf"
    obj = s3.get_object(Bucket="cliniclite-prod-lab-results", Key=key)
    return obj["Body"].read()
```

The IAM role controls which bucket the app can touch. Which clinic's files a given user may fetch is still your application's job; see [authorization models](/identity/authorization-models/).

## Common mistakes

- Wildcards "just to get it working". `"Action": "*"` added during a late-night debug session tends to stay forever. Use the cloud's access analyzer (IAM Access Analyzer, GCP IAM Recommender) to generate a policy from what the role actually used.
- Static keys for humans. Developers should sign in through single sign-on (AWS IAM Identity Center, Google Workspace, Entra ID) and get temporary credentials, not carry an access key on a laptop.
- One role shared by every service. If the FHIR server, the API and the LLM worker share a role, a bug in any of them exposes all their permissions. Give each workload its own service account and role.
- Forgetting `iam:PassRole` and similar escalation paths. Permissions that let you create or modify roles, attach policies, or pass a role to a new resource are equivalent to admin. Treat them as admin.
- Not watching the root account. The root user of an AWS account bypasses IAM policies. Give it hardware MFA, remove its access keys, and alert on any root sign-in.
- Trusting the node's identity. Without workload identity, pods can often borrow the worker node's cloud role through the instance metadata service. Restrict pod access to metadata (IMDSv2 with a hop limit of 1 on EKS, or GKE's metadata server).

## Try it yourself

Use your own personal AWS or Google Cloud account, or a free sandbox.

1. Create a test bucket and an IAM role with the vulnerable policy above. Run IAM Access Analyzer's policy validation on it (`aws accessanalyzer validate-policy --policy-type IDENTITY_POLICY --policy-document file://policy.json`) and read the findings.
2. Replace it with the scoped version. Using the AWS CLI with that role, confirm `s3 cp` works on the allowed bucket and fails on another bucket.
3. Search your own repositories and CI settings for `AKIA` (the prefix of long-lived AWS keys) or `"type": "service_account"` (GCP key files). Every hit is a candidate for workload identity.
4. On a local kind cluster, run `kubectl create token default` and paste the result into a JWT decoder you run locally. Look at the `aud`, `exp` and `sub` claims: this short-lived token is what workload identity exchanges for cloud credentials.

## Key terms

- [**IAM**](/start-here/glossary/#iam): the cloud system that decides which identity may perform which action on which resource.
- [**IAM policy**](/start-here/glossary/#iam-policy): a document listing allowed and denied actions, resources and conditions.
- [**Least privilege**](/start-here/glossary/#least-privilege): give each identity only the access it needs.
- [**Static access key**](/start-here/glossary/#static-access-key): a long-lived cloud credential that works until revoked.
- [**Workload identity**](/start-here/glossary/#workload-identity): short-lived cloud credentials issued to a running workload instead of a stored key.
- [**Condition key**](/start-here/glossary/#condition-key): an extra request-context check inside a policy.
- [**Service account**](/start-here/glossary/#service-account): an identity used by software rather than a person.

## Go deeper

- [AWS IAM security best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [AWS global condition context keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html)
- [Amazon EKS Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html)
- [GKE Workload Identity Federation](https://cloud.google.com/kubernetes-engine/docs/concepts/workload-identity)
- [Microsoft Entra Workload ID on AKS](https://learn.microsoft.com/en-us/azure/aks/workload-identity-overview)
- [Kubernetes: service accounts](https://kubernetes.io/docs/concepts/security/service-accounts/)

Related pages: [secrets management](/sdlc/secrets-management/), [SSRF](/web/ssrf/), [Kubernetes security](/cloud/kubernetes/).
