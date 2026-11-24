---
title: The shared responsibility model
description: Which parts of security your cloud provider handles, which parts stay with you, and how that split changes across IaaS, PaaS, SaaS and managed Kubernetes.
sidebar:
  order: 1
---

Moving to the cloud does not hand your security to someone else. It splits the work. This page shows where the line falls for each kind of service, and what ClinicLite still owns no matter how "managed" its stack is.

## Why it matters

Think of renting an apartment. The landlord fixes the roof, the wiring inside the walls and the lock on the building's front door. You decide who gets a copy of your apartment key, whether you leave the window open, and what you keep in the drawer. If a burglar walks through the window you left open, the landlord's excellent roof does not help.

Cloud providers work the same way. AWS, Google Cloud and Azure secure their data centers, their hardware and the software that runs their services. You secure what you put on top: your accounts, your settings, your code and your patients' data. This split is called the [**shared responsibility model**](/start-here/glossary/#shared-responsibility-model).

Most cloud incidents you read about are not "the cloud got hacked". They are customer-side mistakes: a storage bucket left public, an access key pasted into a repository, a database reachable from the whole internet. The provider did its half. The customer skipped theirs. For a healthcare app this matters double, because a [**HIPAA**](/start-here/glossary/#hipaa) auditor will ask you, not your provider, how [**PHI**](/start-here/glossary/#phi) is protected.

## How it works

Cloud services come in layers. The more the provider manages, the fewer layers you own, but you never own zero.

- [**IaaS**](/start-here/glossary/#iaas) (infrastructure as a service) rents you raw virtual machines, disks and networks. Example: an EC2 virtual machine or a Compute Engine VM. You install and patch the operating system yourself.
- [**PaaS**](/start-here/glossary/#paas) (platform as a service) runs a platform for you, such as a managed database. Example: Amazon RDS for Postgres or Cloud SQL. The provider patches the database engine; you configure it.
- [**SaaS**](/start-here/glossary/#saas) (software as a service) is a finished product you log in to. Example: Clerk for sign-in, or an LLM provider's API. You only configure it and decide what data you send.
- [**Managed Kubernetes**](/start-here/glossary/#managed-kubernetes) sits in between. Amazon EKS, Google GKE and Azure AKS run the Kubernetes [**control plane**](/start-here/glossary/#control-plane) (the "brain" that schedules work and stores cluster state). Your workloads, and often the worker machines, are still yours.

Here is the split as a picture. Each column is a service type; "P" means the provider is responsible, "You" means you are.

```text
Layer                         IaaS (VM)   PaaS (RDS)   Managed K8s    SaaS (Clerk)
-----------------------------+----------+------------+--------------+-------------
Physical data center          P          P            P              P
Hardware, hypervisor          P          P            P              P
Host operating system         You        P            P / You (*)    P
Platform / engine patching    You        P            P (control)    P
Network config (who reaches)  You        You          You            P / You
Identity and access (IAM)     You        You          You            You
Application code              You        You          You            P
Configuration and settings    You        You          You            You
Your data and who sees it     You        You          You            You

(*) Worker nodes: you patch them unless you use a node-less mode such as
    EKS Fargate, EKS Auto Mode or GKE Autopilot, where the provider does.
```

Notice the bottom three rows never change. Identity, configuration and data are always yours. Even with a SaaS product, *you* choose who in your team is an admin, whether [**MFA**](/start-here/glossary/#mfa) is required, and whether you paste patient records into it.

### Responsibility you can't hand off

The provider can give you tools, but you must turn them on and use them correctly:

- Encryption: the provider offers [**encryption at rest**](/start-here/glossary/#encryption-at-rest) with a [**key management service (KMS)**](/start-here/glossary/#key-management-service-kms). You decide which key, who can use it, and whether it is enabled on every resource.
- Logging: the provider records API calls (CloudTrail, Cloud Audit Logs, Azure Activity Log). You decide whether they are kept, where, and whether anyone looks at them.
- Contracts: for PHI in the US you need a [**business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa) with each provider that stores or processes it, and you may only use the services the BAA covers.

## A worked example

Let's map ClinicLite's real stack to the model. ClinicLite runs on AWS (the same thinking applies to Google Cloud or Azure).

| ClinicLite component | Service | Type | Provider handles | ClinicLite still owns |
|---|---|---|---|---|
| FastAPI backend, Next.js server, FHIR server | Amazon EKS | Managed Kubernetes | Control plane uptime, etcd, API server patching | Worker node patching, container images, Kubernetes RBAC, NetworkPolicy, pod settings |
| Patient database | Amazon RDS for Postgres | PaaS | Engine patching, hardware, automated backups feature | Who can connect, network exposure, DB roles, enabling encryption, backup retention |
| Lab result PDFs | Amazon S3 | PaaS / storage | Durability, physical security | Bucket policies, public access block, encryption settings, versioning |
| Sign-in | Clerk | SaaS | Running the service, its own infrastructure | Allowed redirect URLs, MFA policy, admin accounts, session lengths |
| Visit summaries | LLM provider API | SaaS | Model hosting | What data is sent, BAA or zero-retention terms, API key protection |
| Cloud account itself | AWS IAM | Always yours | The IAM service works | Every user, role, key and policy |

A useful habit is to turn that last column into a checklist. Here is a minimal version ClinicLite keeps in its repository as `docs/responsibility.yaml`, so it is reviewed like code:

```yaml
# FIXED: an explicit list of what ClinicLite owns, reviewed every quarter
cloud: aws
baa_signed_with: [aws, clerk, llm-provider]
owned_controls:
  identity:
    - root account has hardware MFA and no access keys
    - humans sign in through SSO; no long-lived IAM user keys
    - workloads use workload identity, not static keys
  network:
    - RDS has no public IP; reachable only from EKS node security group
    - S3 Block Public Access enabled at account level
  compute:
    - worker nodes on a managed node group with auto-upgrade
    - images scanned in CI; pods run as non-root
  data:
    - RDS and S3 encrypted with a customer-managed KMS key
    - backups retained 35 days; restore tested quarterly
  logging:
    - CloudTrail on in all regions, delivered to a separate log account
```

Now compare a typical early-stage setup that assumes the provider "handles security":

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sh
# VULNERABLE: "it's managed, so it's safe" assumptions
aws rds create-db-instance \
  --db-instance-identifier cliniclite-prod \
  --engine postgres \
  --db-instance-class db.t4g.medium \
  --allocated-storage 50 \
  --master-username postgres \
  --master-user-password 'Summer2024!' \
  --publicly-accessible \
  --no-storage-encrypted \
  --backup-retention-period 0
```

Every flag here is a customer decision: a public IP, a guessable password on the command line (it ends up in shell history), no encryption, no backups. AWS ran this exactly as asked. The fixed version makes the safe choices explicit:

```sh
# FIXED: the customer-owned settings, chosen deliberately
aws rds create-db-instance \
  --db-instance-identifier cliniclite-prod \
  --engine postgres \
  --db-instance-class db.t4g.medium \
  --allocated-storage 50 \
  --master-username cliniclite_admin \
  --manage-master-user-password \
  --no-publicly-accessible \
  --db-subnet-group-name cliniclite-private \
  --vpc-security-group-ids sg-0a1b2c3d4e5f60718 \
  --storage-encrypted \
  --kms-key-id alias/cliniclite-data \
  --backup-retention-period 35 \
  --deletion-protection
```

`--manage-master-user-password` asks RDS to generate the password and keep it in AWS Secrets Manager, so it never touches your terminal. In practice you would write this as Terraform rather than a CLI command; see [infrastructure as code](/cloud/infrastructure-as-code/).

## Common mistakes

- Assuming "managed" means "secured". A managed database still accepts whatever network exposure and passwords you give it. Managed means the provider patches it, not that they decide who can reach it.
- Forgetting the worker nodes. With EKS, GKE Standard or AKS, the node machines are often yours to upgrade. An unpatched node image is your [**vulnerability**](/start-here/glossary/#vulnerability), not the provider's.
- Using a service the BAA doesn't cover. Providers publish lists of services eligible for PHI. Putting patient data into a service outside that list is a [**compliance**](/start-here/glossary/#compliance) problem even if it is technically secure.
- Treating SaaS as zero responsibility. Your identity provider's admin console, redirect URLs and MFA policy are yours. A weak admin password on Clerk is as bad as a weak one on your own server.
- Leaving logging off because it costs money. The provider builds the audit trail feature; only you can turn it on and keep the logs long enough to investigate an incident.

## Try it yourself

You can do this with any cloud account you own, even a free-tier personal account.

1. Draw ClinicLite's (or your own app's) components as a list, like the table above.
2. For each one, write which of the four service types it is.
3. For each one, write at least three settings you own. If you can't think of any, open the service's console and look at the "Security" or "Networking" tab.
4. In AWS, open Security Hub or run the free Prowler tool (`pip install prowler`, then `prowler aws`) against your own account. In Google Cloud, open Security Command Center. Each finding they report is a customer-side setting. Count how many surprise you.

## Key terms

- [**Shared responsibility model**](/start-here/glossary/#shared-responsibility-model): the split of security duties between a cloud provider and its customer.
- [**IaaS**](/start-here/glossary/#iaas): rented virtual machines, disks and networks; you manage the OS up.
- [**PaaS**](/start-here/glossary/#paas): a managed platform such as a database; you manage its configuration and data.
- [**SaaS**](/start-here/glossary/#saas): finished software you configure and feed data into.
- [**Managed Kubernetes**](/start-here/glossary/#managed-kubernetes): the provider runs the control plane; you run the workloads.
- [**Control plane**](/start-here/glossary/#control-plane): the management layer that stores state and makes decisions for a system.
- [**Business associate agreement (BAA)**](/start-here/glossary/#business-associate-agreement-baa): the HIPAA contract a vendor signs before handling PHI for you.

## Go deeper

- [AWS shared responsibility model](https://docs.aws.amazon.com/whitepapers/latest/aws-risk-and-compliance/shared-responsibility-model.html)
- [Google Cloud shared responsibility and shared fate](https://cloud.google.com/architecture/framework/security/shared-responsibility-shared-fate)
- [Microsoft: shared responsibility in the cloud](https://learn.microsoft.com/en-us/azure/security/fundamentals/shared-responsibility)
- [Amazon EKS best practices guide: security](https://docs.aws.amazon.com/eks/latest/best-practices/security.html)
- [HHS guidance on HIPAA and cloud computing](https://www.hhs.gov/hipaa/for-professionals/special-topics/health-information-technology/cloud-computing/index.html)
- [NIST SP 800-145: the NIST definition of cloud computing](https://csrc.nist.gov/pubs/sp/800/145/final)

Related pages: [Kubernetes security](/cloud/kubernetes/), [cloud IAM](/cloud/cloud-iam/), [the HIPAA Security Rule](/healthcare/hipaa-security-rule/).
