---
title: Infrastructure as code security and drift
description: How to write safe Terraform, protect the state file that holds your secrets, scan infrastructure code with Checkov and Trivy, detect drift, and enforce rules with policy as code.
sidebar:
  order: 6
---

When infrastructure is written as code, a misconfiguration is just a bug in a file, and you can catch it in review before it ever exists. This page shows what those bugs look like in Terraform, and the tools that catch them automatically.

## Why it matters

Imagine building a clinic from a hand-drawn sketch, with each contractor making their own calls on site. Later, nobody can tell whether the fire door was meant to be there, or who removed it. Now imagine the same clinic built from an architect's blueprint, where every change is signed off and filed. When the fire inspector asks "why is this door locked?", you can show them the page and the date.

[**Infrastructure as code (IaC)**](/start-here/glossary/#infrastructure-as-code-iac) is the blueprint approach. You describe your buckets, databases, networks and IAM roles in files (Terraform, OpenTofu, Pulumi, CloudFormation), and a tool makes the cloud match. Changes go through pull requests, so they are reviewed, tested and recorded.

The catch is that a blueprint with a mistake gets built perfectly, every time, in every environment. One line that says "public" makes every copy of the lab results bucket public. The upside is that tools can read the blueprint too, and flag that line before anyone runs it.

## How it works

Terraform works in a loop:

```text
   .tf files (desired)      terraform plan              terraform apply
  +------------------+     +------------------+       +-------------------+
  | bucket, SG, RDS, |---->| compare desired, |------>| call cloud APIs   |
  | IAM role ...     |     | state, and real  |       | to create/change  |
  +------------------+     | cloud; show diff |       +---------+---------+
           ^               +--------+---------+                 |
           |                        ^                           v
   pull request,               +----+-----------------------------------+
   review, scanners            | terraform.tfstate: what Terraform made, |
                               | with every attribute, INCLUDING secrets |
                               +-----------------------------------------+
```

Three security ideas follow from that picture.

First, the code is the place to catch problems. Scanners such as Checkov and Trivy (which now includes the former tfsec checks) read `.tf` files and report known-bad patterns: public buckets, open security groups, unencrypted disks, wildcard IAM. This is [**SAST**](/start-here/glossary/#sast) for infrastructure.

Second, [**Terraform state**](/start-here/glossary/#terraform-state) is sensitive. The state file records every attribute of every resource Terraform manages, so it can link names to real IDs. That includes database passwords, generated keys and connection strings, stored as [**plaintext**](/start-here/glossary/#plaintext) JSON. Anyone who can read the state can read those [**secrets**](/start-here/glossary/#secret).

Third, reality can wander away from the code. Someone clicks "allow 0.0.0.0/0" in the console during an outage and forgets to undo it. That gap between code and reality is [**configuration drift**](/start-here/glossary/#configuration-drift). `terraform plan` shows it, because it compares the real cloud against the code.

On top of that you can add [**policy as code**](/start-here/glossary/#policy-as-code): rules written in a language such as Rego (for Open Policy Agent and conftest) or Sentinel, that run against every plan and block ones that break your rules. Scanners catch generic mistakes; policies encode ClinicLite's own decisions, such as "nothing tagged `data=phi` may be outside `us-east-1`".

## A worked example

### A public bucket and an open database

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```hcl
# VULNERABLE: public lab results, database open to the internet, password in code
resource "aws_s3_bucket" "lab_results" {
  bucket = "cliniclite-prod-lab-results"
}

resource "aws_s3_bucket_public_access_block" "lab_results" {
  bucket                  = aws_s3_bucket.lab_results.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "lab_results" {
  bucket = aws_s3_bucket.lab_results.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.lab_results.arn}/*"
    }]
  })
}

resource "aws_security_group" "db" {
  name   = "cliniclite-db"
  vpc_id = var.vpc_id
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "main" {
  identifier             = "cliniclite-prod"
  engine                 = "postgres"
  instance_class         = "db.t4g.medium"
  allocated_storage      = 50
  username               = "postgres"
  password               = "Summer2024!"
  publicly_accessible    = true
  vpc_security_group_ids = [aws_security_group.db.id]
}
```

Someone added the bucket policy so the frontend could show PDFs directly. It means anyone who guesses a URL can download any patient's lab results. The database accepts connections from anywhere, the password is committed to git, and it is also written to state.

```hcl
# FIXED: private bucket, encrypted, TLS-only; DB reachable only from the app tier
resource "aws_s3_bucket" "lab_results" {
  bucket = "cliniclite-prod-lab-results"
  tags   = { data = "phi" }
}

resource "aws_s3_bucket_public_access_block" "lab_results" {
  bucket                  = aws_s3_bucket.lab_results.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "lab_results" {
  bucket = aws_s3_bucket.lab_results.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "lab_results" {
  bucket = aws_s3_bucket.lab_results.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_policy" "lab_results" {
  bucket = aws_s3_bucket.lab_results.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.lab_results.arn, "${aws_s3_bucket.lab_results.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_security_group" "db" {
  name   = "cliniclite-db"
  vpc_id = var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = var.eks_node_security_group_id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_db_instance" "main" {
  identifier                  = "cliniclite-prod"
  engine                      = "postgres"
  instance_class              = "db.t4g.medium"
  allocated_storage           = 50
  username                    = "cliniclite_admin"
  manage_master_user_password = true   # RDS stores it in Secrets Manager
  publicly_accessible         = false
  db_subnet_group_name        = var.private_db_subnet_group
  vpc_security_group_ids      = [aws_security_group.db.id]
  storage_encrypted           = true
  kms_key_id                  = aws_kms_key.data.arn
  backup_retention_period     = 35
  deletion_protection         = true
}
```

The frontend now gets lab PDFs through the API, which checks [**authorization**](/start-here/glossary/#authorization) and returns a short-lived presigned URL. With `manage_master_user_password`, the password is generated by RDS and never appears in code or state. Where you can't avoid a secret value, Terraform 1.11 and later support write-only arguments (for example `password_wo` on some resources) that are sent to the cloud but not saved in state.

### Protect the state file

```hcl
# FIXED: remote, encrypted, locked, access-controlled state
terraform {
  backend "s3" {
    bucket       = "cliniclite-tfstate-prod"
    key          = "prod/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    kms_key_id   = "alias/cliniclite-tfstate"
    use_lockfile = true
  }
}
```

Keep the state bucket in a separate account or with a tight bucket policy, turn on versioning so you can recover a corrupted state, and allow read access only to the CI role and a small admin group. Never commit `terraform.tfstate` to git; add it to `.gitignore`.

### Scan in CI

```sh
# Generic misconfiguration scanners on the code
checkov -d infra/ --quiet
trivy config --severity HIGH,CRITICAL --exit-code 1 infra/

# Policy as code on the actual plan
terraform -chdir=infra plan -out=plan.tfplan
terraform -chdir=infra show -json plan.tfplan > plan.json
conftest test plan.json --policy policy/
```

A ClinicLite-specific policy, in Rego for conftest:

```text
# policy/network.rego -- FIXED: no internet-facing ports except 443
package main

import rego.v1

deny contains msg if {
  some rc in input.resource_changes
  rc.type == "aws_vpc_security_group_ingress_rule"
  rc.change.after.cidr_ipv4 == "0.0.0.0/0"
  rc.change.after.from_port != 443
  msg := sprintf("%s opens port %v to the internet", [rc.address, rc.change.after.from_port])
}
```

### Detect drift every night

```sh
# Exit code 0 = no changes, 1 = error, 2 = reality differs from code
terraform -chdir=infra plan -detailed-exitcode -lock=false -input=false > drift.txt
status=$?
if [ "$status" -eq 2 ]; then
  echo "Drift detected in prod" >&2
  cat drift.txt >&2
  exit 2
fi
exit "$status"
```

Run this on a schedule from CI with a read-only role, and send exit code 2 to the team's alert channel. Use `terraform plan -refresh-only` to see only what changed in the cloud, without your pending code changes mixed in.

## Common mistakes

- Committing state or `.tfvars` with secrets. Both often contain passwords. Treat them as secrets, keep them out of git, and run a secret scanner in CI.
- Letting everyone run `terraform apply` from laptops. Applies should come from CI with a dedicated role, after review. That gives [**separation of duties**](/start-here/glossary/#separation-of-duties) and an audit trail of who changed what.
- Over-privileged CI roles. The role that applies Terraform is often admin. Split plan (read-only, runs on every pull request) from apply (write, runs only on the main branch), and guard apply with branch protection.
- Suppressing scanner findings without a reason. Checkov and Trivy let you skip a check inline. Require a short written reason with each skip so reviewers can judge it.
- Fixing drift in the console. If you correct a console change by clicking again, the code and reality may still differ. Fix it in code, apply, and find out why the console change happened.
- Trusting third-party modules blindly. A public module is someone else's code running with your cloud credentials. Pin module versions and read what they create.

## Try it yourself

You don't need a cloud account for most of this.

1. Save the vulnerable Terraform above as `infra/main.tf` (add a `variable "vpc_id" {}`). Run `checkov -d infra/` and `trivy config infra/`. Read each finding and match it to a line.
2. Apply the fixes one at a time and rerun the scanners until the high-severity findings are gone.
3. Install conftest, write the Rego rule above, and test it against a hand-made `plan.json` that contains one 0.0.0.0/0 rule on port 22.
4. If you have a personal cloud account, apply a single harmless security group with Terraform, change its description in the console, then run `terraform plan -detailed-exitcode` and watch it report the drift.
5. Open any `terraform.tfstate` you have created and search it for `password`. That is why state needs protection.

## Key terms

- [**Infrastructure as code (IaC)**](/start-here/glossary/#infrastructure-as-code-iac): describing cloud resources in reviewed files that a tool applies.
- [**Terraform state**](/start-here/glossary/#terraform-state): Terraform's record of the resources it manages, including secret attributes.
- [**Configuration drift**](/start-here/glossary/#configuration-drift): differences between what the code says and what is really deployed.
- [**Policy as code**](/start-here/glossary/#policy-as-code): rules written as code that automatically approve or block changes.
- [**SAST**](/start-here/glossary/#sast): static analysis of source code, here applied to infrastructure files.
- [**Separation of duties**](/start-here/glossary/#separation-of-duties): no single person can both make and approve a risky change.
- [**Secret**](/start-here/glossary/#secret): a value such as a password or key that grants access if known.

## Go deeper

- [OWASP Infrastructure as Code Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html)
- [Amazon S3 security best practices](https://docs.aws.amazon.com/AmazonS3/latest/userguide/security-best-practices.html)
- [Blocking public access to S3 storage](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)
- [Google Cloud: Terraform on Google Cloud](https://cloud.google.com/docs/terraform)
- [CIS Amazon Web Services Benchmarks](https://www.cisecurity.org/benchmark/amazon_web_services)
- [NIST SP 800-53 Rev. 5 configuration management controls](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final)

Related pages: [SAST, SCA and DAST](/sdlc/sast-sca-dast/), [security testing in CI](/sdlc/security-in-ci/), [network segmentation](/cloud/network-segmentation/).
