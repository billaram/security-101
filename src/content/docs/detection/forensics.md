---
title: Forensics basics and evidence handling
description: How to preserve evidence during an incident in a cloud and Kubernetes app, from order of volatility and chain of custody to snapshots, CloudTrail, pod logs and hashing.
sidebar:
  order: 4
---

During an incident, the instinct is to fix things fast. This page explains why you first need to *keep* things, and how to capture evidence from ClinicLite's cloud and Kubernetes setup before it disappears.

## Why it matters

Picture a break-in at a clinic. A helpful cleaner arrives early, sweeps up the broken glass, wipes the fingerprints off the door, and throws away the crowbar left behind. The clinic is tidy again, and nobody will ever know who broke in, how, or what they took.

[**Digital forensics**](/start-here/glossary/#digital-forensics) is the discipline of collecting and analysing digital evidence so you can answer those questions. In a cloud app the cleaner is often automation: Kubernetes restarts a crashed pod and its logs vanish, an autoscaler terminates the compromised node, and a well-meaning engineer runs `kubectl delete` to "make it go away".

Evidence matters for three reasons. You need it to scope the incident (which patients' records were read?), which decides your [breach notification](/detection/incident-response/) duties. You need it to eradicate properly, because you cannot remove a backdoor you never found. And you may need it for insurers, regulators or law enforcement, who will ask how you know what you claim.

You do not need to become a forensic analyst. You do need to avoid destroying evidence, and to know when to call a professional firm.

## How it works

### Order of volatility

Some evidence lasts years; some lasts seconds. The [**order of volatility**](/start-here/glossary/#order-of-volatility) (described in RFC 3227) says: collect the most short-lived evidence first.

```text
  most volatile (collect first)
  +--------------------------------------------------------------+
  | 1. CPU state, process memory, open network connections        |
  | 2. Running containers, their filesystems, `kubectl logs`      |
  | 3. Node disk (ephemeral volumes, /var/log/pods)               |
  | 4. Attached volumes (EBS, persistent disks)                   |
  | 5. Central logs: SIEM, CloudTrail, K8s audit, Postgres audit  |
  | 6. Backups, archives, long-term object storage                |
  +--------------------------------------------------------------+
  least volatile (collect last)
```

In Kubernetes, layer 2 is the dangerous one. Container logs live on the node and are removed when the pod is deleted, and `kubectl logs --previous` only shows the last restart. If your app ships logs to a central store (see [logging and monitoring](/detection/logging-monitoring/)), you have a safety net, but the pod's filesystem and in-memory state are still at risk.

### Chain of custody

[**Chain of custody**](/start-here/glossary/#chain-of-custody) is a written record of who collected each piece of evidence, when, from where, how it was stored, and every hand it passed through. Without it, evidence is easy to challenge ("how do we know nobody edited this?"). For a startup, a simple shared log is enough: item, source, collector, UTC time, SHA-256 hash, storage location.

### Hashing evidence

A [**hash function**](/start-here/glossary/#hash-function) turns a file into a short fingerprint. Change one byte and the fingerprint changes completely. Hash each evidence file with SHA-256 at collection time and record it; later, anyone can re-hash and prove the file is unchanged. This is [**integrity**](/start-here/glossary/#integrity) applied to evidence. (See [encoding, hashing and encryption](/crypto/encoding-hashing-encryption/).)

### Isolate, don't destroy

Containment and evidence can coexist. Instead of deleting a compromised pod, take it out of service: change its labels so the Service and ReplicaSet stop managing it (Kubernetes starts a clean replacement), and apply a [**NetworkPolicy**](/start-here/glossary/#networkpolicy) that blocks its traffic. The suspicious pod keeps running, frozen in place, while you copy what you need.

### Don't tip off the attacker

If the attacker notices you, they may speed up, delete their traces, or switch to a backdoor you have not found. Before you are ready to contain everything at once:

- Do not message about the incident on systems that may be compromised (their email, a shared Slack workspace whose admin token leaked).
- Do not ping, scan or browse to attacker infrastructure from production.
- Avoid half-measures, like rotating one key while three others stay valid. Plan containment, then do it in one coordinated step.

There is a balance: if PHI is actively leaving, stopping it beats perfect stealth. The incident commander makes that call.

## A worked example

An alert says a FastAPI pod in the `cliniclite` namespace ran an unexpected shell. Here is the wrong reaction, then the right one.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```sh
# VULNERABLE
kubectl -n cliniclite delete pod api-7d9f8c6b5-x2k4q   # logs and filesystem gone
kubectl -n cliniclite rollout restart deploy/api       # every other pod's logs gone too
aws ec2 terminate-instances --instance-ids i-0abc1234def567890  # node disk gone
```

In under a minute this destroys the container logs, the pod's filesystem (where an attacker's tools may sit), and the node's disk. You now cannot say what ran, what was read, or whether the attacker is still in.

```sh
# FIXED
set -euo pipefail
NS=cliniclite; POD=api-7d9f8c6b5-x2k4q
CASE=inc-20261120-api-shell; mkdir -p "$CASE" && cd "$CASE"

# 1. Most volatile first: pod state, logs, processes
kubectl -n $NS get pod $POD -o yaml          > pod.yaml
kubectl -n $NS describe pod $POD             > pod-describe.txt
kubectl -n $NS logs $POD --all-containers --timestamps > pod-logs.txt
kubectl -n $NS logs $POD --all-containers --previous --timestamps > pod-logs-previous.txt || true
kubectl -n $NS exec $POD -- ps aux           > ps.txt || true   # only if ps exists
kubectl -n $NS get events --sort-by=.lastTimestamp > ns-events.txt

# 2. Isolate without deleting: remove from Service/ReplicaSet, block traffic
kubectl -n $NS label pod $POD app- quarantine=true --overwrite
kubectl -n $NS apply -f - <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: { name: quarantine, namespace: cliniclite }
spec:
  podSelector: { matchLabels: { quarantine: "true" } }
  policyTypes: [Ingress, Egress]
EOF

# 3. Snapshot the node's disk before anything recycles it
NODE=$(kubectl -n $NS get pod $POD -o jsonpath='{.spec.nodeName}')
kubectl cordon "$NODE"
INSTANCE=$(kubectl get node "$NODE" -o jsonpath='{.spec.providerID}' | awk -F/ '{print $NF}')
VOL=$(aws ec2 describe-instances --instance-ids "$INSTANCE" \
  --query 'Reservations[0].Instances[0].BlockDeviceMappings[0].Ebs.VolumeId' --output text)
aws ec2 create-snapshot --volume-id "$VOL" \
  --description "$CASE evidence node $NODE" \
  --tag-specifications "ResourceType=snapshot,Tags=[{Key=case,Value=$CASE}]" > snapshot.json

# 4. Control-plane evidence: who did what in the cloud account
aws cloudtrail lookup-events --start-time 2026-11-19T00:00:00Z \
  --lookup-attributes AttributeKey=ResourceName,AttributeValue="$INSTANCE" > cloudtrail-instance.json

# 5. Fingerprint everything and record custody
sha256sum * > SHA256SUMS            # on macOS: shasum -a 256 * > SHA256SUMS
echo "$(date -u +%FT%TZ) collected by $(whoami) from $NS/$POD node $NODE" >> custody.log
```

A few notes. The `label ... app-` removes the `app` label so the Deployment's ReplicaSet stops counting the pod and starts a healthy replacement; use whatever labels your selector actually matches. The NetworkPolicy with no rules denies all traffic to and from the quarantined pod, provided your cluster's network plugin enforces policies. Cordoning stops new pods landing on the node, and the [**cluster autoscaler**](/start-here/glossary/#cluster-autoscaler) normally will not remove a node running an unmanaged pod, but snapshot anyway.

`cloudtrail lookup-events` only searches the last 90 days of management events. For anything older, and for data events like S3 object reads, you need a trail delivering to S3, ideally in a separate logging account with log file validation on. You can then prove the logs are untouched with `aws cloudtrail validate-logs`.

Finally, copy the case folder to a write-protected evidence bucket in a separate account, and later verify with `sha256sum -c SHA256SUMS`.

### When to call professionals

If the incident involves PHI, ransomware, a likely insider, or possible legal action, engage a digital forensics and incident response (DFIR) firm early. Many cyber insurance policies require their approved firm. Your job is to preserve evidence well enough that they can work.

The [**indicators of compromise**](/start-here/glossary/#indicator-of-compromise-ioc) you find (attacker IPs, file hashes, user agents) go back into your [SIEM detections](/detection/siem-detection-engineering/) so you catch the same attacker next time.

## Common mistakes

- *Deleting or restarting first.* The most common and most damaging mistake. Isolate and copy, then rebuild.
- *Working directly on the evidence.* Analyse copies, never the original snapshot or file. Mount snapshot copies read-only.
- *No hashes, no custody log.* Without them you cannot show the evidence is unchanged. It takes two minutes to record.
- *Short log retention.* If container logs live only on nodes and CloudTrail only in the 90-day history, a slow attacker outlasts your evidence. Ship and retain centrally.
- *Evidence stored where the attacker can reach it.* Putting evidence in the same compromised account lets the attacker delete it. Use a separate account with tight access.
- *Running unknown tools on the compromised host.* Installing packages changes the disk and may alert the attacker. Use what is there or work from snapshots.
- *Using local time.* Mixing time zones makes timelines wrong. Record everything in UTC.

## Try it yourself

1. Create a local cluster with `kind create cluster` and deploy a simple app with two replicas.
2. Pretend one pod is compromised. Run the fixed script's steps 1, 2 and 5 against it (skip the AWS steps, or use your own sandbox AWS account).
3. Confirm the Deployment created a replacement pod, and that the quarantined pod is still running with `kubectl get pods -L quarantine`.
4. Edit one evidence file, then run `sha256sum -c SHA256SUMS` and watch it report the change.
5. Write a one-page custody log for your collected files, as if handing them to an outside firm.

## Key terms

- [**Digital forensics**](/start-here/glossary/#digital-forensics): collecting and analysing digital evidence about an incident.
- [**Order of volatility**](/start-here/glossary/#order-of-volatility): collect the most short-lived evidence first.
- [**Chain of custody**](/start-here/glossary/#chain-of-custody): the record of who handled evidence, when and how.
- [**Hash function**](/start-here/glossary/#hash-function): turns data into a fingerprint that changes if the data changes.
- [**Integrity**](/start-here/glossary/#integrity): assurance that data has not been altered.
- [**NetworkPolicy**](/start-here/glossary/#networkpolicy): a Kubernetes rule controlling which pods can talk to which.
- [**Cluster autoscaler**](/start-here/glossary/#cluster-autoscaler): a component that adds and removes nodes based on demand.
- [**Indicator of compromise (IOC)**](/start-here/glossary/#indicator-of-compromise-ioc): a clue, like an IP or file hash, that suggests an attack.

## Go deeper

- [RFC 3227, Guidelines for Evidence Collection and Archiving](https://datatracker.ietf.org/doc/html/rfc3227)
- [NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident Response](https://csrc.nist.gov/pubs/sp/800/86/final)
- [Kubernetes: logging architecture](https://kubernetes.io/docs/concepts/cluster-administration/logging/)
- [AWS CloudTrail: validating log file integrity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html)
- [Amazon EBS snapshots](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-snapshots.html)
- [Kubernetes: network policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
