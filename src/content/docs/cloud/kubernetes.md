---
title: Kubernetes security
description: RBAC, service account tokens, NetworkPolicy, Pod Security Standards, Secrets and admission control, applied to ClinicLite's cluster with YAML you can run on a local kind cluster.
sidebar:
  order: 5
---

Kubernetes ships with most of its safety features switched off. This page walks through the six settings that matter most for a small team, using ClinicLite's cluster as the example.

:::caution[Only test what you own]
Everything on this page is for clusters you own or have written permission to test. Probing someone else's cluster without permission is illegal in most countries.
:::

## Why it matters

Picture an office building where every door is unlocked, every employee badge opens the server room, and the visitor sign-in desk is unstaffed. Nothing bad has happened yet, but the first person who walks in with bad intentions can go anywhere.

A default Kubernetes cluster is a lot like that. Every [**pod**](/start-here/glossary/#pod) can talk to every other pod. Every pod gets an API token mounted automatically. Pods may run as root with extra kernel privileges. Secrets are stored readable by anyone with the right permission. If an attacker gets code running in ClinicLite's Next.js pod, these defaults let them reach Postgres directly, read the FHIR server's secrets, and possibly take over the node.

Each control below closes one of those doors. Together they are [**defense in depth**](/start-here/glossary/#defense-in-depth) for the cluster.

## How it works

A few words first. A pod is one or more containers that run together. A [**namespace**](/start-here/glossary/#namespace) is a named folder inside the cluster (ClinicLite uses `web`, `api`, `fhir` and `llm`). Every request to the Kubernetes API server passes through three gates:

```text
  kubectl / pod / CI
        |
        v
  +------------------+    +-------------------+    +----------------------+    +------+
  | 1. Authenticate  |--->| 2. Authorize      |--->| 3. Admission control |--->| etcd |
  | who are you?     |    | RBAC: may you?    |    | is this object OK?   |    |      |
  +------------------+    +-------------------+    +----------------------+    +------+
                                                     Pod Security, policies
```

### RBAC and service accounts

[**RBAC**](/start-here/glossary/#rbac) (role-based access control) in Kubernetes uses four objects. A Role lists allowed verbs on resources in one namespace; a ClusterRole does the same cluster-wide. A RoleBinding or ClusterRoleBinding grants a role to a user, group or [**service account**](/start-here/glossary/#service-account). Pods use service accounts to call the API.

By default, Kubernetes mounts a token for the pod's service account at `/var/run/secrets/kubernetes.io/serviceaccount/token`. Most application pods never call the Kubernetes API, so that token is pure risk. Set `automountServiceAccountToken: false`.

### NetworkPolicy

A [**NetworkPolicy**](/start-here/glossary/#networkpolicy) is a firewall rule for pods, selected by labels. Once any policy selects a pod for a direction (ingress or egress), only traffic that some policy allows gets through. The usual pattern is a default-deny policy per namespace, then small allow rules. NetworkPolicy is enforced by the network plugin (Calico, Cilium and the cloud providers' plugins support it); if your plugin doesn't, the objects are silently ignored.

### Pod Security Standards

[**Pod Security Standards**](/start-here/glossary/#pod-security-standards) are three built-in profiles: `privileged` (anything goes), `baseline` (blocks known escalations) and `restricted` (current hardening best practice). The built-in Pod Security Admission controller enforces them per namespace through labels. Under `restricted`, pods must run as non-root, drop all Linux capabilities, disallow privilege escalation and use a seccomp profile. You set these in each pod's [**securityContext**](/start-here/glossary/#securitycontext).

### Secrets

A [**Kubernetes Secret**](/start-here/glossary/#kubernetes-secret) stores values as base64, which is [**encoding**](/start-here/glossary/#encoding), not [**encryption**](/start-here/glossary/#encryption). Anyone who can `get` the Secret, or read etcd or its backups, can read it. Two layers help: [**encryption at rest**](/start-here/glossary/#encryption-at-rest) for etcd using a KMS key (managed clusters offer this as envelope encryption with a cloud KMS key; check it is on), and keeping the source of truth in a secrets manager, synced in by a tool such as External Secrets Operator or the Secrets Store CSI Driver.

### Admission control

An [**admission controller**](/start-here/glossary/#admission-controller) inspects objects before they are stored and can reject them. Beyond Pod Security, you can write your own rules with ValidatingAdmissionPolicy (built in and stable since Kubernetes 1.30, using CEL expressions) or a policy engine such as Kyverno or OPA Gatekeeper. Typical rules: images only from your registry, no `latest` tags, every pod has resource limits.

## A worked example

### RBAC: from cluster-admin to one ConfigMap

A tutorial told the team to "give the API access" so it could read its feature-flag ConfigMap.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE: every pod using the default SA in api is cluster admin
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: api-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: default
    namespace: api
```

```yaml
# FIXED: a dedicated SA that can read exactly one ConfigMap in its namespace
apiVersion: v1
kind: ServiceAccount
metadata:
  name: cliniclite-api
  namespace: api
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: read-api-flags
  namespace: api
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    resourceNames: ["cliniclite-api-flags"]
    verbs: ["get", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: cliniclite-api-read-flags
  namespace: api
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: read-api-flags
subjects:
  - kind: ServiceAccount
    name: cliniclite-api
    namespace: api
```

The service account turns automount off; the one Deployment that needs the token opts back in with `automountServiceAccountToken: true` in its pod spec. Check the result with `kubectl auth can-i list secrets --as=system:serviceaccount:api:cliniclite-api -n api` (expect "no").

### Namespace labels and securityContext

```yaml
# FIXED: enforce the restricted profile on the api namespace
apiVersion: v1
kind: Namespace
metadata:
  name: api
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/audit: restricted
```

```yaml
# FIXED: a Deployment that passes "restricted"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cliniclite-api
  namespace: api
spec:
  replicas: 2
  selector:
    matchLabels: { app: cliniclite-api }
  template:
    metadata:
      labels: { app: cliniclite-api }
    spec:
      serviceAccountName: cliniclite-api
      automountServiceAccountToken: true   # this one reads its ConfigMap
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile: { type: RuntimeDefault }
      containers:
        - name: api
          image: 111122223333.dkr.ecr.us-east-1.amazonaws.com/cliniclite-api:1.4.0
          ports: [{ containerPort: 8000 }]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"] }
          resources:
            requests: { cpu: 100m, memory: 256Mi }
            limits: { memory: 512Mi }
          envFrom:
            - secretRef: { name: cliniclite-api-db }
          volumeMounts: [{ name: tmp, mountPath: /tmp }]
      volumes: [{ name: tmp, emptyDir: {} }]
```

The image itself is the non-root build from [container security](/cloud/containers/).

### NetworkPolicy: default deny, then allow

```yaml
# FIXED: nothing in or out of the api namespace unless allowed below
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: api
spec:
  podSelector: {}
  policyTypes: ["Ingress", "Egress"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: api-allow
  namespace: api
spec:
  podSelector:
    matchLabels: { app: cliniclite-api }
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:   # only the ingress controller and the Next.js server
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: ingress-nginx }
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: web }
      ports: [{ port: 8000, protocol: TCP }]
  egress:
    - to:     # cluster DNS
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: kube-system }
          podSelector:
            matchLabels: { k8s-app: kube-dns }
      ports: [{ port: 53, protocol: UDP }, { port: 53, protocol: TCP }]
    - to:     # Postgres in the private data subnet
        - ipBlock: { cidr: 10.20.2.0/24 }
      ports: [{ port: 5432, protocol: TCP }]
```

The API cannot reach the internet, the LLM namespace or the FHIR server unless you add a rule. The egress design for the rest of the VPC is in [network segmentation](/cloud/network-segmentation/).

### Secrets from a secrets manager

```yaml
# FIXED: the value lives in AWS Secrets Manager; ESO syncs it into the cluster
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: cliniclite-api-db
  namespace: api
spec:
  refreshInterval: 1h
  secretStoreRef: { kind: ClusterSecretStore, name: aws-secrets-manager }
  target: { name: cliniclite-api-db }
  data:
    - secretKey: DATABASE_URL
      remoteRef: { key: prod/cliniclite-api/database-url }
```

Older External Secrets Operator releases use `external-secrets.io/v1beta1`; check the version you install. The store authenticates with [workload identity](/cloud/cloud-iam/), not a static key.

### Admission: only images from our registry

```yaml
# FIXED: reject pods whose images come from anywhere else
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: cliniclite-trusted-registry
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
  validations:
    - expression: >-
        object.spec.containers.all(c,
          c.image.startsWith('111122223333.dkr.ecr.us-east-1.amazonaws.com/'))
      message: "Images must come from the ClinicLite ECR registry."
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: cliniclite-trusted-registry
spec:
  policyName: cliniclite-trusted-registry
  validationActions: ["Deny"]
  matchResources:
    namespaceSelector:
      matchLabels: { cliniclite.example/workloads: "true" }
```

A production rule should also check `initContainers` and `ephemeralContainers`. Kyverno expresses the same rule as a `ClusterPolicy` with a `validate.pattern` on `image`, if you prefer YAML patterns to CEL.

## Common mistakes

- Binding `cluster-admin` to fix a "forbidden" error. Read the error: it names the exact verb and resource missing. Grant that, in that namespace.
- Writing NetworkPolicies on a plugin that ignores them. Test that a blocked connection actually fails; don't trust that the object exists.
- Forgetting DNS in egress rules. A default-deny egress policy without a DNS rule breaks every name lookup, and teams then delete the whole policy in a panic.
- Storing Secrets in git as base64. Base64 is readable by anyone. Use External Secrets, Sealed Secrets or SOPS, and never commit plain Secret manifests.
- Granting `list` on Secrets. `list` returns every Secret's full contents, not just names. The same goes for `create` on pods in a namespace, which lets someone mount any Secret there.
- Only setting `warn` labels. Warnings scroll past in CI output. Use `enforce` once workloads pass.

## Try it yourself

Use kind (Kubernetes in Docker) on your own machine. To be sure NetworkPolicy is enforced, disable kind's default network plugin and install Calico:

```sh
cat > kind.yaml <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
EOF
kind create cluster --name cliniclite --config kind.yaml
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.28.0/manifests/calico.yaml

# Secrets are only base64
kubectl create secret generic demo --from-literal=password=hunter2
kubectl get secret demo -o jsonpath='{.data.password}' | base64 -d

# Pod Security: this should be rejected
kubectl create namespace api
kubectl label namespace api pod-security.kubernetes.io/enforce=restricted
kubectl -n api run root-test --image=nginx   # expect a "violates PodSecurity" error
```

Then apply the default-deny policy above to a test namespace, run two `busybox` pods, and confirm `wget` between them fails until you add an allow rule. For a guided set of broken clusters to fix, try Kubernetes Goat locally.

## Key terms

- [**Pod**](/start-here/glossary/#pod): the smallest unit Kubernetes runs; one or more containers together.
- [**Namespace**](/start-here/glossary/#namespace): a named partition of a cluster for grouping and policy.
- [**RBAC**](/start-here/glossary/#rbac): permissions granted through roles bound to users or service accounts.
- [**Service account**](/start-here/glossary/#service-account): the identity a pod uses to call APIs.
- [**NetworkPolicy**](/start-here/glossary/#networkpolicy): label-based firewall rules for pod traffic.
- [**Pod Security Standards**](/start-here/glossary/#pod-security-standards): privileged, baseline and restricted hardening profiles.
- [**securityContext**](/start-here/glossary/#securitycontext): the pod and container fields that set user, capabilities and filesystem rules.
- [**Kubernetes Secret**](/start-here/glossary/#kubernetes-secret): a base64-encoded object for sensitive values; not encrypted by itself.
- [**Admission controller**](/start-here/glossary/#admission-controller): a gate that can reject API objects before they are stored.

## Go deeper

- [Kubernetes security checklist](https://kubernetes.io/docs/concepts/security/security-checklist/)
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [Kubernetes RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
- [Kubernetes Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Validating Admission Policy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)
- [OWASP Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)

Related pages: [authorization models](/identity/authorization-models/), [secrets management](/sdlc/secrets-management/), [CIS Benchmarks](/standards/cis-benchmarks/).
