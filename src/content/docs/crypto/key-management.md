---
title: Key management, KMS and envelope encryption
description: Where encryption keys should live, how envelope encryption with a cloud KMS works, how to rotate keys, and the difference between secrets and keys, with an AWS KMS boto3 example.
sidebar:
  order: 6
---

Encryption turns a big secret (your data) into a small secret (the key). That is progress, but only if the small secret is guarded better than the big one was. Key management is the discipline of creating, storing, using, rotating and retiring keys, and it is where most real-world encryption succeeds or fails.

## Why it matters

Think of a bank's safe deposit boxes. Each box has its own key, but the bank does not leave those keys lying around the lobby. They sit in a vault, the vault has its own heavily guarded lock, every visit is logged, and staff can open boxes only by following a procedure. If a burglar steals one box key, they get one box. If they steal the ledger of who visited, it tells them nothing useful.

ClinicLite encrypts visit notes and lab results with [**AES-GCM**](/start-here/glossary/#aes-gcm). If the AES key sits in a Kubernetes environment variable, then anyone who can read that pod spec, any crash dump, and any leaked `.env` file can decrypt every patient's notes. The encryption then protects against almost nothing beyond a stolen disk. Good key management makes sure the key is used only by the right service, for the right purpose, with every use logged, and that a single leak has limited blast radius.

## How it works

### Keys vs secrets

A [**secret**](/start-here/glossary/#secret) is any value that grants access if it leaks: database passwords, API tokens, OAuth client secrets. A cryptographic [**key**](/start-here/glossary/#key) is a special kind of secret that feeds an algorithm: an AES key, an Ed25519 private key, an HMAC key.

The difference matters for where they live. Secrets are usually *retrieved and used* by your application, so they belong in a secrets manager (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault secrets, HashiCorp Vault) and are covered on the [secrets management](/sdlc/secrets-management/) page. The most important keys should ideally *never be retrieved at all*: they stay inside a [**key management service (KMS)**](/start-here/glossary/#key-management-service-kms), backed by hardware security modules, and you send data to the KMS to be encrypted, decrypted or signed.

### What a KMS gives you

A cloud KMS (AWS KMS, Google Cloud KMS, Azure Key Vault keys or Azure Managed HSM) holds keys that cannot be exported in plaintext. Its value comes from three things:

- *Access control.* An IAM policy decides which service account may call `Decrypt` with which key. The analytics job can be denied even if it can read the database. This is [**least privilege**](/start-here/glossary/#least-privilege) applied to keys.
- *Audit.* Every use is logged (AWS CloudTrail, Google Cloud Audit Logs, Azure Monitor). If a key is misused, you can see who, when and from where.
- *Lifecycle.* Rotation, disabling and scheduled deletion are built in.

A KMS has limits too. AWS KMS `Encrypt` accepts at most 4 KB of plaintext, and every call is a network round trip with request quotas. You cannot send every lab PDF to the KMS. That is why envelope encryption exists.

### Envelope encryption

[**Envelope encryption**](/start-here/glossary/#envelope-encryption) uses two layers of keys. A [**data key**](/start-here/glossary/#data-key) (sometimes called a data encryption key, DEK) encrypts the actual data locally with AES-GCM. A [**key encryption key (KEK)**](/start-here/glossary/#key-encryption-key-kek), which lives in the KMS and never leaves it, encrypts ("wraps") the data key. You store the wrapped data key right next to the ciphertext and throw the plaintext data key away.

```text
  ENCRYPT
  +------------------+   GenerateDataKey   +------------------------------------+
  |  ClinicLite API  | ------------------> |  KMS                               |
  |                  | <------------------ |  KEK "alias/cliniclite-phi"        |
  |                  |  plaintext DEK  +   |  (never leaves the HSM)            |
  |                  |  wrapped DEK        +------------------------------------+
  |  AES-GCM(DEK, note) -> ciphertext
  |  wipe plaintext DEK from memory
  +--------+---------+
           |  store together
           v
  +---------------------------------------------------+
  | Postgres row: wrapped_dek | nonce | ciphertext    |
  +---------------------------------------------------+

  DECRYPT
  read row --> KMS.Decrypt(wrapped_dek) --> plaintext DEK --> AES-GCM decrypt --> note
               (IAM-checked, logged)
```

Why bother? The bulk work happens locally and quickly. The KMS sees only small data keys, never patient data. Stealing the database gives an attacker wrapped keys they cannot unwrap without KMS permissions. And revoking or disabling the KEK makes all the data unreadable at once, which is a powerful lever in an incident.

AWS KMS also supports an *encryption context*: key-value pairs that are bound to the ciphertext like [**associated data**](/start-here/glossary/#associated-data) in AES-GCM. Decrypt must present the same context, and it appears in CloudTrail logs, so you can see *which tenant's* data was decrypted. IAM policies can even require a specific context with the `kms:EncryptionContext:` condition keys.

### Rotation

[**Key rotation**](/start-here/glossary/#key-rotation) means replacing a key with a new one on a schedule or after a suspected compromise. It limits how much data any one key protects, and keeps you within safe usage limits (such as the GCM nonce limit).

With envelope encryption there are two levels. Rotating the KEK in AWS KMS (automatic rotation, configurable from 90 to 2560 days, or on demand) creates new key material under the same key ID; KMS keeps old material so existing wrapped data keys still decrypt, and new wraps use the new material. Rotating data keys is your job: generating a fresh data key per record or per batch is the simplest way to make it automatic. After a real compromise, you must re-encrypt the affected data, not merely rotate.

## A worked example

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```yaml
# VULNERABLE
# Kubernetes Deployment excerpt: one static AES key for all PHI, in plain env.
apiVersion: apps/v1
kind: Deployment
metadata:
  name: cliniclite-api
spec:
  template:
    spec:
      containers:
        - name: api
          image: cliniclite/api:1.8.2
          env:
            - name: PHI_AES_KEY_HEX
              value: "8f3a1c0e9b7d42a6c5e1f0b3d9a8e7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0"
```

That key is in Git, in every `kubectl get deployment -o yaml`, and in anything that can read the pod's environment. It has never been rotated, it encrypts every tenant's data, and there is no record of who used it.

Here is the fixed approach with AWS KMS and boto3. The API pod uses a workload identity (for example, EKS Pod Identity or IRSA) that may call `GenerateDataKey` and `Decrypt` on one KMS key, with no static credentials (see [cloud IAM](/cloud/cloud-iam/)).

```python
# FIXED
import os
from dataclasses import dataclass

import boto3
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

kms = boto3.client("kms")
KEK_ID = "alias/cliniclite-phi"

@dataclass
class EncryptedBlob:
    wrapped_dek: bytes
    nonce: bytes
    ciphertext: bytes

def _context(tenant_id: str, record_type: str) -> dict[str, str]:
    return {"app": "cliniclite", "tenant_id": tenant_id, "record_type": record_type}

def encrypt_record(plaintext: bytes, tenant_id: str, record_type: str) -> EncryptedBlob:
    ctx = _context(tenant_id, record_type)
    resp = kms.generate_data_key(KeyId=KEK_ID, KeySpec="AES_256", EncryptionContext=ctx)
    dek = resp["Plaintext"]
    try:
        nonce = os.urandom(12)
        aad = f"{tenant_id}|{record_type}".encode()
        ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    finally:
        del dek  # best effort; Python cannot guarantee memory is wiped
    return EncryptedBlob(resp["CiphertextBlob"], nonce, ciphertext)

def decrypt_record(blob: EncryptedBlob, tenant_id: str, record_type: str) -> bytes:
    resp = kms.decrypt(
        CiphertextBlob=blob.wrapped_dek,
        KeyId=KEK_ID,
        EncryptionContext=_context(tenant_id, record_type),  # must match exactly
    )
    aad = f"{tenant_id}|{record_type}".encode()
    return AESGCM(resp["Plaintext"]).decrypt(blob.nonce, blob.ciphertext, aad)
```

Enable automatic rotation once, from an admin role, not from the app:

```sh
# Rotation calls take the key ID or ARN, not an alias.
KEY_ID=$(aws kms describe-key --key-id alias/cliniclite-phi \
  --query KeyMetadata.KeyId --output text)
aws kms enable-key-rotation --key-id "$KEY_ID" --rotation-period-in-days 365
aws kms get-key-rotation-status --key-id "$KEY_ID"
```

For production, consider the AWS Encryption SDK, which implements this envelope format (plus key caching to cut KMS calls) so you do not have to. Google Cloud KMS and Azure Key Vault support the same pattern: generate a local data key, wrap it with a KMS key (`encrypt` in Cloud KMS, `wrapKey` in Key Vault), and store the wrapped key with the data. Google also offers the Tink library for this.

## Common mistakes

- *Keys in source code, images or plain environment variables.* These spread to every clone, build log and debugging session. Use a KMS for keys and a secrets manager for secrets.
- *One key for everything.* A single key for all tenants, all environments and all purposes means one leak exposes everything. Separate keys per environment at minimum, and use encryption context or per-tenant keys to limit blast radius.
- *Storing the key next to the data.* An encryption key in the same database as the ciphertext protects nothing against a database dump.
- *Never rotating, or rotating without a plan.* Rotation should be routine and tested. Know which keys protect what, and practise re-encrypting data before you need to during an incident.
- *Granting broad `kms:*` permissions.* The app needs `GenerateDataKey` and `Decrypt` on specific keys. Only a separate admin role should manage key policies, rotation and deletion, which is [**separation of duties**](/start-here/glossary/#separation-of-duties).
- *Deleting keys carelessly.* Deleting a KMS key makes every ciphertext under it permanently unreadable, including backups. AWS enforces a waiting period of 7 to 30 days for a reason; disable first, delete much later.
- *Ignoring KMS audit logs.* An unusual spike in `Decrypt` calls is one of the best signals of data theft in progress. Feed it to your monitoring (see [logging and monitoring](/detection/logging-monitoring/)).

## Try it yourself

You can practise envelope encryption without a cloud account.

1. Simulate a KMS locally: generate a "KEK" with `AESGCM.generate_key(bit_length=256)`, and write `wrap(dek)` and `unwrap(wrapped)` functions that AES-GCM encrypt the data key with the KEK. Then encrypt a note with a fresh data key and store `wrapped_dek | nonce | ciphertext`.
2. "Rotate" your KEK by generating a second one, re-wrapping each stored data key (unwrap with old, wrap with new) without touching the note ciphertext. Notice how cheap rotation is with envelopes.
3. If you have a personal AWS sandbox account, create a symmetric KMS key, run the fixed example, and find the `GenerateDataKey` and `Decrypt` events in CloudTrail, including the encryption context.
4. Try decrypting with a different `tenant_id` in the context and confirm KMS refuses with `InvalidCiphertextException`.

## Key terms

- [**Key**](/start-here/glossary/#key): the value that controls an encryption or signing algorithm.
- [**Secret**](/start-here/glossary/#secret): any value that grants access if leaked; keys are one kind.
- [**Key management service (KMS)**](/start-here/glossary/#key-management-service-kms): a managed service that stores keys and performs crypto operations without exposing them.
- [**Envelope encryption**](/start-here/glossary/#envelope-encryption): encrypting data with a data key, then encrypting that key with a master key.
- [**Data key**](/start-here/glossary/#data-key): the local key that actually encrypts your data.
- [**Key encryption key (KEK)**](/start-here/glossary/#key-encryption-key-kek): a key whose only job is to wrap other keys.
- [**Key rotation**](/start-here/glossary/#key-rotation): replacing keys over time to limit exposure.
- [**Associated data**](/start-here/glossary/#associated-data): authenticated context bound to a ciphertext.
- [**Least privilege**](/start-here/glossary/#least-privilege): grant only the access a task needs.
- [**Separation of duties**](/start-here/glossary/#separation-of-duties): split powers so no single role can do everything.

## Go deeper

- [AWS KMS concepts: envelope encryption and data keys](https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html)
- [AWS KMS: rotating keys](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)
- [Google Cloud KMS: envelope encryption](https://cloud.google.com/kms/docs/envelope-encryption)
- [Azure Key Vault keys overview](https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys)
- [OWASP Key Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html)
- [NIST SP 800-57 Part 1 Rev. 5: Recommendation for key management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
