---
title: Encryption at rest and in transit
description: What disk encryption, TDE, column-level encryption and TLS each actually protect ClinicLite's data from, threat by threat, and how to make Postgres connections verify the server.
sidebar:
  order: 2
---

"Is the data encrypted?" is the most common security question a healthcare founder hears, and "yes" is almost never a complete answer. This page shows that each kind of encryption stops a specific set of threats and quietly ignores the rest.

## Why it matters

Imagine a pharmacy that keeps its controlled drugs in a safe. The safe stops a burglar who carries off the whole cabinet. It does nothing about the pharmacist who knows the combination, or the courier who swaps a parcel on the road. Each lock covers one path.

Encryption is the same. [**Encryption at rest**](/start-here/glossary/#encryption-at-rest) protects data sitting on a disk or in a backup. [**Encryption in transit**](/start-here/glossary/#encryption-in-transit) protects data moving across a network. Both are needed, and both are routinely misunderstood. A ClinicLite database can be "encrypted at rest" and still hand every lab result to an attacker who finds a [**SQL injection**](/start-here/glossary/#sql-injection) bug, because the database decrypts data for anyone who asks politely with valid credentials.

When an auditor, an enterprise customer or your own threat model asks about encryption, the honest answer is a table of threats, not a single yes. That table is the heart of this page.

## How it works

All encryption turns readable [**plaintext**](/start-here/glossary/#plaintext) into unreadable [**ciphertext**](/start-here/glossary/#ciphertext) using a key (see [symmetric encryption](/crypto/symmetric-encryption/)). The question that decides what an encryption layer protects is simple: *where is the data decrypted, and who holds the key at that point?* Anyone "above" the decryption point sees plaintext.

```text
  Browser ==TLS==> Ingress ==TLS==> FastAPI app ==TLS==> Postgres ----> Disk / snapshots
                                    |                     |               |
                                    | app-level           | TDE           | disk encryption
                                    | encryption          | (database     | (storage layer
                                    | decrypts HERE       | decrypts HERE)| decrypts HERE)
                                    v                     v               v
                         Who sees plaintext above this point?
                         app-level : only the app (with its key)
                         TDE       : the database and anyone who can query it
                         disk      : the OS, the database, anyone who can query it
```

### The four layers

#### Full-disk or volume encryption

[**Full-disk encryption**](/start-here/glossary/#full-disk-encryption) encrypts the whole storage volume. On a cloud provider this is the "encrypted" checkbox on a managed database, block volume or snapshot, usually with a key in a [**key management service (KMS)**](/start-here/glossary/#key-management-service-kms). The volume is decrypted transparently for the running machine. It protects against someone getting the physical disk or the raw snapshot without the key.

#### Transparent data encryption (TDE)

[**Transparent data encryption (TDE)**](/start-here/glossary/#transparent-data-encryption-tde) is encryption done by the database engine itself: data files and often write-ahead logs are encrypted, and the engine decrypts pages as it reads them. "Transparent" means your SQL does not change. SQL Server and Oracle ship TDE; community PostgreSQL does not include it as of 2025, though some vendors' Postgres distributions do. On a managed cloud Postgres, storage encryption usually plays this role.

#### Column-level or application-level encryption

[**Application-level encryption**](/start-here/glossary/#application-level-encryption) means your FastAPI code encrypts a field (say `messages.body`) *before* sending it to Postgres, and decrypts it after reading it back. The database only ever stores ciphertext. A milder variant is column-level encryption inside the database (for example the `pgcrypto` extension), but then the key passes through the database, so it protects less. Application-level encryption is usually built with [**AES-GCM**](/start-here/glossary/#aes-gcm) and [**envelope encryption**](/start-here/glossary/#envelope-encryption), covered in [key management](/crypto/key-management/).

#### TLS

[**TLS**](/start-here/glossary/#tls) encrypts and authenticates network connections: browser to ingress, service to service, and app to database. The "authenticates" half matters as much as the "encrypts" half. TLS without checking the server's certificate is like whispering a secret to whoever answers the door. See [TLS and HTTPS](/systems/tls-https/) for how certificates and the chain of trust work.

## Threat by threat

Here is what each layer stops for ClinicLite. "Yes" means the attacker in that row gets only ciphertext.

| Threat | Disk encryption | TDE | App-level encryption | TLS (verified) |
|---|---|---|---|---|
| Stolen or improperly disposed physical drive | Yes | Yes | Yes | No (not its job) |
| Raw snapshot copied to another cloud account | Yes, if they lack KMS access | Yes | Yes | No |
| Backup or dump file leaked from a bucket | Only if the file itself is encrypted | Depends: logical dumps (`pg_dump`) are plaintext | Yes, fields stay ciphertext | No |
| SQL injection through the API | No | No | Partly: raw reads return ciphertext, but the app may decrypt results for the attacker | No |
| Leaked DB password, attacker runs `psql` | No | No | Yes | No |
| Curious DBA, support engineer or cloud operator querying the DB | No | No | Yes | No |
| Attacker sniffing the network between app and DB | No | No | Partly (protected fields only) | Yes |
| Machine-in-the-middle with a fake certificate | No | No | Partly | Only with `verify-full` |
| Fully compromised app server | No | No | No, the app holds the key | No |

Read the table column by column. Disk encryption and TDE are nearly identical in practice: they protect data *away from* a running database. App-level encryption is the only layer that protects data *from people who can query the database*. TLS is the only layer for data on the wire. Nothing protects you once the attacker *is* your application, which is why [least-privilege database roles](/data/database-security/) and monitoring still matter.

## A worked example

### Postgres connections: verify the server

The default `sslmode` for libpq (which psycopg uses) is `prefer`: try TLS, and silently fall back to plaintext if the server does not offer it. Even `require` only encrypts; it does not check *who* you are talking to.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from sqlalchemy import create_engine

# sslmode=require encrypts but never checks the certificate, so an attacker on the
# network path can present any certificate and read every query and result.
engine = create_engine(
    "postgresql+psycopg://cliniclite_app:pw@db.internal:5432/cliniclite?sslmode=require"
)
```

A [**machine-in-the-middle (MITM)**](/start-here/glossary/#machine-in-the-middle-mitm) attacker (anyone who can sit on the network path, such as a compromised pod or a misrouted DNS name) can terminate the TLS connection with their own certificate and relay traffic to the real server. With `require`, your app happily accepts it.

```python
# FIXED
import os
from sqlalchemy import create_engine

# verify-full: the certificate must chain to OUR trusted CA, and the hostname must match.
engine = create_engine(
    os.environ["DATABASE_URL"],  # postgresql+psycopg://cliniclite_app@db.internal:5432/cliniclite
    connect_args={
        "sslmode": "verify-full",
        "sslrootcert": "/etc/cliniclite/db-ca.pem",  # your provider's or your own CA bundle
        "password": os.environ["DATABASE_PASSWORD"],
    },
)
```

`verify-ca` checks the [**certificate authority (CA)**](/start-here/glossary/#certificate-authority-ca) but not the hostname; `verify-full` checks both, and is what you want. Your cloud provider publishes the CA bundle for its managed databases. On the server side, also refuse non-TLS connections; the [database security page](/data/database-security/) shows the `pg_hba.conf` lines.

### Application-level encryption of message bodies

Clinician-patient messages are Restricted [**PHI**](/start-here/glossary/#phi). We encrypt them in the app so a leaked database password or a nosy query reveals nothing.

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
from sqlalchemy import text

def save_message(db, message_id: str, patient_id: str, body: str) -> None:
    # Stored as plaintext: anyone with SELECT on messages reads every conversation.
    db.execute(
        text("INSERT INTO messages (id, patient_id, body) VALUES (:id, :pid, :body)"),
        {"id": message_id, "pid": patient_id, "body": body},
    )
```

```python
# FIXED
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import text

# A 256-bit data key, itself decrypted at startup from KMS (envelope encryption).
# Never hard-code it or store it next to the data.
DATA_KEY: bytes = load_data_key_from_kms()
aead = AESGCM(DATA_KEY)

def encrypt_field(plaintext: str, *, context: str) -> bytes:
    nonce = os.urandom(12)  # unique per encryption, never reused with the same key
    ct = aead.encrypt(nonce, plaintext.encode(), context.encode())
    return nonce + ct

def decrypt_field(blob: bytes, *, context: str) -> str:
    nonce, ct = blob[:12], blob[12:]
    return aead.decrypt(nonce, ct, context.encode()).decode()

def save_message(db, message_id: str, patient_id: str, body: str) -> None:
    # The context binds the ciphertext to this row: copying it into another
    # patient's row makes decryption fail instead of leaking.
    blob = encrypt_field(body, context=f"messages.body:{message_id}:{patient_id}")
    db.execute(
        text("INSERT INTO messages (id, patient_id, body_enc) VALUES (:id, :pid, :b)"),
        {"id": message_id, "pid": patient_id, "b": blob},
    )
```

The trade-off is real: you can no longer search, sort or index `body_enc` in SQL. That is why you encrypt a handful of high-value Restricted fields (messages, visit notes, government IDs), not every column. Use the [classification labels](/data/data-classification/) to decide which.

## Common mistakes

- *Answering "encrypted at rest" to every question.* Disk encryption does nothing against the most likely attacks on a web app: stolen credentials and injection. Use the threat table when you answer questionnaires.
- *Using `sslmode=require` and calling it done.* It stops passive sniffing but not an active MITM. Use `verify-full` with a pinned CA bundle.
- *Storing the encryption key next to the data.* A key in the same database, or in an environment variable baked into the same backup, means anyone who gets the data gets the key. Keep keys in a KMS and use envelope encryption.
- *Forgetting dumps and exports.* `pg_dump` output, CSV exports and analytics copies are plaintext unless you encrypt them. Volume encryption on the source does not follow the file.
- *Reusing AES-GCM nonces.* Reusing a nonce with the same key breaks GCM's confidentiality and integrity. Generate a fresh random 12-byte nonce per encryption, or use a library that does it for you.
- *Terminating TLS at the ingress and going plaintext inside the cluster.* Internal traffic still crosses shared networks and nodes. Encrypt service-to-service and app-to-database traffic too.

## Try it yourself

1. Run a local Postgres in Docker with TLS enabled (generate a self-signed CA and server certificate with `openssl`).
2. Connect with `psql "host=localhost sslmode=require"` and note it works even with the wrong hostname in the certificate. Then try `sslmode=verify-full sslrootcert=ca.pem` with a mismatched hostname and watch it refuse.
3. In a toy FastAPI app, implement `encrypt_field` and `decrypt_field` above with a random local key. Insert a message, then run `SELECT body_enc FROM messages` in `psql` and confirm you see only bytes.
4. Copy one row's `body_enc` into another row and confirm decryption fails because the context no longer matches.

## Key terms

- [**Encryption at rest**](/start-here/glossary/#encryption-at-rest): protecting stored data so a copy of the storage is unreadable without the key.
- [**Encryption in transit**](/start-here/glossary/#encryption-in-transit): protecting data while it travels across a network.
- [**Full-disk encryption**](/start-here/glossary/#full-disk-encryption): encrypting an entire storage volume, decrypted transparently for the running machine.
- [**Transparent data encryption (TDE)**](/start-here/glossary/#transparent-data-encryption-tde): encryption of database files performed by the database engine.
- [**Application-level encryption**](/start-here/glossary/#application-level-encryption): the app encrypts fields before the database ever sees them.
- [**TLS**](/start-here/glossary/#tls): the protocol that encrypts and authenticates network connections.
- [**Machine-in-the-middle (MITM)**](/start-here/glossary/#machine-in-the-middle-mitm): an attacker who secretly relays and reads traffic between two parties.
- [**Envelope encryption**](/start-here/glossary/#envelope-encryption): encrypting data with a data key, and that key with a master key in a KMS.
- [**AES-GCM**](/start-here/glossary/#aes-gcm): a standard symmetric cipher mode that provides both secrecy and tamper detection.

## Go deeper

- [PostgreSQL docs: SSL support in libpq (sslmode values)](https://www.postgresql.org/docs/current/libpq-ssl.html)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- [OWASP Top 10 (2021) A02: Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
- [AWS KMS developer guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [HHS: HIPAA Security Rule guidance](https://www.hhs.gov/hipaa/for-professionals/security/index.html)
