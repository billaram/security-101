---
title: "Database security: roles, GRANTs and row-level security"
description: Least-privilege Postgres roles for ClinicLite, GRANT and REVOKE done properly, a full row-level security example for multi-tenant isolation from FastAPI, and locking down connections.
sidebar:
  order: 3
---

Your database is where every patient record ends up, so it deserves its own walls rather than trusting the app to always behave. This page builds those walls for ClinicLite's Postgres: separate roles, tight grants, row-level security between clinics, and connections that only accept TLS.

## Why it matters

Picture a hospital records room where every staff badge opens every drawer, and the only thing keeping a receptionist out of the oncology files is a sign saying "please only open your own clinic's drawer". That is how most startups run Postgres: the app connects as the all-powerful admin user, and tenant isolation lives in a `WHERE clinic_id = ...` that every developer must remember in every query.

ClinicLite is [**multi-tenancy**](/start-here/glossary/#multi-tenancy) software: many clinics share one database. One forgotten filter, one [**SQL injection**](/start-here/glossary/#sql-injection), or one [**IDOR**](/start-here/glossary/#idor) bug, and Clinic A's staff can read Clinic B's patients. The [authorization models page](/identity/authorization-models/) fixes this in the app. This page adds a second, independent check inside the database, which is [**defense in depth**](/start-here/glossary/#defense-in-depth) applied to data.

## How it works

### Roles and least privilege

In Postgres, a [**database role**](/start-here/glossary/#database-role) is an identity that can own objects, hold permissions and (if it has `LOGIN`) connect. [**Least privilege**](/start-here/glossary/#least-privilege) means each role gets only what its job needs. ClinicLite uses four:

| Role | Can log in? | Purpose | Gets |
|---|---|---|---|
| `cliniclite_owner` | No | Owns the schema and every table | Everything, but nobody connects as it directly |
| `cliniclite_migrator` | Yes | Runs Alembic migrations in CI | Membership in owner, so it can `SET ROLE` to it |
| `cliniclite_app` | Yes | The FastAPI service | `SELECT/INSERT/UPDATE/DELETE` on app tables, nothing else |
| `cliniclite_readonly` | Yes | Support dashboards, reporting | `SELECT` on non-Restricted tables only |

The app role cannot `DROP TABLE`, `ALTER TABLE`, create functions or read other databases. If an attacker gets SQL injection in the API, they inherit only those limited rights.

`GRANT` gives a privilege; `REVOKE` takes it away. One trap: every role is automatically a member of the pseudo-role `PUBLIC`, and `PUBLIC` historically had `CREATE` on the `public` schema and `CONNECT` on every database. PostgreSQL 15 (2022) removed the `CREATE` default for new databases, but databases created earlier, or upgraded, may still have it. Revoke it explicitly.

[**Default privileges**](/start-here/glossary/#default-privileges) solve a second trap: `GRANT ... ON ALL TABLES` only covers tables that exist *now*. Next month's migration adds a table and the app gets "permission denied". `ALTER DEFAULT PRIVILEGES` tells Postgres which grants to apply automatically to future objects.

### Row-level security

[**Row-level security (RLS)**](/start-here/glossary/#row-level-security-rls) lets you attach a *policy* to a table: a boolean expression Postgres adds to every query against it. If the expression is false for a row, that row is invisible (for reads) or rejected (for writes). The app cannot forget it, because the database adds it.

```text
  FastAPI request (user from Clinic A)
        |
        |  BEGIN;
        |  SELECT set_config('app.clinic_id', 'A', true);   <- local to this transaction
        |  SELECT * FROM appointments WHERE patient_id = $1;
        v
  +---------------------------- Postgres ------------------------------+
  |  Policy on appointments:                                           |
  |    USING (clinic_id = current_setting('app.clinic_id')::uuid)      |
  |                                                                    |
  |  Query actually run:                                               |
  |    SELECT * FROM appointments                                      |
  |     WHERE patient_id = $1 AND clinic_id = 'A'                      |
  +--------------------------------------------------------------------+
        |
        v  rows from Clinic B are never returned, even if the app's query forgot them
```

The tenant ID travels as a *custom setting* (`app.clinic_id`), which any Postgres session can set with `set_config`. Passing `true` as the third argument makes it local to the current transaction, so when a pooled connection is handed to the next request it carries no leftover tenant.

Three rules decide who RLS applies to:

- A [**superuser**](/start-here/glossary/#superuser) and any role with the `BYPASSRLS` attribute skip every policy, always.
- The table's owner skips policies too, *unless* you run `ALTER TABLE ... FORCE ROW LEVEL SECURITY`.
- Everyone else is filtered. If RLS is enabled and no policy matches, they see nothing (deny by default).

## A worked example

### The vulnerable starting point

:::caution[Vulnerable code]
This snippet is deliberately insecure so you can see the flaw. Do not copy it into a real app.
:::

```python
# VULNERABLE
# DATABASE_URL=postgresql+psycopg://postgres:pw@db:5432/cliniclite   (superuser!)
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

app = FastAPI()

@app.get("/appointments")
def list_appointments(user=Depends(current_user), db: Session = Depends(get_db)):
    return db.scalars(
        select(Appointment).where(Appointment.clinic_id == user.clinic_id)
    ).all()

@app.get("/appointments/{appt_id}")
def get_appointment(appt_id: str, user=Depends(current_user), db: Session = Depends(get_db)):
    return db.get(Appointment, appt_id)   # forgot the clinic filter: cross-tenant IDOR
```

Two failures stack up. The second endpoint leaks any clinic's appointment to anyone who guesses an ID. And because the app is the superuser, a SQL injection anywhere could also read `pg_shadow`, drop tables or run `COPY ... TO PROGRAM` to execute shell commands on the database host.

### Step 1: roles and grants

Run this once as an administrator (on a managed cloud database, the admin user your provider created).

```sql
-- FIXED
CREATE ROLE cliniclite_owner    NOLOGIN;
CREATE ROLE cliniclite_migrator LOGIN PASSWORD :'migrator_pw' IN ROLE cliniclite_owner;
CREATE ROLE cliniclite_app      LOGIN PASSWORD :'app_pw' NOSUPERUSER NOBYPASSRLS;
CREATE ROLE cliniclite_readonly LOGIN PASSWORD :'ro_pw'  NOSUPERUSER NOBYPASSRLS;

-- Lock the front door: nobody connects or creates by default.
REVOKE ALL ON DATABASE cliniclite FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE cliniclite
  TO cliniclite_migrator, cliniclite_app, cliniclite_readonly;

-- A dedicated schema owned by the owner role.
CREATE SCHEMA app AUTHORIZATION cliniclite_owner;
GRANT USAGE ON SCHEMA app TO cliniclite_app, cliniclite_readonly;

-- Future tables created by the owner get these grants automatically.
ALTER DEFAULT PRIVILEGES FOR ROLE cliniclite_owner IN SCHEMA app
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO cliniclite_app;
ALTER DEFAULT PRIVILEGES FOR ROLE cliniclite_owner IN SCHEMA app
  GRANT USAGE, SELECT ON SEQUENCES TO cliniclite_app;
```

Migrations start with `SET ROLE cliniclite_owner;` so new tables are owned by the owner, not by the migrator login. The `:'app_pw'` syntax is a `psql` variable, so passwords are passed in at run time rather than committed to Git. The readonly role gets explicit `GRANT SELECT` on specific tables only, never on `messages`, `lab_results` or `visit_summaries`.

### Step 2: enable and force RLS

```sql
-- FIXED
SET ROLE cliniclite_owner;

ALTER TABLE app.appointments ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.appointments FORCE  ROW LEVEL SECURITY;  -- owner is filtered too

CREATE POLICY clinic_isolation ON app.appointments
  USING      (clinic_id = NULLIF(current_setting('app.clinic_id', true), '')::uuid)
  WITH CHECK (clinic_id = NULLIF(current_setting('app.clinic_id', true), '')::uuid);
```

Repeat for every tenant-scoped table (`patients`, `messages`, `lab_results`, and so on). Each detail is doing work:

- `current_setting('app.clinic_id', true)`: the `true` means "return NULL instead of erroring if unset".
- `NULLIF(..., '')`: after a transaction-local setting ends, Postgres can return an empty string rather than NULL. Turning it into NULL means `clinic_id = NULL`, which is never true, so a request that forgot to set a tenant sees *zero rows*. That is the [**fail safe**](/start-here/glossary/#fail-safe) direction.
- `USING` filters rows you read, update or delete. `WITH CHECK` rejects inserts and updates that would write a row into another clinic.

### Step 3: set the tenant per transaction from FastAPI

```python
# FIXED
import os
from collections.abc import Iterator

from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

engine = create_engine(
    os.environ["DATABASE_URL"],  # postgresql+psycopg://cliniclite_app@db.internal/cliniclite
    connect_args={"sslmode": "verify-full", "sslrootcert": "/etc/cliniclite/db-ca.pem"},
    pool_pre_ping=True,
)
SessionLocal = sessionmaker(engine)

def tenant_db(user=Depends(current_user)) -> Iterator[Session]:
    # clinic_id comes from the verified session/token, never from a header or query param.
    with SessionLocal() as session, session.begin():
        session.execute(
            text("SELECT set_config('app.clinic_id', :cid, true)"),
            {"cid": str(user.clinic_id)},
        )
        yield session  # commit on success, rollback on exception; setting then vanishes

app = FastAPI()

@app.get("/appointments/{appt_id}")
def get_appointment(appt_id: str, db: Session = Depends(tenant_db)):
    appt = db.get(Appointment, appt_id)  # Clinic B's row is simply not found
    if appt is None:
        raise HTTPException(status_code=404)
    return appt
```

Keep the app-level filter as well; RLS is the safety net, not a replacement for [**authorization**](/start-here/glossary/#authorization) in code. If any code path calls `session.commit()` mid-request, a new transaction begins without the setting and queries return nothing. That is annoying but safe; to handle it, set the value in a SQLAlchemy `after_begin` session event instead. Transaction-local settings also work correctly behind PgBouncer in transaction pooling mode, unlike plain `SET`.

### Prove it with a test

```sql
-- Run as cliniclite_app
BEGIN;
SELECT set_config('app.clinic_id', '11111111-1111-1111-1111-111111111111', true);
SELECT count(*) FROM app.appointments WHERE clinic_id <> '11111111-1111-1111-1111-111111111111';
-- expected: 0
INSERT INTO app.appointments (id, clinic_id, patient_id, starts_at)
VALUES (gen_random_uuid(), '22222222-2222-2222-2222-222222222222', gen_random_uuid(), now());
-- expected: ERROR: new row violates row-level security policy
ROLLBACK;
```

Put this in your integration tests, so a migration that adds a table without a policy fails CI.

## BYPASSRLS pitfalls

RLS is easy to switch off by accident. Watch for these:

- *The app connects as the owner or the admin user.* Without `FORCE`, the owner bypasses policies; a superuser always does. Check with `SELECT rolname, rolsuper, rolbypassrls FROM pg_roles;`.
- *Views.* A view runs with its owner's rights by default, so a view owned by `cliniclite_owner` can bypass RLS. On PostgreSQL 15+ create views `WITH (security_invoker = true)`.
- *`SECURITY DEFINER` functions.* They run as their owner, which may bypass RLS. Avoid them or make them check the tenant explicitly.
- *Background jobs and admin tools.* A cron job that "needs to see all clinics" is often given `BYPASSRLS` and then reused for everything. Give it its own role, its own policy, and audit it.
- *New tables without policies.* A table with RLS never enabled has no protection at all. The CI test above catches this.

## Connection security

Grants mean little if anyone on the internet can try passwords against port 5432. Lock the network side down too.

In `postgresql.conf`:

```text
listen_addresses = '10.20.0.10'        # private interface only
ssl = on
ssl_min_protocol_version = 'TLSv1.2'
password_encryption = 'scram-sha-256'
```

In `pg_hba.conf`, lines are matched top to bottom and the first match wins:

```text
# TYPE    DATABASE    USER                  ADDRESS         METHOD
hostssl   cliniclite  cliniclite_app        10.20.0.0/16    scram-sha-256
hostssl   cliniclite  cliniclite_migrator   10.20.5.0/24    scram-sha-256
hostssl   cliniclite  cliniclite_readonly   10.20.9.0/24    scram-sha-256
host      all         all                   0.0.0.0/0       reject
host      all         all                   ::/0            reject
```

`hostssl` only matches [**TLS**](/start-here/glossary/#tls) connections, so plaintext attempts fall through to `reject`. On a managed database you set these through provider parameters instead (for example `rds.force_ssl` on AWS RDS for PostgreSQL) and keep the instance in a private subnet, as covered in [network segmentation](/cloud/network-segmentation/). Clients should use `sslmode=verify-full`, explained in [encryption at rest and in transit](/data/encryption-at-rest-in-transit/).

## Common mistakes

- *Running the app as `postgres`.* Every injection bug becomes full database takeover. Create a dedicated, minimal app role on day one.
- *Enabling RLS but not forcing it.* If the app or a job connects as the table owner, policies are silently ignored. Add `FORCE ROW LEVEL SECURITY`.
- *Taking the tenant ID from the client.* Setting `app.clinic_id` from an `X-Clinic-Id` header lets users pick their tenant. Derive it from the authenticated user's membership.
- *Using session-level `SET` with a connection pool.* The value leaks to the next request that reuses the connection. Use `set_config(..., true)` or `SET LOCAL` inside a transaction.
- *Forgetting default privileges.* Grants silently miss new tables, and someone "fixes" it by granting `ALL`. Set default privileges once.
- *Storing role passwords in the repo.* Treat database passwords as [**secrets**](/start-here/glossary/#secret), stored in a vault and rotated (see [secrets management](/sdlc/secrets-management/)).

## Try it yourself

1. Start Postgres 16 locally: `docker run --rm -e POSTGRES_PASSWORD=dev -p 5432:5432 postgres:16`.
2. Run the role and grant script, create `app.appointments`, enable and force RLS, and insert rows for two clinic UUIDs as the owner (with `app.clinic_id` set to each in turn).
3. Connect as `cliniclite_app` and run the test block. Then comment out the `set_config` line and confirm you get zero rows.
4. Run `ALTER ROLE cliniclite_app BYPASSRLS;` and repeat. Watch isolation vanish, then revert it. This is what one careless line in an ops script does.
5. Create a view over `app.appointments` without `security_invoker` and query it as the app role to see the view pitfall first hand.

## Key terms

- [**Database role**](/start-here/glossary/#database-role): a Postgres identity that can own objects, hold privileges and optionally log in.
- [**Least privilege**](/start-here/glossary/#least-privilege): give each identity only the access its job requires.
- [**Default privileges**](/start-here/glossary/#default-privileges): grants Postgres applies automatically to objects created in future.
- [**Row-level security (RLS)**](/start-here/glossary/#row-level-security-rls): database policies that filter which rows each query can see or change.
- [**Multi-tenancy**](/start-here/glossary/#multi-tenancy): many customers sharing one system while their data stays separated.
- [**Superuser**](/start-here/glossary/#superuser): a database role that bypasses all permission checks.
- [**Fail safe**](/start-here/glossary/#fail-safe): when something goes wrong, deny access rather than allow it.
- [**Defense in depth**](/start-here/glossary/#defense-in-depth): independent layers of protection, so one failure is not fatal.
- [**IDOR**](/start-here/glossary/#idor): accessing another user's object by changing its ID in a request.

## Go deeper

- [PostgreSQL docs: Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
- [PostgreSQL docs: GRANT](https://www.postgresql.org/docs/current/sql-grant.html)
- [PostgreSQL docs: ALTER DEFAULT PRIVILEGES](https://www.postgresql.org/docs/current/sql-alterdefaultprivileges.html)
- [PostgreSQL docs: The pg_hba.conf file](https://www.postgresql.org/docs/current/auth-pg-hba-conf.html)
- [OWASP Database Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
