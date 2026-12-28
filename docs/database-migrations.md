# Database Migrations

OpenShield manages its PostgreSQL schema with Alembic. Application queries remain
raw SQL; migration files define schema operations explicitly and do not introduce
ORM models or SQLAlchemy metadata.

All commands below run from the repository root and require `DATABASE_URL` in the
environment:

```bash
export DATABASE_URL=postgresql://openshield:openshield@localhost:5432/openshield
```

## Fresh databases

Create the complete current schema by upgrading to the latest revision:

```bash
alembic upgrade head
alembic current
```

Production startup runs `alembic upgrade head` once, before starting the worker
and Gunicorn. The Flask application does not create or migrate tables.

## Deployment checklist

For a brand-new database:

1. Set `DATABASE_URL`.
2. Deploy normally; `startup.sh` runs `alembic upgrade head`.
3. Confirm `alembic current` reports the head revision.

For an unversioned database verified to match the baseline exactly:

1. Back up the database and verify schema equivalence as described below.
2. Run `alembic stamp b3f1a2c4d5e6` to record only the verified baseline.
3. Run `alembic upgrade head` to apply subsequent migrations.
4. Confirm the resulting revision and representative schema objects.
5. Deploy normally; `startup.sh` must continue to run only `alembic upgrade head`.

Do not automate stamping in application code, startup scripts, containers, or
deployment configuration.

### Provider-aware scan admission

From `b9c1d3e5f7a8`, `alembic upgrade head` applies the shared crypto inventory revision `c1a2b3d4e5f6` before provider-aware scan admission `75712fae65d9`. The admission revision builds unique indexes for active scans and idempotency keys on provider and case-normalized account ID. The old indexes stay in place until the replacements finish. Upgrade before deploying the new admission code. Check existing data for duplicate active scans or replay keys that differ only in account casing.

To roll back scan admission alone, target `c1a2b3d4e5f6` to retain crypto snapshots. Downgrading past that revision drops the snapshot table and its data.

Before rolling back, pause admissions and check for different clouds sharing an active account ID or an account ID and replay key. The old indexes cannot represent those combinations. Downgrade refuses collisions and preserves the data. Resolve active work and review any replay history with the operator before retrying.

## Existing production databases

Choose the path that matches both the database's schema and its recorded revision:

| Database state | Action |
| --- | --- |
| Fresh, empty database | Follow the fresh-database instructions above; do not stamp. |
| Unversioned, exactly matches the baseline | Follow the verified baseline-adoption procedure below. |
| Already versioned and schema matches its recorded revision | Inspect `alembic current` and `alembic history`, then run `alembic upgrade head` normally. Do not repeat adoption. |
| Schema mismatch, unknown revision, or previously incorrect stamp | Stop and reconcile the schema and revision history from a backup before planning corrective operations. Do not blindly stamp or downgrade. |

### Verified baseline adoption

The baseline is `b3f1a2c4d5e6`, defined in
`alembic/versions/b3f1a2c4d5e6_baseline_schema.py`. It has no parent revision.
The moving alias `head` includes later schema and data migrations; it must not be
used to record a database that has only the baseline schema.

1. Back up the database and confirm that it has no recorded Alembic revision.
2. Compare `scans` and `findings` with the baseline definition: columns, types,
   defaults, nullability, primary/foreign keys, constraints, and indexes must
   match. Table names alone are insufficient. If anything differs, stop and
   reconcile the mismatch instead of stamping.
3. Record the verified baseline without executing its table-creation DDL, then
   apply the subsequent migrations:

   ```bash
   alembic stamp b3f1a2c4d5e6
   alembic current
   alembic upgrade head
   alembic current
   alembic heads
   ```

4. Confirm that `current` matches the single revision reported by `heads` and
   inspect post-baseline objects such as `rate_limit_hits`, `rule_evaluations`,
   `scans.lease_expires_at`, `scans.compliance_mapping_snapshot`, and `attack_paths`.
   A revision marker alone does not establish schema equivalence. Test this
   procedure on a disposable copy before applying it to production; migrations
   can transform existing data as well as change schema.

Do not run the baseline's table-creation migration against an existing baseline
schema. Conversely, `alembic stamp head` followed by `alembic upgrade head` skips
all pending migrations and is not baseline adoption. A database already stamped
incorrectly needs schema/data and revision reconciliation; this guide does not
provide a blanket recovery command.

Stamping is a one-time operation only for the verified unversioned-baseline case.
Never add automatic stamping to application code, startup scripts, containers,
or deployment configuration. Normal deployments continue to use only:

```bash
alembic upgrade head
```

## Creating a migration

Create an empty revision with a short, descriptive, imperative message:

```bash
alembic revision -m "add finding source"
```

Because OpenShield has no ORM metadata, do not use `--autogenerate`. Implement
both `upgrade()` and `downgrade()` explicitly with Alembic operations, then review
the generated file before applying it.

Migration files use Alembic's standard `<revision>_<slug>.py` naming. Keep the
message lowercase and specific to one schema change, for example
`add_scan_region` or `index_findings_detected_at`. Each revision must point to the
current head through `down_revision`; do not create parallel heads.

## Contributor workflow

1. Start PostgreSQL and export `DATABASE_URL`.
2. Update to the current schema with `alembic upgrade head`.
3. Create and implement the new revision.
4. Test the upgrade from the previous revision.
5. Test `alembic downgrade -1` and then `alembic upgrade head` on disposable data.
6. Test the full migration chain against a fresh empty database.
7. Run the application test suite.

Useful inspection commands:

```bash
alembic current
alembic history --verbose
alembic heads
alembic upgrade head --sql
```

Treat downgrades as destructive operations and run them only against a database
whose data can be restored.
