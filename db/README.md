# Core DB

How to run the development database and manage its schema. **Design:** [Design.md](Design.md) explains every table and column.

> The schema is built by sqlx migrations in `db/migrations/`, which hold every table of [Design.md](Design.md) §4; Core's DSK share is in its own schema `core_secret` (§5). The legacy `init.sql` was removed with the prototype ([Design.md §7](Design.md#7-legacy-schema)). Schema tests: `tests/db_schema.rs`, `tests/db_protocol_schema.rs` and `tests/db_secret_schema_conformance.rs`, with the shared helpers in `tests/common/`.

## 1. Start the local stack

```bash
cd db
docker compose up -d        # PostgreSQL on 127.0.0.1:5432, pgAdmin on http://localhost:5050
docker compose down         # stop
```

| Service | Container | Credentials (dev only) |
|---|---|---|
| PostgreSQL | `crypto_postgres_dev` | user `parsa`, password `parsa`, database `crypto_db` |
| pgAdmin | `crypto_pgadmin_dev` | `admin@local.dev` / `admin` |

Data is kept in `db/data/` (git-ignored).

## 2. Schema

Migrations (`db/migrations/`, run from the repository root; `sqlx-cli` is kept on the same 0.9.x as the `sqlx` crate):
```bash
cargo install sqlx-cli --version '^0.9' --no-default-features --features rustls,postgres
export DATABASE_URL=postgresql://parsa:parsa@127.0.0.1:5432/crypto_db
sqlx migrate add -r <name> --source db/migrations     # new reversible migration
sqlx migrate run --source db/migrations
sqlx migrate revert --source db/migrations
```

Core-API can apply the pending migrations itself at start-up: `RUN_MIGRATIONS=true cargo run` (default `false`) logs how many were applied.

Queries checked at compile time (`sqlx::query!`) need either `DATABASE_URL` or the committed offline data in `.sqlx/`:
```bash
cargo sqlx prepare --workspace            # refresh .sqlx/ after changing a query or a migration; commit it
cargo sqlx prepare --workspace --check    # fails if .sqlx/ is stale (CI)
SQLX_OFFLINE=true cargo build --workspace # build without a database
```
`.sqlx/` holds only a `.gitkeep` while no query uses `query!` (`prepare` then prints "no queries found" and `--check` passes).

**Roles (Proposed).** `board_entry` is append-only ([ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md) point 4). The enforcement the schema provides is a trigger that rejects `UPDATE`, `DELETE` and `TRUNCATE`. The owner or a superuser can still disable it (`ALTER TABLE board_entry DISABLE TRIGGER …`, `session_replication_role = replica`). The grants are a deployment step: PostgreSQL gives `PUBLIC` no table privileges, so the migration's `REVOKE … FROM PUBLIC` is only a safeguard. Core-API's runtime role gets an explicit `GRANT SELECT, INSERT ON board_entry` only, with no `ALL TABLES IN SCHEMA` or default-privilege grant covering it, and it is neither the owner nor the role that runs the migrations. With `RUN_MIGRATIONS=true` Core-API is the owner, so the grants do not constrain it; use a separate owner role in production.

Every migration adds `COMMENT ON` statements and updates [Design.md](Design.md) in the same merge request.

## 3. Connect with psql

```bash
psql -h 127.0.0.1 -p 5432 -U parsa -d crypto_db                  # from the host
docker exec -it crypto_postgres_dev psql -U parsa -d crypto_db   # inside the container
```

## 4. psql cheatsheet

| Command | Does |
|---|---|
| `\dt` / `\dt+` | List tables (with sizes) |
| `\d table` / `\d+ table` | Describe a table (with column comments) |
| `\di` | List indexes |
| `\l` / `\dn` / `\du` | List databases / schemas / roles |
| `SELECT current_database(), current_user;` | Where am I |

Table sizes:
```sql
SELECT relname AS table_name,
       pg_size_pretty(pg_total_relation_size(relid)) AS total_size
FROM pg_catalog.pg_statio_user_tables
ORDER BY pg_total_relation_size(relid) DESC;
```

Backup and restore (without Core's DSK share, §5):
```bash
pg_dump -h 127.0.0.1 -p 5432 -U parsa -d crypto_db --exclude-schema=core_secret > crypto_db.sql
psql    -h 127.0.0.1 -p 5432 -U parsa -d crypto_db < crypto_db.sql
```

## 5. Backups

Logical backups exclude schema `core_secret`, which holds Core's DSK share and DKG restart state. No object outside that schema depends on either table, so the dump restores public state. [BA-07](../docs/adr/Base_Architecture.md#ba-07-core-api-key-share) · [SM-07](../docs/security-model.md#3-security-properties) · [ADR-0066](../docs/adr/0066-cryptographic-building-blocks.md)

- **Logical backups** exclude the schema: `pg_dump --exclude-schema=core_secret` (any format).
- `pg_dumpall` cannot exclude a schema: dump the roles with `pg_dumpall --globals-only` and each database with `pg_dump --exclude-schema=core_secret`.
- Managed services: use their logical export with the same exclusion (or run `pg_dump` against them). Their automated backups and snapshots are physical (below).
- Before starting Core-API on a restored database, recreate the empty `core_secret` schema and its tables. Run the `core_secret` statements of [the share migration](migrations/20261031000006_key_material_core_secret.up.sql). If the restored `_sqlx_migrations` already lists version `20261209000001`, run [the DKG snapshot migration's SQL](migrations/20261209000001_core_dkg_snapshot.up.sql) directly too. Otherwise the normal migration run creates the snapshot table. The backup cannot recover a running attempt's share or restart its DKG from Core's last local snapshot.
- **Physical backups** (`pg_basebackup`, file-system copies), **WAL archives** (point-in-time recovery), **disk or volume snapshots** and **replicas** copy every schema, including the encrypted share and restart state. [Core-API §8](../src/Design.md#8-keys-and-secrets)
- ❓ Whether such physical copies may be used for a Core-API that holds live shares (not decided).
- Retention: every backup is kept for at most *B*, at most 30 days ([ADR-0068](../docs/adr/0068-v1-scope-archive-and-retention.md)).

Backup jobs of a deployment are operational and not part of this repository.
