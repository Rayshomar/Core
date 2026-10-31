# Core DB

How to run the development database and manage its schema. **Design:** [Design.md](Design.md) explains every table and column.

> The schema is built by sqlx migrations in `db/migrations/`, which hold every table of [Design.md](Design.md) §4 except `key_material` and Core's share (§4.10, their own task). The legacy `init.sql` was removed with the prototype ([Design.md §7](Design.md#7-legacy-schema)). Schema tests: `tests/db_schema.rs` and `tests/db_protocol_schema.rs`, with the shared helpers in `tests/common/`.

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

**Roles (Proposed).** `board_entry` is append-only ([ADR-0067](../docs/adr/0067-bulletin-board-and-life-cycle.md) point 4): a trigger rejects `UPDATE`, `DELETE` and `TRUNCATE`, and the migration revokes them from `PUBLIC`. The migrating role owns the table, so the revoke binds only a separate runtime role. Recommended split: one owner role runs the migrations; Core-API connects as a role that has `SELECT, INSERT` only on `board_entry`. Even the owner cannot change a row without first dropping the trigger.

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

Backup and restore:
```bash
pg_dump -h 127.0.0.1 -p 5432 -U parsa -d crypto_db > crypto_db.sql
psql    -h 127.0.0.1 -p 5432 -U parsa -d crypto_db < crypto_db.sql
```
