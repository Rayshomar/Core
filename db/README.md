# Core DB

How to run the development database and manage its schema. **Design:** [Design.md](Design.md) explains every table and column.

> The schema loaded today is the **legacy** [`init.sql`](init.sql). The target schema in [Design.md](Design.md) will arrive as sqlx migrations in `db/migrations/`.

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

**Today (legacy):**
```bash
psql -h 127.0.0.1 -p 5432 -U parsa -d crypto_db -f init.sql
```

**Target (migrations, once they exist):**
```bash
cargo install sqlx-cli --no-default-features --features rustls,postgres
export DATABASE_URL=postgresql://parsa:parsa@127.0.0.1:5432/crypto_db
sqlx migrate add -r <name>      # new reversible migration in db/migrations/
sqlx migrate run --source db/migrations
sqlx migrate revert --source db/migrations
cargo sqlx prepare              # refresh offline query data (.sqlx/) after changing queries
```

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
