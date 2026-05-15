# Database Help

This folder contains the local PostgreSQL stack used for CryptoAPI development.

## 1. Connect to the database

Start the stack from this directory:

```bash
docker compose up -d
```

Connect with `psql` from the host:

```bash
psql -h 127.0.0.1 -p 5432 -U parsa -d crypto_db
```

Connect from inside the Postgres container:

```bash
docker exec -it crypto_postgres_dev psql -U parsa -d crypto_db
```

If you prefer the container shell first:

```bash
docker exec -it crypto_postgres_dev bash
psql -U parsa -d crypto_db
```

## 2. View, query, and manage tables

List tables in `psql`:

```sql
\dt
```

List tables with schema details:

```sql
\dt+
```

Describe a table:

```sql
\d table_name
```

Describe a table with more detail:

```sql
\d+ table_name
```

Run a query:

```sql
SELECT * FROM table_name LIMIT 10;
```

Filter rows:

```sql
SELECT * FROM table_name WHERE id = 1;
```

Create a table:

```sql
CREATE TABLE example_table (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);
```

Insert a row:

```sql
INSERT INTO example_table (name) VALUES ('sample');
```

Update rows:

```sql
UPDATE example_table SET name = 'updated' WHERE id = 1;
```

Delete rows:

```sql
DELETE FROM example_table WHERE id = 1;
```

Drop a table when you really need to:

```sql
DROP TABLE example_table;
```

## 3. Other useful commands

List databases:

```sql
\l
```

List schemas:

```sql
\dn
```

List users and roles:

```sql
\du
```

Show the current database and user:

```sql
SELECT current_database(), current_user;
```

List indexes for a table:

```sql
\di
```

Show table sizes:

```sql
SELECT
  relname AS table_name,
  pg_size_pretty(pg_total_relation_size(relid)) AS total_size
FROM pg_catalog.pg_statio_user_tables
ORDER BY pg_total_relation_size(relid) DESC;
```

Export a database backup:

```bash
pg_dump -h 127.0.0.1 -p 5432 -U parsa -d crypto_db > crypto_db.sql
```

Restore a backup:

```bash
psql -h 127.0.0.1 -p 5432 -U parsa -d crypto_db < crypto_db.sql
```

Stop the local stack:

```bash
docker compose down
```
