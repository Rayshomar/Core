# Migrations

sqlx migrations of Core-API's PostgreSQL schema ([../Design.md](../Design.md), §6). Create one with `sqlx migrate add -r <name> --source db/migrations`; the commands are in [../README.md](../README.md) §2. sqlx ignores this file: it only reads `<version>_<name>.sql` (and `.up.sql` / `.down.sql`) files.
