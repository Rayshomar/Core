use sqlx::PgPool;
use sqlx::migrate::{Migrate, Migrator};
use sqlx::postgres::PgPoolOptions;
use std::env;

/// sqlx's default bookkeeping table, which `MIGRATOR` uses (it is never renamed).
const TABLE: &str = "_sqlx_migrations";

/// Migrations embedded at compile time from `db/migrations/` (`db/Design.md` §6).
static MIGRATOR: Migrator = sqlx::migrate!("db/migrations");

pub async fn create_pool() -> Result<PgPool, sqlx::Error> {
    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");

    PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await
}

/// Whether `RUN_MIGRATIONS` asks for migrations at start-up (`true`; default `false`).
pub fn run_migrations_requested() -> bool {
    env::var("RUN_MIGRATIONS").is_ok_and(|v| v == "true")
}

/// Applies the pending embedded migrations and returns how many were applied.
///
/// The count is a before/after difference taken outside sqlx's migration lock, so it can include
/// another instance's migrations when two start at once; it is only for the log line.
pub async fn run_migrations(pool: &PgPool) -> Result<usize, sqlx::migrate::MigrateError> {
    let mut conn = pool.acquire().await?;
    conn.ensure_migrations_table(TABLE).await?;
    let before = conn.list_applied_migrations(TABLE).await?.len();
    MIGRATOR.run(pool).await?;
    Ok(conn.list_applied_migrations(TABLE).await?.len() - before)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applies the embedded migrator to a fresh database and checks it is idempotent.
    ///
    /// Needs `DATABASE_URL` (a PostgreSQL where the role may `CREATE DATABASE`):
    /// `sqlx::test` creates a throw-away database per test.
    #[sqlx::test(migrations = false)]
    async fn embedded_migrations_apply_to_a_fresh_database(pool: PgPool) {
        // A reversible migration is embedded twice (up and down); only the up one is applied.
        let ups = MIGRATOR
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .count();
        assert_eq!(run_migrations(&pool).await.unwrap(), ups);
        assert_eq!(run_migrations(&pool).await.unwrap(), 0);
    }
}
