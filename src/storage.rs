//! PostgreSQL access: the connection pool and the embedded migrations. Repositories of the Core DB
//! (`db/Design.md`) are added here as the modules that use them are implemented.

use sqlx::PgPool;
use sqlx::migrate::{Migrate, Migrator};
use sqlx::postgres::PgPoolOptions;

/// sqlx's default bookkeeping table, which `MIGRATOR` uses (it is never renamed).
const TABLE: &str = "_sqlx_migrations";

/// Migrations embedded at compile time from `db/migrations/` (`db/Design.md` §6).
static MIGRATOR: Migrator = sqlx::migrate!("db/migrations");

/// The size of the connection pool.
pub const MAX_CONNECTIONS: u32 = 10;

/// Opens the connection pool to `database_url` (`DATABASE_URL`).
pub async fn create_pool(database_url: &str) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .connect(database_url)
        .await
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
