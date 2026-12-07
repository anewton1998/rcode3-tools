//! The [`Db`] handle: a thin, cloneable wrapper over a sqlx `PgPool`.
//!
//! Commentary: `crates/db/src/README.md#pool-config-error`.

use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::config::DbConfig;
use crate::error::Result;

/// Migrations embedded at compile time from `./migrations`.
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// A cloneable handle to a Postgres database.
#[derive(Clone)]
pub struct Db {
    pool: PgPool,
}

impl Db {
    /// Connect using an explicit [`DbConfig`] and apply pending migrations.
    pub async fn connect(config: &DbConfig) -> Result<Self> {
        // Fail fast with a clear config error rather than a confusing low-level
        // connection failure when the url was never populated.
        if config.url.trim().is_empty() {
            return Err(crate::error::DbError::config("DbConfig.url is empty"));
        }

        let pool = PgPoolOptions::new()
            .max_connections(config.max_connections)
            .min_connections(config.min_connections)
            .acquire_timeout(Duration::from_secs(config.acquire_timeout_secs))
            .idle_timeout(Duration::from_secs(config.idle_timeout_secs))
            .max_lifetime(Duration::from_secs(config.max_lifetime_secs))
            .connect(&config.url)
            .await?;

        let db = Self { pool };
        db.migrate().await?;
        Ok(db)
    }

    /// Apply any pending migrations (idempotent: already-applied ones are skipped).
    ///
    /// A failed migration surfaces as [`DbError::Migrate`](crate::error::DbError::Migrate),
    /// not `DbError::Sql` — see the README.
    pub async fn migrate(&self) -> Result<()> {
        MIGRATOR.run(&self.pool).await?;
        // `run` is a no-op when everything is already applied, so this is debug
        // rather than info — it fires on every connect regardless of pending work.
        tracing::debug!("database migrations up to date");
        Ok(())
    }

    /// The highest applied migration version, or `0` when none have been applied.
    pub async fn latest_migration_version(&self) -> Result<i64> {
        let row: (i64,) = sqlx::query_as("SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.0)
    }

    /// Escape hatch to the underlying [`PgPool`] for advanced use.
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}
