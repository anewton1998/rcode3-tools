//! `db-migrate` — one-shot: connect to Postgres, apply pending sqlx migrations,
//! then exit.
//!
//! The `db` crate embeds its migrations at compile time (`sqlx::migrate!`) and
//! applies them inside [`Db::connect`], so this binary is a thin CLI that just
//! resolves the connection settings and triggers that path. It is the entry
//! point the rcode3-pyinfra deploy uses to bring the shared `rcode3` database
//! to the current schema version before the task/cron workloads run.
//!
//! Forward-only: there are no down-migrations, so this never reverts. Re-running
//! against an up-to-date database is a no-op (sqlx skips applied versions).
//!
//! Connection settings come from the shared [`DbArgs`] (clap flag → real env →
//! `.env` file → built-in default), exactly like the other task binaries. This
//! binary requires a database: a missing `DATABASE_URL` is a fatal error. The
//! connection string is supplied by the deploy via a `--env-file`, so the
//! password never appears on a command line.

use std::process::ExitCode;

use clap::Parser;
use db::Db;
use task_bin::cli::DbArgs;

/// Apply pending sqlx migrations and exit.
#[derive(Debug, Parser)]
#[command(
    name = "db-migrate",
    version,
    about = "Apply pending sqlx migrations and exit"
)]
struct Cli {
    /// Database connection settings (shared across the task binaries).
    /// This binary requires a database, so `--database-url` / `DATABASE_URL`
    /// must be set.
    #[command(flatten)]
    db_args: DbArgs,
}

#[tokio::main]
async fn main() -> ExitCode {
    // Load `.env` before clap reads the environment, matching the other task
    // binaries. Best-effort: a missing `.env` is normal in production, where
    // real env vars are injected instead.
    let _ = dotenvy::dotenv();

    // Structured logging so the `db` crate's migration tracing is visible;
    // default to `info` when `RUST_LOG` is unset.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    let Some(config) = cli.db_args.to_db_config() else {
        eprintln!(
            "db-migrate: DATABASE_URL is required (set --database-url or the DATABASE_URL env var)"
        );
        return ExitCode::FAILURE;
    };

    // `Db::connect` builds the pool and runs the embedded migrations.
    match Db::connect(&config).await {
        Ok(db) => {
            let version = db.latest_migration_version().await.unwrap_or(0);
            tracing::info!(version, "database migrations applied");
            println!("db-migrate: migrations applied (schema version {version})");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("db-migrate: {err}");
            ExitCode::FAILURE
        }
    }
}
