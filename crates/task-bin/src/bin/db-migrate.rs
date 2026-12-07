//! `db-migrate` — one-shot: connect to Postgres, apply pending sqlx
//! migrations, then exit. The deploy's schema entry point.
//!
//! Commentary: `crates/task-bin/src/README.md#binaries`.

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
