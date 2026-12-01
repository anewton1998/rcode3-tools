//! Connection configuration.
//!
//! [`DbConfig`] is a plain settings struct: the Postgres connection string plus
//! pool-sizing knobs, each with a default tuned for a small service. The library
//! deliberately does **not** read the environment — callers build a `DbConfig`
//! themselves (the `task-bin` binaries assemble one from clap flags + env) and
//! hand it to [`Db::connect`](crate::pool::Db::connect). Keeping env-reading out
//! of the library means a single, explicit source of truth for where a value came
//! from, and lets the `db` crate stay free of `dotenvy`.

/// Pool + connection settings for [`Db`](crate::pool::Db).
///
/// The only mandatory field is `url`; everything else has a default tuned for a
/// small service. Build one directly (or from a CLI) and pass it to
/// [`Db::connect`](crate::pool::Db::connect).
#[derive(Debug, Clone)]
pub struct DbConfig {
    /// Postgres connection string, e.g.
    /// `postgres://user:pass@host:5432/dbname`.
    pub url: String,
    /// Maximum pooled connections.
    pub max_connections: u32,
    /// Minimum idle connections kept warm.
    pub min_connections: u32,
    /// Max time (seconds) a checkout waits for a free connection before erroring.
    pub acquire_timeout_secs: u64,
    /// Max idle (seconds) before a connection is closed.
    pub idle_timeout_secs: u64,
    /// Max lifetime (seconds) of a pooled connection before recycling.
    pub max_lifetime_secs: u64,
}

impl Default for DbConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            max_connections: 10,
            min_connections: 0,
            acquire_timeout_secs: 30,
            idle_timeout_secs: 600,
            max_lifetime_secs: 1800,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        // GIVEN the default config
        let cfg = DbConfig::default();
        // THEN the pool sizing is a reasonable small-service baseline
        assert_eq!(cfg.max_connections, 10);
        assert_eq!(cfg.min_connections, 0);
        assert!(cfg.url.is_empty());
    }
}
