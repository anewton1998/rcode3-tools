//! Environment-variable helpers for the database connection string.

use crate::{DbError, Result};

/// Read the Postgres connection string from `DATABASE_URL`.
///
/// Returns the trimmed value, or [`DbError::Config`] when the variable is
/// unset or blank. Binaries that require a database call this at startup so
/// a forgotten value fails fast rather than at first use.
pub fn database_url_from_env() -> Result<String> {
    let raw = match std::env::var("DATABASE_URL") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => String::new(),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(DbError::config("DATABASE_URL is set but not valid UTF-8"));
        }
    };
    let url = raw.trim();
    if url.is_empty() {
        return Err(DbError::config(
            "DATABASE_URL is required (set the env var or a .env entry)",
        ));
    }
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Clear `DATABASE_URL`. Each env-touching test calls this first (via
    /// `set_database_url` or directly) so a panicking test's leftovers can't
    /// leak.
    fn clear_database_url() {
        // SAFETY: every test that reads or mutates the environment carries
        // `#[serial(env)]`, so no two env-touching tests run concurrently
        // and no other thread reads the environment. Any future test in this
        // crate that reads or mutates the environment must also carry
        // `serial(env)`.
        unsafe { std::env::remove_var("DATABASE_URL") };
    }

    fn set_database_url(value: Option<&str>) {
        clear_database_url();
        if let Some(v) = value {
            // SAFETY: see `clear_database_url` — all env mutation is under `serial(env)`.
            unsafe { std::env::set_var("DATABASE_URL", v) };
        }
    }

    #[test]
    #[serial_test::serial(env)]
    fn returns_url_when_set() {
        // GIVEN a connection string in the environment
        set_database_url(Some("postgres://h/db"));
        // WHEN reading it
        let url = database_url_from_env().expect("set URL must succeed");
        // THEN the value is returned as-is
        assert_eq!(url, "postgres://h/db");
    }

    #[test]
    #[serial_test::serial(env)]
    fn trims_surrounding_whitespace() {
        // GIVEN a padded connection string
        set_database_url(Some("  postgres://h/db  "));
        // WHEN reading it
        let url = database_url_from_env().expect("padded URL must succeed");
        // THEN the value is trimmed
        assert_eq!(url, "postgres://h/db");
    }

    #[test]
    #[serial_test::serial(env)]
    fn errors_when_unset() {
        // GIVEN no connection string in the environment
        set_database_url(None);
        // WHEN reading it
        let err = database_url_from_env().expect_err("unset URL must fail");
        // THEN the error is a Config error naming the variable
        assert!(matches!(err, DbError::Config(_)));
        assert!(err.to_string().contains("DATABASE_URL is required"));
    }

    #[test]
    #[serial_test::serial(env)]
    fn errors_when_blank() {
        // GIVEN a blank connection string (a forgotten value)
        set_database_url(Some("   "));
        // WHEN reading it
        let err = database_url_from_env().expect_err("blank URL must fail");
        // THEN the error is a Config error naming the variable
        assert!(matches!(err, DbError::Config(_)));
        assert!(err.to_string().contains("DATABASE_URL is required"));
    }

    #[test]
    #[cfg(unix)]
    #[serial_test::serial(env)]
    fn errors_when_not_utf8() {
        use std::os::unix::ffi::OsStringExt;

        // GIVEN a connection string that is not valid UTF-8
        clear_database_url();
        // SAFETY: see `set_database_url` — all env mutation is under `serial(env)`.
        unsafe {
            std::env::set_var(
                "DATABASE_URL",
                std::ffi::OsString::from_vec(vec![0xff, 0xfe, 0x2f]),
            )
        };
        // WHEN reading it
        let err = database_url_from_env().expect_err("non-UTF-8 URL must fail");
        // THEN the error is a Config error reporting the encoding, not "required"
        assert!(matches!(err, DbError::Config(_)));
        assert!(err.to_string().contains("not valid UTF-8"));
    }
}
