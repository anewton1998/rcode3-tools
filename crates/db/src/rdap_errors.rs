//! RDAP query problem store (the `rdap_errors` table).
//!
//! One row per problem noticed while running the RDAP query that fronts a
//! geofeed: the query could not be made (transport / bootstrap), it
//! answered a bad status (a retryable 5xx, or a 404 for a block the NRO
//! snapshot says is delegated), or the body came back unparseable. The
//! rows let a later public lookup answer "what is wrong with the RDAP
//! behind this IP address" without log scraping, and the `geofeed-purge`
//! sweep retires them together with the results they were found under.
//!
//! This is the RDAP-query sibling of [`crate::geofeed_errors`], kept as a
//! **separate table** because the two failure vocabularies and column sets
//! genuinely differ (a geofeed error names an `href` and carries per-line
//! context; an RDAP-query failure has neither).
//!
//! Like [`crate::geofeed_errors`], this table has **no foreign key** to
//! `rdap_results`: an RDAP-query failure fails the whole dequeue item, so
//! no result row is stored for it. The purge mirrors the results'
//! staleness predicate against this table's own `rdap_result_address` +
//! `registry` pair ([`delete_stale_errors_tx`]).
//!
//! The lookup key is the **delegated network**, not the RDAP response
//! network — the key difference from [`crate::geofeed_errors`]. A geofeed
//! error hangs under the network the RDAP *response* reported (the query
//! succeeded). An RDAP-query failure has no response, so it hangs under
//! the delegated block the queue record describes: the dequeue queries
//! only the record's start address, but the record also carries the block
//! size, so the full `[start, end]` is reconstructed upstream and stored
//! here. [`find_containing`] answers "which RDAP problems were found under
//! a delegated network containing this IP" via
//! `query_start <= $1 AND query_end >= $1`. Stored pairs are same-family
//! and ordered, which is what makes the two-sided comparison unable to
//! cross-match v4 rows against a v6 query — all v4 addresses sort before
//! all v6 ones. When the block size was unparseable, both columns fall
//! back to the queried address itself.
//!
//! Writes go through [`replace_errors_tx`] / [`replace_errors`], which
//! delete an address's existing errors and insert the new set — so the
//! table always shows the *latest verdict per address*: a run whose RDAP
//! query succeeds clears the address's errors, and a later failure
//! replaces them with the new one. The failure paths record through the
//! pool variant because they never reach the result-store transaction.
//!
//! `code` is a stable snake_case sub-classification (free text by design,
//! so new codes need no schema change); `detail` is display text and must
//! not be parsed by callers.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use sqlx::{FromRow, Postgres, Transaction, Type};
use strum::{AsRefStr, Display, EnumString};

use crate::error::Result;
use crate::pool::Db;
use crate::results::Registry;

/// Where a recorded RDAP-query problem happened.
///
/// Mirrors the `rdap_error_kind` Postgres enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Type, Display, EnumString, AsRefStr)]
#[sqlx(type_name = "rdap_error_kind", rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum RdapErrorKind {
    /// The query could not be made (DNS, refused, timeout, no bootstrap
    /// server).
    Transport,
    /// The query reached the server but the status is not a storable answer
    /// (a retryable 5xx, or a 404).
    Status,
    /// The body came back but is not a valid RDAP document.
    Parse,
}

/// How a recorded RDAP-query problem should read to a consumer.
///
/// Reuses the `geofeed_error_severity` Postgres enum (see the migration
/// header): the warning/error vocabulary is generic, so no separate
/// `rdap_error_severity` type is minted. Every RDAP-query failure is an
/// [`Error`](Self::Error) today; [`Warning`](Self::Warning) is reserved for
/// a future soft signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Type, Display, EnumString, AsRefStr)]
#[sqlx(type_name = "geofeed_error_severity", rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum RdapErrorSeverity {
    /// Reserved for a future soft RDAP signal.
    Warning,
    /// The RDAP query failed: unreachable, a bad status, or unparseable.
    Error,
}

/// An RDAP-query problem to persist.
///
/// `code` is the stable snake_case sub-classification (see the migration
/// header for the set the task pipeline produces); `detail` is the
/// human-readable message.
#[derive(Debug, Clone)]
pub struct NewRdapError {
    /// Where the problem happened.
    pub kind: RdapErrorKind,
    /// How it should read.
    pub severity: RdapErrorSeverity,
    /// Stable snake_case sub-classification: `transport`, `bootstrap`,
    /// `parse`, `serde`, `unknown_response`, `wrong_json_type`,
    /// `addr_parse`, `cidr_parse`, `invalid_network_type`, `http_status`,
    /// `not_found`.
    pub code: String,
    /// Human-readable message. Display text, not a stable token.
    pub detail: String,
}

/// A persisted RDAP-query problem row (public read shape).
#[derive(Debug, Clone)]
pub struct RdapErrorRow {
    /// Primary key.
    pub id: i64,
    /// The queried address this error was found under.
    pub rdap_result_address: IpAddr,
    /// The RIR of that query.
    pub registry: Registry,
    /// The queue job that recorded it, if known.
    pub job_id: Option<i64>,
    /// Start of the delegated network this error hangs under.
    pub query_start: IpAddr,
    /// End of the delegated network this error hangs under.
    pub query_end: IpAddr,
    /// Where the problem happened.
    pub kind: RdapErrorKind,
    /// How it reads.
    pub severity: RdapErrorSeverity,
    /// Stable snake_case sub-classification.
    pub code: String,
    /// Human-readable message.
    pub detail: String,
    /// When the row was written.
    pub created_at: DateTime<Utc>,
}

/// Private decode row: the three `inet` columns arrive as `IpNet` and are
/// narrowed to `IpAddr` in [`RdapErrorRow`].
#[derive(Debug, FromRow)]
struct ErrorRow {
    id: i64,
    rdap_result_address: IpNet,
    registry: Registry,
    job_id: Option<i64>,
    query_start: IpNet,
    query_end: IpNet,
    kind: RdapErrorKind,
    severity: RdapErrorSeverity,
    code: String,
    detail: String,
    created_at: DateTime<Utc>,
}

impl ErrorRow {
    fn into_row(self) -> RdapErrorRow {
        RdapErrorRow {
            id: self.id,
            rdap_result_address: self.rdap_result_address.network(),
            registry: self.registry,
            job_id: self.job_id,
            query_start: self.query_start.network(),
            query_end: self.query_end.network(),
            kind: self.kind,
            severity: self.severity,
            code: self.code,
            detail: self.detail,
            created_at: self.created_at,
        }
    }
}

/// The columns selected for every read of the table.
const SELECT_COLUMNS: &str = "id, rdap_result_address, registry, job_id, query_start, query_end, \
     kind, severity, code, detail, created_at";

/// Replace every RDAP-query error belonging to `rdap_address` with `errors`.
///
/// Runs inside the caller's transaction: a `DELETE` of the address's
/// current rows followed by a bulk `INSERT` (one `UNNEST` statement), the
/// same shape as [`crate::geofeed_errors::replace_errors_tx`]. Passing an
/// empty `errors` slice clears the address's errors without inserting — a
/// run whose RDAP query succeeds leaves nothing behind.
///
/// `query_range` is the delegated network the errors hang under (the
/// dequeue's `delegated_range`). `None` means the block size was
/// unparseable: both range columns then fall back to `rdap_address`
/// itself, so the lookup key degenerates to that exact address.
///
/// A `Some` range is assumed **ordered and same-family** (`start <= end`,
/// v4 with v4). Through the task pipeline that is guaranteed upstream by
/// `delegated_range`, but this is a public API: a caller that supplies an
/// inverted or cross-family `query_range` breaks the cross-family lookup
/// invariant in [`find_containing`] silently — the stored pair simply
/// stops matching the addresses it should. The `None` fallback is the only
/// case this function enforces containment for.
///
/// Returns the number of rows inserted.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database
/// failure.
#[allow(clippy::too_many_arguments)]
pub async fn replace_errors_tx(
    tx: &mut Transaction<'_, Postgres>,
    rdap_address: IpAddr,
    registry: Registry,
    job_id: Option<i64>,
    query_range: Option<(IpAddr, IpAddr)>,
    errors: &[NewRdapError],
) -> Result<u64> {
    let addr = IpNet::from(rdap_address);
    sqlx::query("DELETE FROM rdap_errors WHERE rdap_result_address = $1")
        .bind(addr)
        .execute(&mut **tx)
        .await?;

    if errors.is_empty() {
        return Ok(0);
    }

    // The fallback keeps the invariant that the stored range always
    // contains the queried address: the delegated block always contains
    // the start address that was queried, and the degenerate
    // (addr, addr) range trivially does.
    let (qs, qe) = query_range.unwrap_or((rdap_address, rdap_address));
    let query_start = IpNet::from(qs);
    let query_end = IpNet::from(qe);

    let kinds: Vec<RdapErrorKind> = errors.iter().map(|e| e.kind).collect();
    let severities: Vec<RdapErrorSeverity> = errors.iter().map(|e| e.severity).collect();
    let codes: Vec<&str> = errors.iter().map(|e| e.code.as_str()).collect();
    let details: Vec<&str> = errors.iter().map(|e| e.detail.as_str()).collect();

    let res = sqlx::query(
        "INSERT INTO rdap_errors
             (rdap_result_address, registry, job_id, query_start, query_end,
              kind, severity, code, detail)
         SELECT $1, $2, $3, $4, $5, v.kind, v.severity, v.code, v.detail
         FROM UNNEST($6::rdap_error_kind[], $7::geofeed_error_severity[], $8::text[], $9::text[])
             AS v(kind, severity, code, detail)",
    )
    .bind(addr)
    .bind(registry)
    .bind(job_id)
    .bind(query_start)
    .bind(query_end)
    .bind(&kinds)
    .bind(&severities)
    .bind(&codes)
    .bind(&details)
    .execute(&mut **tx)
    .await?;
    Ok(res.rows_affected())
}

/// [`replace_errors_tx`] on its own transaction, for callers that record
/// outside the result-store transaction — the RDAP-query failure paths,
/// which never reach the result upsert.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database
/// failure (including a failed commit, which rolls the replace back).
#[allow(clippy::too_many_arguments)]
pub async fn replace_errors(
    db: &Db,
    rdap_address: IpAddr,
    registry: Registry,
    job_id: Option<i64>,
    query_range: Option<(IpAddr, IpAddr)>,
    errors: &[NewRdapError],
) -> Result<u64> {
    let mut tx = db.pool().begin().await?;
    let n = replace_errors_tx(&mut tx, rdap_address, registry, job_id, query_range, errors).await?;
    tx.commit().await?;
    Ok(n)
}

/// Find every error whose delegated network equals or contains `query`
/// (`query_start <= $1 AND query_end >= $1`), oldest first.
///
/// Because stored pairs are same-family and ordered, a v4 query can never
/// match a v6 row and vice versa: all v4 addresses sort before all v6
/// ones, so the two-sided comparison fails for every cross-family pair.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database
/// failure.
pub async fn find_containing(db: &Db, query: IpAddr) -> Result<Vec<RdapErrorRow>> {
    let q = IpNet::from(query);
    let rows = sqlx::query_as::<_, ErrorRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SELECT_COLUMNS} FROM rdap_errors \
         WHERE query_start <= $1 AND query_end >= $1 \
         ORDER BY id"
    )))
    .bind(q)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(ErrorRow::into_row).collect())
}

/// Count every error currently stored for `rdap_address`.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database
/// failure.
pub async fn count_for_result(db: &Db, rdap_address: IpAddr) -> Result<i64> {
    let addr = IpNet::from(rdap_address);
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM rdap_errors WHERE rdap_result_address = $1")
            .bind(addr)
            .fetch_one(db.pool())
            .await?;
    Ok(n)
}

/// Count every error currently stored under `registry`, in `tx`.
///
/// The denominator for the purge's volume-tolerance guard: the guard must
/// weigh the error table against the results table so a truncated
/// delegation load cannot wipe a registry's whole `rdap_errors` set while
/// the results-only ratio stays blind to it (RDAP-query-failure errors
/// live in blocks that store no result row).
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database
/// failure.
pub async fn count_for_registry_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
) -> Result<u64> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rdap_errors WHERE registry = $1")
        .bind(registry)
        .fetch_one(&mut **tx)
        .await?;
    Ok(n as u64)
}

/// The staleness predicate for error rows, shaped exactly like
/// [`crate::results`]'s: an error is **stale** when the delegation table
/// no longer vouches for the address it was found under — no
/// `nro_ip_networks` row both *contains* `rdap_result_address` and
/// carries the *same registry*.
///
/// Qualified against the bare table name (`rdap_errors.…`) so the same
/// fragment embeds in both the `SELECT COUNT` and the `DELETE` forms. The
/// containment arm is served by the GiST `nro_ip_networks_net_gist` index,
/// the registry arm by `rdap_errors_registry_idx`.
const STALE_CLAUSE: &str = "NOT EXISTS ( \
     SELECT 1 FROM nro_ip_networks n \
     WHERE n.registry = rdap_errors.registry \
       AND n.network >>= rdap_errors.rdap_result_address)";

/// Count `registry`'s errors that no same-registry delegation contains —
/// the purge's candidate set.
///
/// This is deliberately independent of `rdap_results`: an RDAP-query
/// failure has no result row beside it, but its address can still be
/// undeligated, and the purge must retire it all the same.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database
/// failure.
pub async fn count_stale_errors_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
) -> Result<u64> {
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM rdap_errors WHERE registry = $1 AND {STALE_CLAUSE}"
    )))
    .bind(registry)
    .fetch_one(&mut **tx)
    .await?;
    Ok(n as u64)
}

/// Delete up to `batch` of `registry`'s stale errors in `tx`, returning
/// the number of rows deleted.
///
/// Callers loop until a call returns `0` to drain the whole candidate set
/// in bounded batches, exactly like
/// [`crate::results::delete_stale_results_tx`]. Runs under the same
/// stale-purge advisory lock so the guard reads and the doomed sets agree.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database
/// failure.
pub async fn delete_stale_errors_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
    batch: u64,
) -> Result<u64> {
    let batch: i64 = i64::try_from(batch)
        .map_err(|_| crate::error::DbError::Config(format!("batch {batch} exceeds i64::MAX")))?;
    let res = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM rdap_errors \
         WHERE id IN ( \
             SELECT id FROM rdap_errors \
             WHERE registry = $1 AND {STALE_CLAUSE} \
             LIMIT $2 \
         )"
    )))
    .bind(registry)
    .bind(batch)
    .execute(&mut **tx)
    .await?;
    Ok(res.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_tokens_are_stable_snake_case() {
        // GIVEN each kind variant
        // WHEN rendered
        // THEN the tokens match the Postgres enum labels
        assert_eq!(RdapErrorKind::Transport.to_string(), "transport");
        assert_eq!(RdapErrorKind::Status.to_string(), "status");
        assert_eq!(RdapErrorKind::Parse.to_string(), "parse");
        assert_eq!(RdapErrorSeverity::Warning.to_string(), "warning");
        assert_eq!(RdapErrorSeverity::Error.to_string(), "error");
    }

    #[test]
    fn kind_parses_back_from_its_token() {
        // GIVEN the rendered tokens
        // WHEN parsed back
        // THEN each round-trips
        assert_eq!(
            "transport".parse::<RdapErrorKind>().unwrap(),
            RdapErrorKind::Transport
        );
        assert_eq!(
            "status".parse::<RdapErrorKind>().unwrap(),
            RdapErrorKind::Status
        );
        assert_eq!(
            "parse".parse::<RdapErrorKind>().unwrap(),
            RdapErrorKind::Parse
        );
        assert_eq!(
            "warning".parse::<RdapErrorSeverity>().unwrap(),
            RdapErrorSeverity::Warning
        );
        assert_eq!(
            "error".parse::<RdapErrorSeverity>().unwrap(),
            RdapErrorSeverity::Error
        );
    }
}
