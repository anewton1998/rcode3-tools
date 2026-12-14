//! RDAP query problem store (the `rdap_errors` table).
//!
//! Commentary: `crates/db/src/README.md#error-stores`.
//! Schema rationale: `crates/db/migrations/README.md#rdap_errors`.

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
/// Reuses the `geofeed_error_severity` Postgres enum (the warning/error
/// vocabulary is generic, so no separate type is minted).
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
    /// Stable snake_case sub-classification (e.g. `transport`, `http_status`,
    /// `not_found`) — see the migrations README for the full set.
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
/// Runs inside the caller's transaction: a `DELETE` of the address's current
/// rows followed by a bulk `INSERT` (one `UNNEST` statement). Passing an empty
/// `errors` slice clears the address's errors without inserting — a run whose
/// RDAP query succeeds leaves nothing behind.
///
/// `query_range` is the delegated network the errors hang under. `None` means
/// the block size was unparseable: both range columns then fall back to
/// `rdap_address` itself. A `Some` range is assumed **ordered and same-family**
/// — see the README for what a violation costs. Returns the number of rows
/// inserted.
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
/// match a v6 row and vice versa — see the README.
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

/// Find every error whose delegated network overlaps `query`
/// (`query_start <= $q_end AND query_end >= $q_start`), oldest first.
///
/// The range form of [`find_containing`]: a bare address query is the degenerate
/// one-address range and behaves identically. Because stored pairs are
/// same-family and ordered, a v4 query can never match a v6 row and vice
/// versa — the two-sided comparison excludes the other family on both arms.
pub async fn find_overlapping(db: &Db, query: IpNet, limit: i64) -> Result<Vec<RdapErrorRow>> {
    let rows = sqlx::query_as::<_, ErrorRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SELECT_COLUMNS} FROM rdap_errors \
         WHERE query_start <= $2 AND query_end >= $1 \
         ORDER BY id LIMIT $3"
    )))
    .bind(IpNet::from(query.network()))
    .bind(IpNet::from(query.broadcast()))
    .bind(limit)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(ErrorRow::into_row).collect())
}

/// Count every error currently stored for `rdap_address`.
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
/// The denominator for the purge's volume-tolerance guard — see the README.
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
/// `nro_ip_networks` row both *contains* `rdap_result_address` and carries
/// the *same* registry. Qualified against the bare table name so the same
/// fragment embeds in both the `SELECT COUNT` and the `DELETE` forms.
///
/// Same b-tree containment probe as [`crate::results::STALE_CLAUSE`]; see there
/// for why it is shaped this way and what it rests on.
pub(crate) const STALE_CLAUSE: &str = "NOT EXISTS ( \
     SELECT 1 FROM LATERAL ( \
         SELECT n.net_end AS cand_end FROM nro_ip_networks n \
         WHERE n.registry = rdap_errors.registry \
           AND n.family = family(rdap_errors.rdap_result_address) \
           AND n.net_start <= substring(inet_send(rdap_errors.rdap_result_address) FROM 5) \
         ORDER BY n.net_start DESC LIMIT 1 \
     ) c \
     WHERE c.cand_end >= substring(inet_send(rdap_errors.rdap_result_address) FROM 5))";

/// Count `registry`'s errors that no same-registry delegation contains —
/// the purge's candidate set.
///
/// Deliberately independent of `rdap_results` — see the README.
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

/// Delete up to `batch` of `registry`'s stale errors in `tx`, returning the
/// number of rows deleted.
///
/// Callers loop until a call returns `0` to drain the candidate set in bounded
/// batches. Runs under the same stale-purge advisory lock as
/// [`crate::results::delete_stale_results_tx`], and only after the
/// disjointness audit ([`crate::nro::count_overlaps_for_registry_tx`]) has
/// passed in this same snapshot.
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
