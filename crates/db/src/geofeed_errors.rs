//! Geofeed problem store (the `geofeed_errors` table).
//!
//! One row per problem noticed while fetching and parsing a geofeed: a file
//! that could not be downloaded, a file-level parse failure, a dropped line,
//! or a repaired line (a warning). The rows let a later public lookup answer
//! "what is wrong with the geofeed behind this IP address" without log
//! scraping, and the `geofeed-purge` sweep retires them together with the
//! results they were found under.
//!
//! Unlike [`crate::geofeed`], this table has **no foreign key** to
//! `rdap_results`. A geofeed fetch failure fails the whole dequeue item, so
//! no result row is stored for it — a cascading FK could not cover exactly
//! the errors that most need recording. Instead the purge mirrors the
//! results' staleness predicate against this table's own
//! `rdap_result_address` + `registry` pair ([`delete_stale_errors_tx`]).
//!
//! The lookup key is the RDAP *query network*, not the queried address
//! alone: `query_start`/`query_end` hold the start–end range of the network
//! object the RDAP lookup returned, so [`find_containing`] answers "which
//! geofeed problems were found under a network containing this IP" via
//! `query_start <= $1 AND query_end >= $1`. Callers must keep stored pairs
//! same-family and ordered (the dequeue's `query_network` guarantees it);
//! when no network was determinable, both columns fall back to the queried
//! address itself, so the error stays attributable to at least that address.
//!
//! Writes go through [`replace_errors_tx`] / [`replace_errors`], which
//! delete an address's existing errors and insert the new set — so the table
//! always shows the *latest verdict per address*: a clean re-run clears the
//! address's errors, and a later fetch failure replaces parse errors with
//! the fetch one. The fetch-failure path records through the pool variant
//! because its item never reaches the result-store transaction.
//!
//! `code` is a stable snake_case sub-classification (free text by design, so
//! new codes need no schema change); `detail` is display text and must not
//! be parsed by callers.
//!
//! Schema rationale (the `kind`/`severity` split and the full `code`
//! taxonomy): `crates/db/migrations/README.md#geofeed_errors`.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use sqlx::{FromRow, Postgres, Transaction, Type};
use strum::{AsRefStr, Display, EnumString};

use crate::error::Result;
use crate::pool::Db;
use crate::results::Registry;

/// Where a recorded geofeed problem happened.
///
/// Mirrors the `geofeed_error_kind` Postgres enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Type, Display, EnumString, AsRefStr)]
#[sqlx(type_name = "geofeed_error_kind", rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum GeofeedErrorKind {
    /// The feed file could not be downloaded (transport, non-2xx, truncated
    /// body).
    Fetch,
    /// The bytes were downloaded but something about them is wrong (file
    /// level or per line).
    Parse,
}

/// How a recorded geofeed problem should read to a consumer.
///
/// Mirrors the `geofeed_error_severity` Postgres enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Type, Display, EnumString, AsRefStr)]
#[sqlx(type_name = "geofeed_error_severity", rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum GeofeedErrorSeverity {
    /// The line was accepted, but only after a repair the publisher should
    /// know about.
    Warning,
    /// A dropped line, an unusable file, or a failed download.
    Error,
}

/// A geofeed problem to persist.
///
/// `code` is the stable snake_case sub-classification (see the migration
/// header for the set the task pipeline produces); `detail` is the
/// human-readable message. `line_number`, `field` and `value` carry the
/// per-line context where the problem has one, and are `None` for
/// file-level and fetch-level problems.
#[derive(Debug, Clone)]
pub struct NewGeofeedError {
    /// The geofeed URL this problem is about.
    pub href: String,
    /// Where the problem happened.
    pub kind: GeofeedErrorKind,
    /// How it should read.
    pub severity: GeofeedErrorSeverity,
    /// Stable snake_case sub-classification (e.g. `http_status`,
    /// `field_invalid`, `region_underscore_separator`).
    pub code: String,
    /// 1-based line number within the source feed, for line-level problems.
    pub line_number: Option<i64>,
    /// The failing field name (`ip_prefix`, `alpha2code`, `region`), for
    /// `field_invalid` problems.
    pub field: Option<String>,
    /// The offending (or pre-repair) raw value, already truncated by the
    /// validator.
    pub value: Option<String>,
    /// Human-readable message. Display text, not a stable token.
    pub detail: String,
}

/// A persisted geofeed problem row (public read shape).
#[derive(Debug, Clone)]
pub struct GeofeedErrorRow {
    /// Primary key.
    pub id: i64,
    /// The queried address this error was found under.
    pub rdap_result_address: IpAddr,
    /// The RIR of that query.
    pub registry: Registry,
    /// The queue job that recorded it, if known.
    pub job_id: Option<i64>,
    /// Start of the RDAP query network this error hangs under.
    pub query_start: IpAddr,
    /// End of the RDAP query network this error hangs under.
    pub query_end: IpAddr,
    /// The geofeed URL the problem is about.
    pub href: String,
    /// Where the problem happened.
    pub kind: GeofeedErrorKind,
    /// How it reads.
    pub severity: GeofeedErrorSeverity,
    /// Stable snake_case sub-classification.
    pub code: String,
    /// Source line number, for line-level problems.
    pub line_number: Option<i64>,
    /// Failing field name, for `field_invalid` problems.
    pub field: Option<String>,
    /// Offending / pre-repair value.
    pub value: Option<String>,
    /// Human-readable message.
    pub detail: String,
    /// When the row was written.
    pub created_at: DateTime<Utc>,
}

/// Private decode row: the three `inet` columns arrive as `IpNet` and are
/// narrowed to `IpAddr` in [`GeofeedErrorRow`].
#[derive(Debug, FromRow)]
struct ErrorRow {
    id: i64,
    rdap_result_address: IpNet,
    registry: Registry,
    job_id: Option<i64>,
    query_start: IpNet,
    query_end: IpNet,
    geofeed_href: String,
    kind: GeofeedErrorKind,
    severity: GeofeedErrorSeverity,
    code: String,
    line_number: Option<i64>,
    field: Option<String>,
    value: Option<String>,
    detail: String,
    created_at: DateTime<Utc>,
}

impl ErrorRow {
    fn into_row(self) -> GeofeedErrorRow {
        GeofeedErrorRow {
            id: self.id,
            rdap_result_address: self.rdap_result_address.network(),
            registry: self.registry,
            job_id: self.job_id,
            query_start: self.query_start.network(),
            query_end: self.query_end.network(),
            href: self.geofeed_href,
            kind: self.kind,
            severity: self.severity,
            code: self.code,
            line_number: self.line_number,
            field: self.field,
            value: self.value,
            detail: self.detail,
            created_at: self.created_at,
        }
    }
}

/// The columns selected for every read of the table.
const SELECT_COLUMNS: &str = "id, rdap_result_address, registry, job_id, query_start, query_end, \
     geofeed_href, kind, severity, code, line_number, field, value, detail, created_at";

/// Replace every geofeed error belonging to `rdap_address` with `errors`.
///
/// Runs inside the caller's transaction: a `DELETE` of the address's current
/// rows followed by a bulk `INSERT` (one `UNNEST` statement), the same
/// shape as [`crate::geofeed::replace_entries`]. Passing an empty `errors`
/// slice clears the address's errors without inserting — a clean re-run
/// leaves nothing behind.
///
/// `query_range` is the RDAP query network the errors hang under (the
/// dequeue's `query_network`). `None` means the response carried no
/// comparable network: both range columns then fall back to `rdap_address`
/// itself, so the lookup key degenerates to that exact address.
///
/// A `Some` range is assumed **ordered and same-family** (`start <= end`,
/// v4 with v4). Through the task pipeline that is guaranteed upstream by
/// `query_network`, but this is a public API: a caller that supplies an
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
    errors: &[NewGeofeedError],
) -> Result<u64> {
    let addr = IpNet::from(rdap_address);
    sqlx::query("DELETE FROM geofeed_errors WHERE rdap_result_address = $1")
        .bind(addr)
        .execute(&mut **tx)
        .await?;

    if errors.is_empty() {
        return Ok(0);
    }

    // The fallback keeps the invariant that the stored range always contains
    // the queried address: the RDAP network of a query always contains the
    // queried IP, and the degenerate (addr, addr) range trivially does.
    let (qs, qe) = query_range.unwrap_or((rdap_address, rdap_address));
    let query_start = IpNet::from(qs);
    let query_end = IpNet::from(qe);

    let hrefs: Vec<&str> = errors.iter().map(|e| e.href.as_str()).collect();
    let kinds: Vec<GeofeedErrorKind> = errors.iter().map(|e| e.kind).collect();
    let severities: Vec<GeofeedErrorSeverity> = errors.iter().map(|e| e.severity).collect();
    let codes: Vec<&str> = errors.iter().map(|e| e.code.as_str()).collect();
    let lines: Vec<Option<i64>> = errors.iter().map(|e| e.line_number).collect();
    let fields: Vec<Option<&str>> = errors.iter().map(|e| e.field.as_deref()).collect();
    let values: Vec<Option<&str>> = errors.iter().map(|e| e.value.as_deref()).collect();
    let details: Vec<&str> = errors.iter().map(|e| e.detail.as_str()).collect();

    let res = sqlx::query(
        "INSERT INTO geofeed_errors
             (rdap_result_address, registry, job_id, query_start, query_end,
              geofeed_href, kind, severity, code, line_number, field, value, detail)
         SELECT $1, $2, $3, $4, $5, v.href, v.kind, v.severity, v.code,
                v.line_number, v.field, v.value, v.detail
         FROM UNNEST($6::text[], $7::geofeed_error_kind[], $8::geofeed_error_severity[], $9::text[],
                    $10::bigint[], $11::text[], $12::text[], $13::text[])
             AS v(href, kind, severity, code, line_number, field, value, detail)",
    )
    .bind(addr)
    .bind(registry)
    .bind(job_id)
    .bind(query_start)
    .bind(query_end)
    .bind(&hrefs)
    .bind(&kinds)
    .bind(&severities)
    .bind(&codes)
    .bind(&lines)
    .bind(&fields)
    .bind(&values)
    .bind(&details)
    .execute(&mut **tx)
    .await?;
    Ok(res.rows_affected())
}

/// [`replace_errors_tx`] on its own transaction, for callers that record
/// outside the result-store transaction — the geofeed fetch-failure path,
/// which never reaches the result upsert.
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
    errors: &[NewGeofeedError],
) -> Result<u64> {
    let mut tx = db.pool().begin().await?;
    let n = replace_errors_tx(&mut tx, rdap_address, registry, job_id, query_range, errors).await?;
    tx.commit().await?;
    Ok(n)
}

/// Find every error whose RDAP query network equals or contains `query`
/// (`query_start <= $1 AND query_end >= $1`), oldest first.
///
/// Because stored pairs are same-family and ordered, a v4 query can never
/// match a v6 row and vice versa: all v4 addresses sort before all v6 ones,
/// so the two-sided comparison fails for every cross-family pair.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database
/// failure.
pub async fn find_containing(db: &Db, query: IpAddr) -> Result<Vec<GeofeedErrorRow>> {
    let q = IpNet::from(query);
    let rows = sqlx::query_as::<_, ErrorRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {SELECT_COLUMNS} FROM geofeed_errors \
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
        sqlx::query_scalar("SELECT COUNT(*) FROM geofeed_errors WHERE rdap_result_address = $1")
            .bind(addr)
            .fetch_one(db.pool())
            .await?;
    Ok(n)
}

/// Count every error currently stored under `registry`, in `tx`.
///
/// The denominator for the purge's volume-tolerance guard: the guard must
/// weigh the error table against the results table so a truncated
/// delegation load cannot wipe a registry's whole `geofeed_errors` set
/// while the results-only ratio stays blind to it (fetch-failure errors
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
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM geofeed_errors WHERE registry = $1")
        .bind(registry)
        .fetch_one(&mut **tx)
        .await?;
    Ok(n as u64)
}

/// The staleness predicate for error rows, shaped exactly like
/// [`crate::results`]'s: an error is **stale** when the delegation table no
/// longer vouches for the address it was found under — no `nro_ip_networks`
/// row both *contains* `rdap_result_address` and carries the *same
/// registry*.
///
/// Qualified against the bare table name (`geofeed_errors.…`) so the same
/// fragment embeds in both the `SELECT COUNT` and the `DELETE` forms. The
/// containment arm is served by the GiST `nro_ip_networks_net_gist` index,
/// the registry arm by `geofeed_errors_registry_idx`.
const STALE_CLAUSE: &str = "NOT EXISTS ( \
     SELECT 1 FROM nro_ip_networks n \
     WHERE n.registry = geofeed_errors.registry \
       AND n.network >>= geofeed_errors.rdap_result_address)";

/// Count `registry`'s errors that no same-registry delegation contains —
/// the purge's candidate set.
///
/// This is deliberately independent of `rdap_results`: a fetch-failure
/// error has no result row beside it, but its address can still be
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
        "SELECT COUNT(*) FROM geofeed_errors WHERE registry = $1 AND {STALE_CLAUSE}"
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
        "DELETE FROM geofeed_errors \
         WHERE id IN ( \
             SELECT id FROM geofeed_errors \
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
        assert_eq!(GeofeedErrorKind::Fetch.to_string(), "fetch");
        assert_eq!(GeofeedErrorKind::Parse.to_string(), "parse");
        assert_eq!(GeofeedErrorSeverity::Warning.to_string(), "warning");
        assert_eq!(GeofeedErrorSeverity::Error.to_string(), "error");
    }

    #[test]
    fn kind_parses_back_from_its_token() {
        // GIVEN the rendered tokens
        // WHEN parsed back
        // THEN each round-trips
        assert_eq!(
            "fetch".parse::<GeofeedErrorKind>().unwrap(),
            GeofeedErrorKind::Fetch
        );
        assert_eq!(
            "parse".parse::<GeofeedErrorKind>().unwrap(),
            GeofeedErrorKind::Parse
        );
        assert_eq!(
            "warning".parse::<GeofeedErrorSeverity>().unwrap(),
            GeofeedErrorSeverity::Warning
        );
        assert_eq!(
            "error".parse::<GeofeedErrorSeverity>().unwrap(),
            GeofeedErrorSeverity::Error
        );
    }
}
