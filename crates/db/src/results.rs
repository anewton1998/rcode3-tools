//! RDAP result store (the `rdap_results` table).
//!
//! Commentary: `crates/db/src/README.md#results`.
//! Schema rationale: `crates/db/migrations/README.md#rdap_results`.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use sqlx::{Executor, FromRow, Postgres, Transaction, Type};
use strum::{AsRefStr, Display, EnumIter, EnumString, IntoEnumIterator};

use crate::error::Result;
use crate::geofeed::{GeofeedClaim, classify_range};
use crate::pool::Db;

/// A Regional Internet Registry that serves RDAP (the `rdap_results.registry`
/// Postgres enum).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Type, Display, EnumString, EnumIter, AsRefStr,
)]
#[sqlx(type_name = "rir_registry", rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum Registry {
    /// American Registry for Internet Numbers.
    Arin,
    /// Réseaux IP Européens Network Coordination Centre.
    Ripencc,
    /// Asia-Pacific Network Information Centre.
    Apnic,
    /// Latin American and Caribbean Internet Addresses Registry.
    Lacnic,
    /// African Network Information Center.
    Afrinic,
}

/// Every RIR that serves RDAP, in a stable order.
pub fn all_registries() -> Vec<Registry> {
    Registry::iter().collect()
}

/// The RFC 9632 §5 RPKI authenticator extracted from a geofeed file, stored on
/// the `rdap_results` row that advertised the feed.
///
/// `start`/`end` are the address range declared in the `# RPKI Signature:`
/// markers; `base64` is the CMS blob exactly as written in the feed (the `# `
/// prefixes stripped and the wrapped lines concatenated) — stored undecoded so a
/// downstream verifier can re-decode the original bytes.
#[derive(Debug, Clone)]
pub struct NewGeofeedSignature {
    /// Declared start of the signed address range.
    pub start: IpAddr,
    /// Declared end of the signed address range.
    pub end: IpAddr,
    /// The Base64 CMS signature blob, as written in the feed.
    pub base64: String,
}

/// A stored RDAP result (latest per address).
#[derive(Debug, Clone)]
pub struct RdapResult {
    /// The queried address.
    pub address: IpAddr,
    /// The RIR registry that served it.
    pub registry: Registry,
    /// The queue job that last wrote this row, if recorded.
    pub job_id: Option<i64>,
    /// The request URI the response came from, if known.
    pub request_url: Option<String>,
    /// The RDAP response body as JSON text.
    pub response: String,
    /// The advertised RFC 9877 geofeed URL, if any.
    pub geofeed_href: Option<String>,
    /// The downloaded geofeed bytes, if any.
    pub geofeed_csv: Option<Vec<u8>>,
    /// Start of the feed's RPKI signature range, if the feed was signed.
    pub geofeed_sig_start: Option<IpAddr>,
    /// End of the feed's RPKI signature range, if the feed was signed.
    pub geofeed_sig_end: Option<IpAddr>,
    /// The feed's Base64 RPKI signature blob, if present.
    pub geofeed_sig_base64: Option<String>,
    /// How the feed's signature range relates to the RDAP query's own network —
    /// the per-signature counterpart to the per-line `claim`/`sig_claim` on
    /// [`crate::geofeed::GeofeedEntryRow`]. Derived at write time by the upsert
    /// (see [`upsert_rdap_result`]); see the README for the `NotApplicable`
    /// sourcing.
    pub geofeed_sig_query_claim: GeofeedClaim,
    /// When this row was last written.
    pub queried_at: DateTime<Utc>,
}

/// Private decode row: `address` arrives as `IpNet` (the `inet` mapping) and is
/// narrowed to `IpAddr` in [`RdapResult`].
#[derive(Debug, FromRow)]
struct RdapRow {
    address: IpNet,
    registry: Registry,
    job_id: Option<i64>,
    request_url: Option<String>,
    response: String,
    geofeed_href: Option<String>,
    geofeed_csv: Option<Vec<u8>>,
    geofeed_sig_start: Option<IpNet>,
    geofeed_sig_end: Option<IpNet>,
    geofeed_sig_base64: Option<String>,
    geofeed_sig_query_claim: GeofeedClaim,
    queried_at: DateTime<Utc>,
}

impl RdapRow {
    fn into_result(self) -> RdapResult {
        RdapResult {
            address: self.address.network(),
            registry: self.registry,
            job_id: self.job_id,
            request_url: self.request_url,
            response: self.response,
            geofeed_href: self.geofeed_href,
            geofeed_csv: self.geofeed_csv,
            geofeed_sig_start: self.geofeed_sig_start.map(|n| n.network()),
            geofeed_sig_end: self.geofeed_sig_end.map(|n| n.network()),
            geofeed_sig_base64: self.geofeed_sig_base64,
            geofeed_sig_query_claim: self.geofeed_sig_query_claim,
            queried_at: self.queried_at,
        }
    }
}

/// Insert or update the result for `address` on a given executor (pool or
/// transaction). Shared by [`upsert_rdap_result`] and [`upsert_rdap_result_tx`].
#[allow(clippy::too_many_arguments)]
async fn upsert_exec<'e, Ex>(
    exec: Ex,
    address: IpAddr,
    registry: Registry,
    job_id: Option<i64>,
    request_url: Option<&str>,
    response_json: &str,
    geofeed_href: Option<&str>,
    geofeed_csv: Option<&[u8]>,
    signature: Option<&NewGeofeedSignature>,
    query_network: Option<(IpAddr, IpAddr)>,
) -> Result<()>
where
    Ex: Executor<'e, Database = Postgres>,
{
    let addr = IpNet::from(address);
    // The signature range is stored as `inet` host routes; bind via `IpNet` and
    // let the read path narrow back to `IpAddr`.
    let sig_start = signature.map(|s| IpNet::from(s.start));
    let sig_end = signature.map(|s| IpNet::from(s.end));
    let sig_b64 = signature.map(|s| s.base64.as_str());
    // The per-signature overclaim axis is derived here rather than taken from the
    // caller, so a stored claim can never contradict the `geofeed_sig_*` columns
    // beside it — the same discipline `geofeed::replace_entries` applies to the
    // `alpha2code` case fold. `None` on either side (unsigned feed, or no
    // comparable query network) yields `NotApplicable`.
    let sig_query_claim = classify_range(signature.map(|s| (s.start, s.end)), query_network);
    sqlx::query(
        "INSERT INTO rdap_results
             (address, registry, job_id, request_url, response, geofeed_href, geofeed_csv,
              geofeed_sig_start, geofeed_sig_end, geofeed_sig_base64, geofeed_sig_query_claim)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (address) DO UPDATE SET
             registry     = EXCLUDED.registry,
             job_id       = EXCLUDED.job_id,
             request_url  = EXCLUDED.request_url,
             response     = EXCLUDED.response,
             geofeed_href = EXCLUDED.geofeed_href,
             geofeed_csv  = EXCLUDED.geofeed_csv,
             geofeed_sig_start  = EXCLUDED.geofeed_sig_start,
             geofeed_sig_end    = EXCLUDED.geofeed_sig_end,
             geofeed_sig_base64 = EXCLUDED.geofeed_sig_base64,
             geofeed_sig_query_claim = EXCLUDED.geofeed_sig_query_claim,
             queried_at   = now()",
    )
    .bind(addr)
    .bind(registry)
    .bind(job_id)
    .bind(request_url)
    .bind(response_json)
    .bind(geofeed_href)
    .bind(geofeed_csv)
    .bind(sig_start)
    .bind(sig_end)
    .bind(sig_b64)
    .bind(sig_query_claim)
    .execute(exec)
    .await?;
    Ok(())
}

/// Insert or update the result for `address` (latest wins).
///
/// `query_network` (the referencing RDAP query's own network as a start/end
/// pair) and `signature` drive [`RdapResult::geofeed_sig_query_claim`], computed
/// here rather than supplied. Pass `None` when the response carried no comparable
/// ip-network range. Both ranges are assumed **ordered and same-family** — see the
/// README for what a violation costs.
#[allow(clippy::too_many_arguments)]
pub async fn upsert_rdap_result(
    db: &Db,
    address: IpAddr,
    registry: Registry,
    job_id: Option<i64>,
    request_url: Option<&str>,
    response_json: &str,
    geofeed_href: Option<&str>,
    geofeed_csv: Option<&[u8]>,
    signature: Option<&NewGeofeedSignature>,
    query_network: Option<(IpAddr, IpAddr)>,
) -> Result<()> {
    upsert_exec(
        db.pool(),
        address,
        registry,
        job_id,
        request_url,
        response_json,
        geofeed_href,
        geofeed_csv,
        signature,
        query_network,
    )
    .await
}

/// [`upsert_rdap_result`] variant that runs inside a caller-supplied
/// transaction, so the result upsert can be atomic with related writes
/// (e.g. [`crate::geofeed::replace_entries`]).
#[allow(clippy::too_many_arguments)]
pub async fn upsert_rdap_result_tx(
    tx: &mut Transaction<'_, Postgres>,
    address: IpAddr,
    registry: Registry,
    job_id: Option<i64>,
    request_url: Option<&str>,
    response_json: &str,
    geofeed_href: Option<&str>,
    geofeed_csv: Option<&[u8]>,
    signature: Option<&NewGeofeedSignature>,
    query_network: Option<(IpAddr, IpAddr)>,
) -> Result<()> {
    upsert_exec(
        &mut **tx,
        address,
        registry,
        job_id,
        request_url,
        response_json,
        geofeed_href,
        geofeed_csv,
        signature,
        query_network,
    )
    .await
}

/// Delete the stored result for `address` (and, via `ON DELETE CASCADE`, its
/// geofeed entries). Returns the number of rows deleted (0 or 1).
pub async fn delete_rdap_result(db: &Db, address: IpAddr) -> Result<u64> {
    let addr = IpNet::from(address);
    let res = sqlx::query("DELETE FROM rdap_results WHERE address = $1")
        .bind(addr)
        .execute(db.pool())
        .await?;
    Ok(res.rows_affected())
}

/// The stale-purge sweep's transaction-scoped advisory-lock key.
///
/// Arbitrary, but it must stay stable and must not be reused for any other
/// advisory lock in this database. (The delegation-table sweep takes
/// [`crate::nro::SWEEP_ADVISORY_KEY`] — a different key — so the two purges
/// never serialize against each other.)
pub const STALE_PURGE_ADVISORY_KEY: i64 = 0x5354_414C_4550_5552; // "STALEPUR"

/// Try to take the stale purge's advisory lock for the lifetime of `tx`.
///
/// Returns `true` if the lock was acquired, `false` if another purge already
/// holds it (the caller should stand down). Transaction-scoped and deliberately
/// the *try* form — see the README for why.
pub async fn try_lock_stale_purge_tx(tx: &mut Transaction<'_, Postgres>) -> Result<bool> {
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(STALE_PURGE_ADVISORY_KEY)
        .fetch_one(&mut **tx)
        .await?;
    Ok(locked)
}

/// Open a `REPEATABLE READ` transaction and try to take the stale purge's
/// advisory lock inside it.
///
/// Bundles the two things every stale purge must get right (isolation level +
/// advisory lock) so neither can be forgotten — see the README.
///
/// Returns `Ok(Some(tx))` when the lock was acquired (the caller owns the
/// transaction and must commit or roll it back), or `Ok(None)` when another
/// purge holds the lock. On an error the transaction is rolled back.
pub async fn begin_stale_purge_tx(db: &Db) -> Result<Option<Transaction<'static, Postgres>>> {
    let mut tx = db
        .pool()
        .begin_with(sqlx::AssertSqlSafe("BEGIN ISOLATION LEVEL REPEATABLE READ"))
        .await?;
    match try_lock_stale_purge_tx(&mut tx).await {
        Ok(true) => Ok(Some(tx)),
        Ok(false) => {
            tx.rollback().await?;
            Ok(None)
        }
        Err(err) => {
            // Best-effort cleanup; surface the original error.
            let _ = tx.rollback().await;
            Err(err)
        }
    }
}

/// The staleness predicate, shared verbatim by every count/delete below.
///
/// A result row is **stale** when no `nro_ip_networks` row both *contains* its
/// address and carries the *same* registry. Qualified against the bare table
/// name (`rdap_results.…`) so the fragment embeds in both the `SELECT COUNT`
/// and the `DELETE` forms; see the README for the registry-arm rationale.
///
/// Containment is a b-tree probe on the byte-decomposed bounds. Under the
/// within-registry disjointness invariant (audited by
/// [`crate::nro::count_overlaps_for_registry_tx`] before the purge deletes) the
/// network with the largest `net_start <= addr` is the only possible container,
/// so `ORDER BY net_start DESC LIMIT 1` collapses the search — a flat
/// `net_start <= addr AND net_end >= addr` would scan every network starting
/// below the address.
///
/// `substring(inet_send(x) FROM 5)` is `x`'s raw address bytes: the `inet` wire
/// header is 4 bytes. Pinned by `inet_addr_bytes_matches_the_wire_format`; the
/// `tests` module below pins the three copies of this clause identical modulo
/// their qualified columns.
pub(crate) const STALE_CLAUSE: &str = "NOT EXISTS ( \
     SELECT 1 FROM LATERAL ( \
         SELECT n.net_end AS cand_end FROM nro_ip_networks n \
         WHERE n.registry = rdap_results.registry \
           AND n.family = family(rdap_results.address) \
           AND n.net_start <= substring(inet_send(rdap_results.address) FROM 5) \
         ORDER BY n.net_start DESC LIMIT 1 \
     ) c \
     WHERE c.cand_end >= substring(inet_send(rdap_results.address) FROM 5))";

/// Count every stored result for `registry` (stale or not) on any executor.
async fn count_for_registry_exec<'e, Ex>(exec: Ex, registry: Registry) -> Result<u64>
where
    Ex: Executor<'e, Database = Postgres>,
{
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rdap_results WHERE registry = $1")
        .bind(registry)
        .fetch_one(exec)
        .await?;
    Ok(n as u64)
}

/// Count the stale results for `registry` on any executor.
async fn count_stale_exec<'e, Ex>(exec: Ex, registry: Registry) -> Result<u64>
where
    Ex: Executor<'e, Database = Postgres>,
{
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM rdap_results WHERE registry = $1 AND {STALE_CLAUSE}"
    )))
    .bind(registry)
    .fetch_one(exec)
    .await?;
    Ok(n as u64)
}

/// Count the geofeed entries hanging off `registry`'s stale results on any
/// executor — the rows a [`delete_stale_results_tx`] would remove by cascade.
async fn count_stale_entries_exec<'e, Ex>(exec: Ex, registry: Registry) -> Result<u64>
where
    Ex: Executor<'e, Database = Postgres>,
{
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT COUNT(*) FROM geofeed_entries e \
         WHERE e.rdap_result_address IN ( \
             SELECT address FROM rdap_results \
             WHERE registry = $1 AND {STALE_CLAUSE} \
         )"
    )))
    .bind(registry)
    .fetch_one(exec)
    .await?;
    Ok(n as u64)
}

/// Count every stored result for `registry` (stale or not).
///
/// The denominator of the purge's volume guard: the stale share is measured
/// against this, not against the whole table, so one registry's churn is never
/// diluted (or amplified) by another's size.
pub async fn count_results_for_registry(db: &Db, registry: Registry) -> Result<u64> {
    count_for_registry_exec(db.pool(), registry).await
}

/// [`count_results_for_registry`] evaluated inside `tx`.
pub async fn count_results_for_registry_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
) -> Result<u64> {
    count_for_registry_exec(&mut **tx, registry).await
}

/// Count `registry`'s results that no same-registry delegation contains —
/// the purge's candidate set.
///
/// Results for a registry with *no* delegations at all are all stale; callers
/// guard against a partial delegation load before deleting — see
/// `task_bin::stale::sweep_registries`.
pub async fn count_stale_results(db: &Db, registry: Registry) -> Result<u64> {
    count_stale_exec(db.pool(), registry).await
}

/// [`count_stale_results`] evaluated inside `tx`.
pub async fn count_stale_results_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
) -> Result<u64> {
    count_stale_exec(&mut **tx, registry).await
}

/// Count the `geofeed_entries` rows that hang off `registry`'s stale
/// results — i.e. the rows [`delete_stale_results_tx`] would remove by
/// `ON DELETE CASCADE`.
pub async fn count_stale_entries(db: &Db, registry: Registry) -> Result<u64> {
    count_stale_entries_exec(db.pool(), registry).await
}

/// [`count_stale_entries`] evaluated inside `tx`.
pub async fn count_stale_entries_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
) -> Result<u64> {
    count_stale_entries_exec(&mut **tx, registry).await
}

/// Delete up to `batch` of `registry`'s stale results in `tx`, returning
/// `(results_deleted, entries_cascaded)`.
///
/// One statement: the doomed addresses are selected (bounded by `batch`), their
/// dependent `geofeed_entries` counted against the same snapshot, then the
/// results are deleted — the cascade removing those entries. Callers loop until
/// a call returns `(0, 0)`. Must run under the stale-purge advisory lock, and
/// only after the disjointness audit
/// ([`crate::nro::count_overlaps_for_registry_tx`]) has passed in this same
/// snapshot: the containment predicate is unsound against overlapping
/// delegations, and it deletes.
pub async fn delete_stale_results_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
    batch: u64,
) -> Result<(u64, u64)> {
    // `batch` is a row count; the CLI caps it far below `i64::MAX`, but the
    // function is `pub`, so a negative wrap is rejected rather than silently
    // turning into a `LIMIT -1` (which Postgres rejects anyway, with a worse
    // message).
    let batch: i64 = i64::try_from(batch)
        .map_err(|_| crate::error::DbError::Config(format!("batch {batch} exceeds i64::MAX")))?;
    let (deleted, cascaded): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH doomed AS ( \
             SELECT address FROM rdap_results \
             WHERE registry = $1 AND {STALE_CLAUSE} \
             LIMIT $2 \
         ), cascaded AS ( \
             SELECT COUNT(*) AS n FROM geofeed_entries \
             WHERE rdap_result_address IN (SELECT address FROM doomed) \
         ), deleted AS ( \
             DELETE FROM rdap_results \
             WHERE address IN (SELECT address FROM doomed) \
             RETURNING address \
         ) \
         SELECT (SELECT COUNT(*)::bigint FROM deleted), (SELECT n FROM cascaded)"
    )))
    .bind(registry)
    .bind(batch)
    .fetch_one(&mut **tx)
    .await?;
    Ok((deleted as u64, cascaded as u64))
}

/// Fetch the stored result for `address`, if present.
pub async fn get_rdap_result(db: &Db, address: IpAddr) -> Result<Option<RdapResult>> {
    let addr = IpNet::from(address);
    let row = sqlx::query_as::<_, RdapRow>(
        "SELECT address, registry, job_id, request_url, response::text AS response,
                geofeed_href, geofeed_csv,
                geofeed_sig_start, geofeed_sig_end, geofeed_sig_base64,
                geofeed_sig_query_claim, queried_at
         FROM rdap_results WHERE address = $1",
    )
    .bind(addr)
    .fetch_optional(db.pool())
    .await?;
    Ok(row.map(RdapRow::into_result))
}

/// A lightweight summary of a stored RDAP result, for range listings that need
/// provenance but not the response body.
///
/// Deliberately excludes `response` (the full RDAP JSON) and the geofeed
/// bytes: the Geofeeds app's fallback listing shows *what* was queried and
/// whether a feed was advertised, not the payload.
#[derive(Debug, Clone)]
pub struct ResultSummaryRow {
    /// The queried address.
    pub address: IpAddr,
    /// The RIR registry that served it.
    pub registry: Registry,
    /// The advertised RFC 9877 geofeed URL, if any.
    pub geofeed_href: Option<String>,
    /// When this row was last written.
    pub queried_at: DateTime<Utc>,
}

/// Private decode row: `address` arrives as `IpNet` and is narrowed to
/// `IpAddr` in [`ResultSummaryRow`].
#[derive(Debug, FromRow)]
struct SummaryRow {
    address: IpNet,
    registry: Registry,
    geofeed_href: Option<String>,
    queried_at: DateTime<Utc>,
}

impl SummaryRow {
    fn into_row(self) -> ResultSummaryRow {
        ResultSummaryRow {
            address: self.address.network(),
            registry: self.registry,
            geofeed_href: self.geofeed_href,
            queried_at: self.queried_at,
        }
    }
}

/// Summaries of every stored result whose address lies inside `query`,
/// ordered by address, capped at `limit`.
///
/// A b-tree range seek on the `rdap_results` primary key using host-route
/// bounds: every stored `address` is a host route (`/32` or `/128`), and
/// `inet` orders by family, then address, then mask — so
/// `>= network/host AND <= broadcast/host` selects exactly the host routes
/// inside `query`, and never cross-matches the other family.
pub async fn find_within(db: &Db, query: IpNet, limit: i64) -> Result<Vec<ResultSummaryRow>> {
    let lower = IpNet::from(query.network());
    let upper = IpNet::from(query.broadcast());
    let rows = sqlx::query_as::<_, SummaryRow>(
        "SELECT address, registry, geofeed_href, queried_at
         FROM rdap_results
         WHERE address >= $1 AND address <= $2
         ORDER BY address
         LIMIT $3",
    )
    .bind(lower)
    .bind(upper)
    .bind(limit)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(SummaryRow::into_row).collect())
}

#[cfg(test)]
mod tests {
    use super::STALE_CLAUSE;

    /// Replace a clause's table-qualified columns with placeholders so copies
    /// from different modules can be compared as one predicate.
    fn normalise(clause: &str, table: &str, addr_col: &str) -> String {
        clause
            .replace(&format!("{table}.registry"), "@REG")
            .replace(&format!("{table}.{addr_col}"), "@ADDR")
    }

    #[test]
    fn the_three_stale_clauses_are_the_same_predicate() {
        // GIVEN one predicate written three times, each qualified against its
        // own table and its own address column
        let results = normalise(STALE_CLAUSE, "rdap_results", "address");
        let geofeed = normalise(
            crate::geofeed_errors::STALE_CLAUSE,
            "geofeed_errors",
            "rdap_result_address",
        );
        let rdap_err = normalise(
            crate::rdap_errors::STALE_CLAUSE,
            "rdap_errors",
            "rdap_result_address",
        );

        // THEN they are byte-identical: same probe, same candidate ordering,
        // same bounds test. A divergence here changes what a purge deletes.
        assert_eq!(results, geofeed, "results vs geofeed_errors drifted");
        assert_eq!(results, rdap_err, "results vs rdap_errors drifted");
    }

    #[test]
    fn normalisation_replaces_every_qualified_reference() {
        // The comparison above would pass vacuously if the replace patterns
        // missed and left table names in place, so pin that they did not.
        let results = normalise(STALE_CLAUSE, "rdap_results", "address");
        assert!(results.contains("@ADDR"), "address column not replaced");
        assert!(results.contains("@REG"), "registry column not replaced");
        assert!(
            !results.contains("rdap_results"),
            "a qualified reference survived normalisation: {results}"
        );
    }
}
