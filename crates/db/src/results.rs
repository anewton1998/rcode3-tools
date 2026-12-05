//! RDAP result store (the `rdap_results` table).
//!
//! One row per queried IP address; the dequeue UPSERTs so this is the
//! latest-known state per address. The public surface uses `std::net::IpAddr`;
//! the `inet` column is bound/decoded through `ipnet::IpNet` internally (a bare
//! address becomes a host route, `/32` for v4 and `/128` for v6).
//!
//! The RDAP body is stored as `jsonb` (bound as text with a `::jsonb` cast, read
//! back as text via `response::text`) so this crate needs no `serde_json` in its
//! API.
//!
//! Alongside the per-line claim axes on [`crate::geofeed`] there is a third,
//! per-signature axis stored here:
//! [`RdapResult::geofeed_sig_query_claim`] records how the feed's RPKI
//! signature range relates to the RDAP query's own network. `claim` and
//! `sig_claim` both take a *line* as their subject; this one takes the
//! signature, which is what surfaces a feed whose RPKI coverage is broader than
//! the resource that was queried. It is derived inside the upsert from the
//! signature range and the caller's `query_network`, never supplied directly.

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
///
/// The `sqlx` mapping stores each variant as its lowercase RIR handle, matching
/// the `rir_registry` enum in the migration. `strum`'s `EnumString` parses the
/// handle as it appears in the NRO delegated-stats feed (note `ripencc`), and
/// `AsRefStr` lets callers key rate-limit buckets by the handle without an
/// allocation.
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
///
/// Lets callers iterate the registry set (e.g. to spawn one worker per RIR or to
/// gate on each RIR's worker) without depending on `strum::IntoEnumIterator`
/// themselves.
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
    /// How the feed's signature range relates to the RDAP query's own network.
    ///
    /// The per-signature counterpart to the per-line `claim`/`sig_claim` on
    /// [`crate::geofeed::GeofeedEntryRow`]: it says whether the RPKI coverage
    /// stays inside the resource that was actually queried.
    ///
    /// Derived at write time by the upsert path (see [`upsert_rdap_result`])
    /// from the signature range and the caller's `query_network`, so it always
    /// agrees with `geofeed_sig_start`/`_end`. `NotApplicable` is doubly
    /// sourced — the feed was unsigned, or it was signed but the response had no
    /// comparable network; `geofeed_sig_start.is_none()` tells those apart.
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
/// `query_network` is the referencing RDAP query's own network as a start/end
/// pair (the dequeue's `query_network`). Combined with `signature` it drives
/// [`RdapResult::geofeed_sig_query_claim`], computed here rather than supplied.
/// Pass `None` when the response carried no comparable ip-network range.
///
/// Both ranges are assumed **ordered and same-family** (`start <= end`, v4 with
/// v4). Through the task pipeline that is guaranteed upstream — the RFC 9632
/// validator rejects an inverted or mixed-family signature, and
/// `query_network` rejects the same for the query — but this is a public API:
/// a caller that supplies an inverted or cross-family `signature` gets a
/// silently misleading claim rather than `NotApplicable`, because
/// [`crate::geofeed::classify_range`] does not re-check ordering.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure
/// (e.g. `response_json` not being valid JSON for the `jsonb` column).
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
/// transaction, so the result upsert can be made atomic with related writes
/// (e.g. [`crate::geofeed::replace_entries`]).
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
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
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn delete_rdap_result(db: &Db, address: IpAddr) -> Result<u64> {
    let addr = IpNet::from(address);
    let res = sqlx::query("DELETE FROM rdap_results WHERE address = $1")
        .bind(addr)
        .execute(db.pool())
        .await?;
    Ok(res.rows_affected())
}

/// Fetch the stored result for `address`, if present.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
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
