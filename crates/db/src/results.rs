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

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use sqlx::{Executor, FromRow, Postgres, Transaction, Type};
use strum::{AsRefStr, Display, EnumIter, EnumString};

use crate::error::Result;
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
) -> Result<()>
where
    Ex: Executor<'e, Database = Postgres>,
{
    let addr = IpNet::from(address);
    sqlx::query(
        "INSERT INTO rdap_results
             (address, registry, job_id, request_url, response, geofeed_href, geofeed_csv)
         VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7)
         ON CONFLICT (address) DO UPDATE SET
             registry     = EXCLUDED.registry,
             job_id       = EXCLUDED.job_id,
             request_url  = EXCLUDED.request_url,
             response     = EXCLUDED.response,
             geofeed_href = EXCLUDED.geofeed_href,
             geofeed_csv  = EXCLUDED.geofeed_csv,
             queried_at   = now()",
    )
    .bind(addr)
    .bind(registry)
    .bind(job_id)
    .bind(request_url)
    .bind(response_json)
    .bind(geofeed_href)
    .bind(geofeed_csv)
    .execute(exec)
    .await?;
    Ok(())
}

/// Insert or update the result for `address` (latest wins).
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
                geofeed_href, geofeed_csv, queried_at
         FROM rdap_results WHERE address = $1",
    )
    .bind(addr)
    .fetch_optional(db.pool())
    .await?;
    Ok(row.map(RdapRow::into_result))
}
