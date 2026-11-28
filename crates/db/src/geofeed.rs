//! Per-line geofeed entry store (the `geofeed_entries` table).
//!
//! Each valid RFC 8805 line of a downloaded geofeed is persisted as a row,
//! mapped back to the `rdap_results` row that advertised the feed. The
//! `prefix` column is `inet`, so [`find_containing`] answers "which rows'
//! networks equal or contain this IP/CIDR" via `prefix >>= $1` (GiST
//! `inet_ops`).
//!
//! Writes go through [`replace_entries`], which deletes an address's existing
//! entries and inserts the new set inside the caller's transaction — so the
//! dequeue can make the result upsert and the entry refresh atomic. The same
//! prefix may legitimately appear under several `rdap_result_address` values
//! (different feeds advertising the same network); that is intended
//! provenance, not a bug.

use std::net::IpAddr;

use ipnet::IpNet;
use sqlx::{FromRow, Postgres, Transaction};

use crate::error::Result;
use crate::pool::Db;

/// A parsed, valid geofeed line to persist.
#[derive(Debug, Clone)]
pub struct NewGeofeedEntry {
    /// The line's IP network (a bare address is a host route).
    pub prefix: IpNet,
    /// ISO 3166-1 alpha-2 country code, if present.
    pub alpha2code: Option<String>,
    /// ISO 3166-2 region, if present.
    pub region: Option<String>,
    /// City, if present.
    pub city: Option<String>,
    /// Postal code, if present.
    pub postal_code: Option<String>,
    /// 1-based line number within the source feed.
    pub line_number: i64,
}

/// A persisted geofeed entry row (public read shape).
#[derive(Debug, Clone)]
pub struct GeofeedEntryRow {
    /// Primary key.
    pub id: i64,
    /// The `rdap_results.address` this entry maps back to.
    pub rdap_result_address: IpAddr,
    /// The line's network.
    pub prefix: IpNet,
    /// Country code, if stored.
    pub alpha2code: Option<String>,
    /// Region, if stored.
    pub region: Option<String>,
    /// City, if stored.
    pub city: Option<String>,
    /// Postal code, if stored.
    pub postal_code: Option<String>,
    /// Source line number.
    pub line_number: i64,
}

/// Private decode row: `rdap_result_address` arrives as `IpNet` (the `inet`
/// mapping) and is narrowed to `IpAddr` in [`GeofeedEntryRow`].
#[derive(Debug, FromRow)]
struct EntryRow {
    id: i64,
    rdap_result_address: IpNet,
    prefix: IpNet,
    alpha2code: Option<String>,
    region: Option<String>,
    city: Option<String>,
    postal_code: Option<String>,
    line_number: i64,
}

impl EntryRow {
    fn into_row(self) -> GeofeedEntryRow {
        GeofeedEntryRow {
            id: self.id,
            rdap_result_address: self.rdap_result_address.network(),
            prefix: self.prefix,
            alpha2code: self.alpha2code,
            region: self.region,
            city: self.city,
            postal_code: self.postal_code,
            line_number: self.line_number,
        }
    }
}

/// Replace every geofeed entry belonging to `rdap_address` with `entries`.
///
/// Runs inside the caller's transaction: a `DELETE` of the address's current
/// rows followed by a bulk `INSERT` (one `UNNEST` statement). Passing an empty
/// `entries` slice clears the address's entries without inserting — used when a
/// feed is absent or became invalid, so stale rows never linger.
///
/// Returns the number of rows inserted.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure
/// (e.g. the referenced `rdap_results` row not existing).
pub async fn replace_entries(
    tx: &mut Transaction<'_, Postgres>,
    rdap_address: IpAddr,
    entries: &[NewGeofeedEntry],
) -> Result<u64> {
    let addr = IpNet::from(rdap_address);
    sqlx::query("DELETE FROM geofeed_entries WHERE rdap_result_address = $1")
        .bind(addr)
        .execute(&mut **tx)
        .await?;

    if entries.is_empty() {
        return Ok(0);
    }

    let prefixes: Vec<IpNet> = entries.iter().map(|e| e.prefix).collect();
    let alpha2: Vec<Option<String>> = entries.iter().map(|e| e.alpha2code.clone()).collect();
    let region: Vec<Option<String>> = entries.iter().map(|e| e.region.clone()).collect();
    let city: Vec<Option<String>> = entries.iter().map(|e| e.city.clone()).collect();
    let postal: Vec<Option<String>> = entries.iter().map(|e| e.postal_code.clone()).collect();
    let lines: Vec<i64> = entries.iter().map(|e| e.line_number).collect();

    let res = sqlx::query(
        "INSERT INTO geofeed_entries
             (rdap_result_address, prefix, alpha2code, region, city, postal_code, line_number)
         SELECT $1, v.prefix, v.alpha2code, v.region, v.city, v.postal_code, v.line_number
         FROM UNNEST($2::inet[], $3::text[], $4::text[], $5::text[], $6::text[], $7::bigint[])
             AS v(prefix, alpha2code, region, city, postal_code, line_number)",
    )
    .bind(addr)
    .bind(&prefixes)
    .bind(&alpha2)
    .bind(&region)
    .bind(&city)
    .bind(&postal)
    .bind(&lines)
    .execute(&mut **tx)
    .await?;
    Ok(res.rows_affected())
}

/// Find every entry whose network equals or contains `query` (`prefix >>= $1`):
/// a bare address equal to the line, an address inside the line's network, or a
/// CIDR contained within it. Backed by the GiST `inet_ops` index on `prefix`.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn find_containing(db: &Db, query: IpNet) -> Result<Vec<GeofeedEntryRow>> {
    let rows = sqlx::query_as::<_, EntryRow>(
        "SELECT id, rdap_result_address, prefix, alpha2code, region, city, postal_code, line_number
         FROM geofeed_entries
         WHERE prefix >>= $1",
    )
    .bind(query)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(EntryRow::into_row).collect())
}

/// Count the entries currently stored for `rdap_address`.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn count_for_result(db: &Db, rdap_address: IpAddr) -> Result<i64> {
    let addr = IpNet::from(rdap_address);
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM geofeed_entries WHERE rdap_result_address = $1")
            .bind(addr)
            .fetch_one(db.pool())
            .await?;
    Ok(n)
}
