//! NRO extended delegated-stats store (the `nro_ip_networks` +
//! `nro_asn_allocations` tables).
//!
//! Each RIR delegation record from the NRO extended report is persisted against
//! its **organization**, identified by the `(registry, reg_id)` pair (see the
//! `20261130000000_create_nro_delegations.sql` migration for the schema
//! rationale). Splitting IP networks and ASN ranges into two tables — each
//! carrying the org key — preserves the relationship between an organization's
//! ASNs and its IP networks while giving each resource type a natural index.
//!
//! The headline capabilities:
//! - **Containment** — [`networks_contained_by`] (`network <<= $1`) returns the
//!   delegated blocks inside a query CIDR; [`networks_containing`] (`network >>=
//!   $1`) returns the blocks that equal or contain it. Both hit the GiST
//!   `inet_ops` index.
//! - **By organization** — [`networks_for_org`] / [`asns_for_org`] list a
//!   holder's resources directly.
//! - **Cross-resource by organization** — [`asns_for_ip`] resolves an IP/CIDR to
//!   its holding organization and returns that org's ASNs; [`networks_for_asn`]
//!   does the reverse.
//!
//! Writes go through the `_tx` upserts so the enqueue pipeline can make the
//! queue insert and the table population atomic per batch. Latest-state
//! semantics: UPSERT on the natural key (`network` / `(registry, asn_start)`).

use std::collections::HashMap;
use std::hash::Hash;

use chrono::{DateTime, NaiveDate, Utc};
use ipnet::IpNet;
use sqlx::{FromRow, Postgres, Transaction};

use crate::error::Result;
use crate::pool::Db;
use crate::results::Registry;

/// Collapse intra-batch duplicates on a conflict key, keeping the **last**
/// occurrence and preserving input order.
///
/// `INSERT .. ON CONFLICT DO UPDATE` cannot affect the same row twice in one
/// statement (Postgres raises `21000`), so a batch that contains two rows with
/// the same conflict key — a repeated line, or two spellings that canonicalise
/// to the same `network` / `(registry, asn_start)` — must be deduplicated
/// before the `UNNEST`. Keep-last mirrors the queue's last-write-wins intent.
fn keep_last_by_key<T, K, F>(rows: &[T], key: F) -> Vec<&T>
where
    F: Fn(&T) -> K,
    K: Eq + Hash,
{
    let mut last: HashMap<K, usize> = HashMap::with_capacity(rows.len());
    for (i, row) in rows.iter().enumerate() {
        last.insert(key(row), i);
    }
    let mut keep: Vec<usize> = last.into_values().collect();
    keep.sort_unstable();
    keep.into_iter().map(|i| &rows[i]).collect()
}

/// A parsed IP delegation record ready to persist (one CIDR block).
///
/// A non-CIDR IPv4 record is decomposed upstream into several of these, each
/// carrying the same `record_count` so the blocks tie back to one source record.
#[derive(Debug, Clone)]
pub struct NewIpNetwork {
    /// The RIR that minted the record (org identity part 1).
    pub registry: Registry,
    /// The holder's in-series id (org identity part 2); `None` when the record
    /// carries no `reg-id` (e.g. some reserved/available records).
    pub reg_id: Option<String>,
    /// The exact CIDR block.
    pub network: IpNet,
    /// ISO 3166 country code, `None` when empty in the file.
    pub cc: Option<String>,
    /// Record status (`assigned` / `available` / `reserved` / …).
    pub status: String,
    /// Allocation/assignment date, `None` for `00000000` / empty.
    pub record_date: Option<NaiveDate>,
    /// Original IPv4 host count (ties decomposed blocks to one record); `None`
    /// for IPv6, whose size is carried by the prefix length.
    pub record_count: Option<i64>,
    /// NRO serial of the snapshot that wrote this row (provenance).
    pub snapshot_serial: Option<String>,
}

/// A parsed ASN delegation record ready to persist (one AS-number range).
#[derive(Debug, Clone)]
pub struct NewAsnAllocation {
    /// The RIR that minted the record (org identity part 1).
    pub registry: Registry,
    /// The holder's in-series id (org identity part 2); `None` when absent.
    pub reg_id: Option<String>,
    /// First AS number in the range.
    pub asn_start: i64,
    /// Last AS number in the range (`start + count - 1`).
    pub asn_end: i64,
    /// ISO 3166 country code, `None` when empty in the file.
    pub cc: Option<String>,
    /// Record status (`assigned` / `available` / `reserved` / …).
    pub status: String,
    /// Allocation/assignment date, `None` for `00000000` / empty.
    pub record_date: Option<NaiveDate>,
    /// NRO serial of the snapshot that wrote this row (provenance).
    pub snapshot_serial: Option<String>,
}

/// A persisted IP network row (public read shape).
#[derive(Debug, Clone)]
pub struct IpNetworkRow {
    /// Primary key.
    pub id: i64,
    /// The RIR (org identity part 1).
    pub registry: Registry,
    /// The holder's in-series id (org identity part 2).
    pub reg_id: Option<String>,
    /// The exact CIDR block.
    pub network: IpNet,
    /// Address family (4 or 6).
    pub family: i16,
    /// Country code, if stored.
    pub cc: Option<String>,
    /// Record status.
    pub status: String,
    /// Allocation/assignment date, if stored.
    pub record_date: Option<NaiveDate>,
    /// Original IPv4 host count, if stored.
    pub record_count: Option<i64>,
    /// NRO serial of the writing snapshot, if recorded.
    pub snapshot_serial: Option<String>,
    /// When the row was first inserted.
    pub created_at: DateTime<Utc>,
    /// When the row was last UPSERTed.
    pub updated_at: DateTime<Utc>,
}

/// A persisted ASN allocation row (public read shape).
#[derive(Debug, Clone)]
pub struct AsnAllocationRow {
    /// Primary key.
    pub id: i64,
    /// The RIR (org identity part 1).
    pub registry: Registry,
    /// The holder's in-series id (org identity part 2).
    pub reg_id: Option<String>,
    /// First AS number in the range.
    pub asn_start: i64,
    /// Last AS number in the range.
    pub asn_end: i64,
    /// Country code, if stored.
    pub cc: Option<String>,
    /// Record status.
    pub status: String,
    /// Allocation/assignment date, if stored.
    pub record_date: Option<NaiveDate>,
    /// NRO serial of the writing snapshot, if recorded.
    pub snapshot_serial: Option<String>,
    /// When the row was first inserted.
    pub created_at: DateTime<Utc>,
    /// When the row was last UPSERTed.
    pub updated_at: DateTime<Utc>,
}

/// Private decode rows: `FromRow` mirrors the column order of [`IP_NET_COLS`] /
/// [`ASN_COLS`].
#[derive(Debug, FromRow)]
struct IpNetDbRow {
    id: i64,
    registry: Registry,
    reg_id: Option<String>,
    network: IpNet,
    family: i16,
    cc: Option<String>,
    status: String,
    record_date: Option<NaiveDate>,
    record_count: Option<i64>,
    snapshot_serial: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, FromRow)]
struct AsnDbRow {
    id: i64,
    registry: Registry,
    reg_id: Option<String>,
    asn_start: i64,
    asn_end: i64,
    cc: Option<String>,
    status: String,
    record_date: Option<NaiveDate>,
    snapshot_serial: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl IpNetDbRow {
    fn into_row(self) -> IpNetworkRow {
        IpNetworkRow {
            id: self.id,
            registry: self.registry,
            reg_id: self.reg_id,
            network: self.network,
            family: self.family,
            cc: self.cc,
            status: self.status,
            record_date: self.record_date,
            record_count: self.record_count,
            snapshot_serial: self.snapshot_serial,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl AsnDbRow {
    fn into_row(self) -> AsnAllocationRow {
        AsnAllocationRow {
            id: self.id,
            registry: self.registry,
            reg_id: self.reg_id,
            asn_start: self.asn_start,
            asn_end: self.asn_end,
            cc: self.cc,
            status: self.status,
            record_date: self.record_date,
            snapshot_serial: self.snapshot_serial,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// UPSERT a batch of IP network rows on a caller-supplied transaction.
///
/// One `INSERT .. SELECT UNNEST .. ON CONFLICT (network) DO UPDATE` statement: a
/// repeat of the same network refreshes the org key, status, dates and provenance
/// rather than erroring, so re-loading a snapshot is idempotent. Returns the
/// number of rows passed (inserted or updated).
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn upsert_ip_networks_tx(
    tx: &mut Transaction<'_, Postgres>,
    rows: &[NewIpNetwork],
) -> Result<u64> {
    if rows.is_empty() {
        return Ok(0);
    }
    // Collapse intra-batch duplicates on the conflict key so `DO UPDATE` never
    // tries to touch the same `network` twice.
    let rows = keep_last_by_key(rows, |r| r.network);
    let registry: Vec<Registry> = rows.iter().map(|r| r.registry).collect();
    let reg_id: Vec<Option<String>> = rows.iter().map(|r| r.reg_id.clone()).collect();
    let network: Vec<IpNet> = rows.iter().map(|r| r.network).collect();
    let family: Vec<i16> = rows
        .iter()
        .map(|r| if r.network.network().is_ipv4() { 4 } else { 6 })
        .collect();
    let cc: Vec<Option<String>> = rows.iter().map(|r| r.cc.clone()).collect();
    let status: Vec<String> = rows.iter().map(|r| r.status.clone()).collect();
    let record_date: Vec<Option<NaiveDate>> = rows.iter().map(|r| r.record_date).collect();
    let record_count: Vec<Option<i64>> = rows.iter().map(|r| r.record_count).collect();
    let snapshot: Vec<Option<String>> = rows.iter().map(|r| r.snapshot_serial.clone()).collect();

    let res = sqlx::query(
        "INSERT INTO nro_ip_networks
             (registry, reg_id, network, family, cc, status, record_date, record_count, snapshot_serial)
         SELECT v.registry, v.reg_id, v.network, v.family, v.cc, v.status,
                v.record_date, v.record_count, v.snapshot_serial
         FROM UNNEST($1::rir_registry[], $2::text[], $3::inet[], $4::smallint[], $5::text[],
                    $6::text[], $7::date[], $8::bigint[], $9::text[])
             AS v(registry, reg_id, network, family, cc, status, record_date, record_count, snapshot_serial)
         ON CONFLICT (network) DO UPDATE SET
             registry        = EXCLUDED.registry,
             reg_id          = EXCLUDED.reg_id,
             family          = EXCLUDED.family,
             cc              = EXCLUDED.cc,
             status          = EXCLUDED.status,
             record_date     = EXCLUDED.record_date,
             record_count    = EXCLUDED.record_count,
             snapshot_serial = EXCLUDED.snapshot_serial,
             updated_at      = now()",
    )
    .bind(&registry)
    .bind(&reg_id)
    .bind(&network)
    .bind(&family)
    .bind(&cc)
    .bind(&status)
    .bind(&record_date)
    .bind(&record_count)
    .bind(&snapshot)
    .execute(&mut **tx)
    .await?;
    Ok(res.rows_affected())
}

/// UPSERT a batch of ASN allocation rows on a caller-supplied transaction.
///
/// One `INSERT .. SELECT UNNEST .. ON CONFLICT (registry, asn_start) DO UPDATE`
/// statement. Returns the number of rows passed (inserted or updated).
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn upsert_asn_allocations_tx(
    tx: &mut Transaction<'_, Postgres>,
    rows: &[NewAsnAllocation],
) -> Result<u64> {
    if rows.is_empty() {
        return Ok(0);
    }
    // Collapse intra-batch duplicates on the conflict key so `DO UPDATE` never
    // tries to touch the same `(registry, asn_start)` twice.
    let rows = keep_last_by_key(rows, |r| (r.registry, r.asn_start));
    let registry: Vec<Registry> = rows.iter().map(|r| r.registry).collect();
    let reg_id: Vec<Option<String>> = rows.iter().map(|r| r.reg_id.clone()).collect();
    let asn_start: Vec<i64> = rows.iter().map(|r| r.asn_start).collect();
    let asn_end: Vec<i64> = rows.iter().map(|r| r.asn_end).collect();
    let cc: Vec<Option<String>> = rows.iter().map(|r| r.cc.clone()).collect();
    let status: Vec<String> = rows.iter().map(|r| r.status.clone()).collect();
    let record_date: Vec<Option<NaiveDate>> = rows.iter().map(|r| r.record_date).collect();
    let snapshot: Vec<Option<String>> = rows.iter().map(|r| r.snapshot_serial.clone()).collect();

    let res = sqlx::query(
        "INSERT INTO nro_asn_allocations
             (registry, reg_id, asn_start, asn_end, cc, status, record_date, snapshot_serial)
         SELECT v.registry, v.reg_id, v.asn_start, v.asn_end, v.cc, v.status,
                v.record_date, v.snapshot_serial
         FROM UNNEST($1::rir_registry[], $2::text[], $3::bigint[], $4::bigint[], $5::text[],
                    $6::text[], $7::date[], $8::text[])
             AS v(registry, reg_id, asn_start, asn_end, cc, status, record_date, snapshot_serial)
         ON CONFLICT (registry, asn_start) DO UPDATE SET
             reg_id          = EXCLUDED.reg_id,
             asn_end         = EXCLUDED.asn_end,
             cc              = EXCLUDED.cc,
             status          = EXCLUDED.status,
             record_date     = EXCLUDED.record_date,
             snapshot_serial = EXCLUDED.snapshot_serial,
             updated_at      = now()",
    )
    .bind(&registry)
    .bind(&reg_id)
    .bind(&asn_start)
    .bind(&asn_end)
    .bind(&cc)
    .bind(&status)
    .bind(&record_date)
    .bind(&snapshot)
    .execute(&mut **tx)
    .await?;
    Ok(res.rows_affected())
}

/// Every stored network contained by (or equal to) `query` (`network <<= $1`):
/// the blocks that sit inside the query CIDR, including a row that equals it.
/// Use [`networks_containing`] for the enclosing direction.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn networks_contained_by(db: &Db, query: IpNet) -> Result<Vec<IpNetworkRow>> {
    let rows = sqlx::query_as::<_, IpNetDbRow>(
        "SELECT id, registry, reg_id, network, family, cc, status, record_date, \
                record_count, snapshot_serial, created_at, updated_at \
         FROM nro_ip_networks WHERE network <<= $1",
    )
    .bind(query)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(IpNetDbRow::into_row).collect())
}

/// Every stored network that equals or contains `query` (`network >>= $1`): the
/// block(s) holding a bare address, or the enclosing blocks of a query CIDR.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn networks_containing(db: &Db, query: IpNet) -> Result<Vec<IpNetworkRow>> {
    let rows = sqlx::query_as::<_, IpNetDbRow>(
        "SELECT id, registry, reg_id, network, family, cc, status, record_date, \
                record_count, snapshot_serial, created_at, updated_at \
         FROM nro_ip_networks WHERE network >>= $1",
    )
    .bind(query)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(IpNetDbRow::into_row).collect())
}

/// Every network held by the organization `(registry, reg_id)`.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn networks_for_org(
    db: &Db,
    registry: Registry,
    reg_id: &str,
) -> Result<Vec<IpNetworkRow>> {
    let rows = sqlx::query_as::<_, IpNetDbRow>(
        "SELECT id, registry, reg_id, network, family, cc, status, record_date, \
                record_count, snapshot_serial, created_at, updated_at \
         FROM nro_ip_networks WHERE registry = $1 AND reg_id = $2 ORDER BY network",
    )
    .bind(registry)
    .bind(reg_id)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(IpNetDbRow::into_row).collect())
}

/// Every ASN allocation held by the organization `(registry, reg_id)`.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn asns_for_org(
    db: &Db,
    registry: Registry,
    reg_id: &str,
) -> Result<Vec<AsnAllocationRow>> {
    let rows = sqlx::query_as::<_, AsnDbRow>(
        "SELECT id, registry, reg_id, asn_start, asn_end, cc, status, record_date, \
                snapshot_serial, created_at, updated_at \
         FROM nro_asn_allocations WHERE registry = $1 AND reg_id = $2 ORDER BY asn_start",
    )
    .bind(registry)
    .bind(reg_id)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(AsnDbRow::into_row).collect())
}

/// Given an IP address or CIDR, every ASN held by the organization(s) that own a
/// network containing the query.
///
/// Resolves the org(s) via the containing networks (`network >>= $1`), then
/// returns each org's ASN allocations. Networks with no `reg-id` cannot resolve
/// an organization and are skipped.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn asns_for_ip(db: &Db, query: IpNet) -> Result<Vec<AsnAllocationRow>> {
    let rows = sqlx::query_as::<_, AsnDbRow>(
        "SELECT id, registry, reg_id, asn_start, asn_end, cc, status, record_date, \
                snapshot_serial, created_at, updated_at \
         FROM nro_asn_allocations \
         WHERE (registry, reg_id) IN ( \
             SELECT registry, reg_id FROM nro_ip_networks \
             WHERE network >>= $1 AND reg_id IS NOT NULL \
         ) \
         ORDER BY registry, asn_start",
    )
    .bind(query)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(AsnDbRow::into_row).collect())
}

/// Given an AS number, every network held by the organization(s) that own an
/// allocation containing it.
///
/// Resolves the org(s) via the ASN range (`$1 BETWEEN asn_start AND asn_end`),
/// then returns each org's networks. Allocations with no `reg-id` cannot resolve
/// an organization and are skipped.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn networks_for_asn(db: &Db, asn: i64) -> Result<Vec<IpNetworkRow>> {
    let rows = sqlx::query_as::<_, IpNetDbRow>(
        "SELECT id, registry, reg_id, network, family, cc, status, record_date, \
                record_count, snapshot_serial, created_at, updated_at \
         FROM nro_ip_networks \
         WHERE (registry, reg_id) IN ( \
             SELECT registry, reg_id FROM nro_asn_allocations \
             WHERE $1 BETWEEN asn_start AND asn_end AND reg_id IS NOT NULL \
         ) \
         ORDER BY network",
    )
    .bind(asn)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(IpNetDbRow::into_row).collect())
}

/// Count the stored IP network rows.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn count_ip_networks(db: &Db) -> Result<i64> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nro_ip_networks")
        .fetch_one(db.pool())
        .await?;
    Ok(n)
}

/// Count the stored ASN allocation rows.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn count_asn_allocations(db: &Db) -> Result<i64> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nro_asn_allocations")
        .fetch_one(db.pool())
        .await?;
    Ok(n)
}
