//! NRO extended delegated-stats store (the `nro_ip_networks` +
//! `nro_asn_allocations` tables).
//!
//! Commentary: `crates/db/src/README.md#nro`.
//! Schema rationale:
//! `crates/db/migrations/README.md#nro_ip_networks--nro_asn_allocations`.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;

use chrono::{DateTime, NaiveDate, Utc};
use ipnet::IpNet;
use sqlx::{FromRow, Postgres, Transaction};

use crate::error::Result;
use crate::pool::Db;
use crate::results::Registry;

/// Collapse intra-batch duplicates on a conflict key, keeping the **last**
/// occurrence and preserving input order — so an `ON CONFLICT DO UPDATE` never
/// tries to affect the same row twice (Postgres raises `21000`).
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

/// The byte-decomposed containment bounds of a CIDR block: the masked network
/// address and the broadcast address, both big-endian (4 bytes for v4, 16 for v6).
///
/// Big-endian is load-bearing, not cosmetic: b-tree `bytea` ordering is an
/// unsigned `memcmp`, and big-endian makes that ordering *exactly* numeric
/// address order — including for 128-bit IPv6, where a signed `bigint` would
/// sort every address with the top bit set below every address without it.
pub fn byte_bounds(net: IpNet) -> (Vec<u8>, Vec<u8>) {
    (addr_bytes(net.network()), addr_bytes(net.broadcast()))
}

/// A single address as its big-endian bytes (4 for v4, 16 for v6).
fn addr_bytes(addr: IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// UPSERT a batch of IP network rows on a caller-supplied transaction.
///
/// One `INSERT .. SELECT UNNEST .. ON CONFLICT (network) DO UPDATE` statement:
/// a repeat of the same network refreshes the row rather than erroring, so
/// re-loading a snapshot is idempotent. Returns the number of rows passed.
///
/// `net_start` / `net_end` are derived here rather than passed in, so every
/// writer produces byte-identical bounds and the b-tree containment probe can
/// never disagree with the `network` column it mirrors.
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
    let bounds: Vec<(Vec<u8>, Vec<u8>)> = rows.iter().map(|r| byte_bounds(r.network)).collect();
    let net_start: Vec<&[u8]> = bounds.iter().map(|(s, _)| s.as_slice()).collect();
    let net_end: Vec<&[u8]> = bounds.iter().map(|(_, e)| e.as_slice()).collect();
    let cc: Vec<Option<String>> = rows.iter().map(|r| r.cc.clone()).collect();
    let status: Vec<String> = rows.iter().map(|r| r.status.clone()).collect();
    let record_date: Vec<Option<NaiveDate>> = rows.iter().map(|r| r.record_date).collect();
    let record_count: Vec<Option<i64>> = rows.iter().map(|r| r.record_count).collect();
    let snapshot: Vec<Option<String>> = rows.iter().map(|r| r.snapshot_serial.clone()).collect();

    let res = sqlx::query(
        "INSERT INTO nro_ip_networks
             (registry, reg_id, network, family, net_start, net_end, cc, status, record_date, record_count, snapshot_serial)
         SELECT v.registry, v.reg_id, v.network, v.family, v.net_start, v.net_end, v.cc, v.status,
                v.record_date, v.record_count, v.snapshot_serial
         FROM UNNEST($1::rir_registry[], $2::text[], $3::inet[], $4::smallint[], $5::bytea[],
                    $6::bytea[], $7::text[], $8::text[], $9::date[], $10::bigint[], $11::text[])
             AS v(registry, reg_id, network, family, net_start, net_end, cc, status, record_date, record_count, snapshot_serial)
         ON CONFLICT (network) DO UPDATE SET
             registry        = EXCLUDED.registry,
             reg_id          = EXCLUDED.reg_id,
             family          = EXCLUDED.family,
             net_start       = EXCLUDED.net_start,
             net_end         = EXCLUDED.net_end,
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
    .bind(&net_start)
    .bind(&net_end)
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
/// statement. Returns the number of rows passed.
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

/// Every stored ASN allocation that equals or contains `asn`
/// (`$1 BETWEEN asn_start AND asn_end`): the range(s) holding a given AS
/// number. Served by `nro_asn_allocations_range_idx`.
pub async fn asns_containing(db: &Db, asn: i64) -> Result<Vec<AsnAllocationRow>> {
    let rows = sqlx::query_as::<_, AsnDbRow>(
        "SELECT id, registry, reg_id, asn_start, asn_end, cc, status, record_date, \
                snapshot_serial, created_at, updated_at \
         FROM nro_asn_allocations WHERE $1 BETWEEN asn_start AND asn_end \
         ORDER BY registry, asn_start",
    )
    .bind(asn)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(AsnDbRow::into_row).collect())
}

/// Every network held by the organization `(registry, reg_id)`.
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
pub async fn count_ip_networks(db: &Db) -> Result<i64> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nro_ip_networks")
        .fetch_one(db.pool())
        .await?;
    Ok(n)
}

/// Count the stored IP network rows for one registry on any executor.
async fn count_ip_networks_for_registry_exec<'e, Ex>(exec: Ex, registry: Registry) -> Result<u64>
where
    Ex: sqlx::Executor<'e, Database = Postgres>,
{
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nro_ip_networks WHERE registry = $1")
        .bind(registry)
        .fetch_one(exec)
        .await?;
    Ok(n as u64)
}

/// [`count_ip_networks_for_registry_tx`]'s query evaluated inside `tx`.
///
/// The stale purge's `RegistryNotDelegated` guard: a registry with zero
/// delegation rows would have *every* one of its stored results deleted by a
/// sweep, which reads as a partial delegation load rather than churn.
pub async fn count_ip_networks_for_registry_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
) -> Result<u64> {
    count_ip_networks_for_registry_exec(&mut **tx, registry).await
}

/// Whole-table disjointness audit behind the purge's `OverlappingDelegations`
/// guard: counts adjacent-in-order overlapping pairs within each
/// `(registry, family)`. Adjacency suffices — if no adjacent pair overlaps then
/// `end_k < start_{k+1}` for every `k`, so no pair does.
const OVERLAP_AUDIT_SQL: &str = "SELECT count(*) FROM ( \
    SELECT net_start, \
           lag(net_end) OVER (PARTITION BY registry, family \
                             ORDER BY net_start, net_end) AS prev_end \
    FROM nro_ip_networks \
) t WHERE prev_end >= net_start";

/// The same audit scoped to one registry — exactly the domain a sweep's probe
/// reads, since the probe filters `n.registry = <swept>`.
const REGISTRY_OVERLAP_AUDIT_SQL: &str = "SELECT count(*) FROM ( \
    SELECT net_start, \
           lag(net_end) OVER (PARTITION BY registry, family \
                             ORDER BY net_start, net_end) AS prev_end \
    FROM nro_ip_networks \
    WHERE registry = $1 \
) t WHERE prev_end >= net_start";

/// Run an overlap audit on any executor.
async fn count_within_registry_overlaps_exec<'e, Ex>(exec: Ex, sql: &'static str) -> Result<u64>
where
    Ex: sqlx::Executor<'e, Database = Postgres>,
{
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .fetch_one(exec)
        .await?;
    Ok(n as u64)
}

/// Overlapping network pairs within `registry`, inside `tx`.
///
/// The purge calls this in its own `REPEATABLE READ` snapshot, before any count
/// that uses the containment probe, and stands down on a non-zero count: the
/// probe degrades to *wrong* under an overlap, and it drives `DELETE`s.
pub async fn count_overlaps_for_registry_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
) -> Result<u64> {
    let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(REGISTRY_OVERLAP_AUDIT_SQL))
        .bind(registry)
        .fetch_one(&mut **tx)
        .await?;
    Ok(n as u64)
}

/// [`count_within_registry_overlaps_exec`] on the pool.
///
/// Lets a loader surface a bad feed at load time rather than leaving it to be
/// discovered by the next purge's guard.
pub async fn count_within_registry_overlaps(db: &Db) -> Result<u64> {
    count_within_registry_overlaps_exec(db.pool(), OVERLAP_AUDIT_SQL).await
}

/// Count the stored ASN allocation rows.
pub async fn count_asn_allocations(db: &Db) -> Result<i64> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nro_asn_allocations")
        .fetch_one(db.pool())
        .await?;
    Ok(n)
}

/// The sweep's transaction-scoped advisory-lock key.
///
/// Arbitrary, but it must stay stable and must not be reused for any other
/// advisory lock in this database.
pub const SWEEP_ADVISORY_KEY: i64 = 0x4e52_4f53_5441_5431; // "NROSTAT1"

/// The `greatest(...)` over both tables' numeric serials, shared by the
/// pooled and transactional readers below.
///
/// The regex admits only digits and caps the width at 18 so the `::bigint`
/// cast cannot overflow (see the README).
const MAX_SERIAL_SQL: &str = "SELECT greatest( \
   (SELECT max(snapshot_serial::bigint) FROM nro_ip_networks \
     WHERE snapshot_serial ~ '^[0-9]{1,18}$'), \
   (SELECT max(snapshot_serial::bigint) FROM nro_asn_allocations \
     WHERE snapshot_serial ~ '^[0-9]{1,18}$') \
 )";

/// The highest numeric `snapshot_serial` currently stored across both
/// delegation tables.
///
/// `None` when neither table holds a numeric serial (a fresh database, or
/// serial-less loads only). Callers use this to refuse a [`delete_stale_tx`]
/// that would run *backwards* over newer data.
pub async fn max_snapshot_serial(db: &Db) -> Result<Option<i64>> {
    let max: Option<i64> = sqlx::query_scalar(MAX_SERIAL_SQL)
        .fetch_one(db.pool())
        .await?;
    Ok(max)
}

/// [`max_snapshot_serial`] evaluated inside `tx` rather than on the pool.
///
/// A sweep must re-read this *after* taking [`lock_sweep_tx`] — see the README.
pub async fn max_snapshot_serial_tx(tx: &mut Transaction<'_, Postgres>) -> Result<Option<i64>> {
    let max: Option<i64> = sqlx::query_scalar(MAX_SERIAL_SQL)
        .fetch_one(&mut **tx)
        .await?;
    Ok(max)
}

/// Take the sweep's advisory lock for the lifetime of `tx`.
///
/// Blocks until no other transaction holds it, then releases automatically at
/// commit or rollback. Transaction-scoped on purpose — see the README.
pub async fn lock_sweep_tx(tx: &mut Transaction<'_, Postgres>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SWEEP_ADVISORY_KEY)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Count the rows in each delegation table whose `snapshot_serial` differs
/// from `serial` — the rows this snapshot did **not** write, i.e. the sweep's
/// candidate set. `(networks, asns)`.
///
/// `IS DISTINCT FROM` is used deliberately so rows with a `NULL` serial count
/// as stale (see the README).
pub async fn count_stale(db: &Db, serial: &str) -> Result<(i64, i64)> {
    let networks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM nro_ip_networks WHERE snapshot_serial IS DISTINCT FROM $1",
    )
    .bind(serial)
    .fetch_one(db.pool())
    .await?;
    let asns: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM nro_asn_allocations WHERE snapshot_serial IS DISTINCT FROM $1",
    )
    .bind(serial)
    .fetch_one(db.pool())
    .await?;
    Ok((networks, asns))
}

/// Delete every row in both delegation tables that `serial` did not write, in
/// one transaction so the two tables never disagree about which snapshot is
/// current. Returns `(networks_deleted, asns_deleted)`.
///
/// This is the pipeline's only destructive operation. Every guard lives with
/// the caller (`task_bin::nro_store::sweep`), and callers must hold
/// [`lock_sweep_tx`] for the whole guard-and-delete sequence and re-check the
/// serial direction *after* acquiring it — see the README.
pub async fn delete_stale_tx(
    tx: &mut Transaction<'_, Postgres>,
    serial: &str,
) -> Result<(u64, u64)> {
    let networks =
        sqlx::query("DELETE FROM nro_ip_networks WHERE snapshot_serial IS DISTINCT FROM $1")
            .bind(serial)
            .execute(&mut **tx)
            .await?
            .rows_affected();
    let asns =
        sqlx::query("DELETE FROM nro_asn_allocations WHERE snapshot_serial IS DISTINCT FROM $1")
            .bind(serial)
            .execute(&mut **tx)
            .await?
            .rows_affected();
    Ok((networks, asns))
}
