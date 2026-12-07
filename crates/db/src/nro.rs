//! NRO extended delegated-stats store (the `nro_ip_networks` +
//! `nro_asn_allocations` tables).
//!
//! Each RIR delegation record from the NRO extended report is persisted against
//! its **organization**, identified by the `(registry, reg_id)` pair. Splitting
//! IP networks and ASN ranges into two tables — each carrying the org key —
//! preserves the relationship between an organization's ASNs and its IP
//! networks while giving each resource type a natural index.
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
//!
//! Schema rationale (the org-identity pair, non-CIDR decomposition, and sync
//! semantics): `crates/db/migrations/README.md#nro_ip_networks--nro_asn_allocations`.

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
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn count_ip_networks_for_registry_tx(
    tx: &mut Transaction<'_, Postgres>,
    registry: Registry,
) -> Result<u64> {
    count_ip_networks_for_registry_exec(&mut **tx, registry).await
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

/// The sweep's transaction-scoped advisory-lock key.
///
/// Arbitrary, but it must stay stable and must not be reused for any other
/// advisory lock in this database.
pub const SWEEP_ADVISORY_KEY: i64 = 0x4e52_4f53_5441_5431; // "NROSTAT1"

/// The `greatest(...)` over both tables' numeric serials, shared by the
/// pooled and transactional readers below.
///
/// The regex admits only digits and caps the width at 18 so the `::bigint`
/// cast cannot overflow: without the width bound a long digit string would
/// pass `^[0-9]+$` and *abort the query* rather than merely being ignored.
const MAX_SERIAL_SQL: &str = "SELECT greatest( \
   (SELECT max(snapshot_serial::bigint) FROM nro_ip_networks \
     WHERE snapshot_serial ~ '^[0-9]{1,18}$'), \
   (SELECT max(snapshot_serial::bigint) FROM nro_asn_allocations \
     WHERE snapshot_serial ~ '^[0-9]{1,18}$') \
 )";

/// The highest numeric `snapshot_serial` currently stored across both
/// delegation tables.
///
/// Serials are stored as text, so the SQL casts only well-formed integers —
/// a stray non-numeric value can neither poison the maximum nor make the cast
/// abort the query. `None` when neither table holds a numeric serial (a fresh
/// database, or serial-less loads only).
///
/// Callers use this to refuse a [`delete_stale_tx`] that would run
/// *backwards* over newer data.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn max_snapshot_serial(db: &Db) -> Result<Option<i64>> {
    let max: Option<i64> = sqlx::query_scalar(MAX_SERIAL_SQL)
        .fetch_one(db.pool())
        .await?;
    Ok(max)
}

/// [`max_snapshot_serial`] evaluated inside `tx` rather than on the pool.
///
/// A sweep must re-read this *after* taking [`lock_sweep_tx`]: the value it
/// read before the load is stale by however much another producer committed in
/// the meantime, and the delete re-evaluates its `WHERE` clause at execution
/// time, so the guard has to be re-checked under the same lock that serialises
/// the delete.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn max_snapshot_serial_tx(tx: &mut Transaction<'_, Postgres>) -> Result<Option<i64>> {
    let max: Option<i64> = sqlx::query_scalar(MAX_SERIAL_SQL)
        .fetch_one(&mut **tx)
        .await?;
    Ok(max)
}

/// Take the sweep's advisory lock for the lifetime of `tx`.
///
/// Blocks until no other transaction holds it, then releases automatically at
/// commit or rollback — transaction-scoped on purpose, because a session-level
/// `pg_advisory_lock` would *stay held* when its connection went back to the
/// pool. A blocking wait is bounded by the other producer's delete, which is
/// one statement over the delegation tables.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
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
/// as stale: a row written by a serial-less load is not this snapshot's row.
/// (Callers must still refuse to sweep when *their own* serial is `None`,
/// where the same operator would match every serial-bearing row.)
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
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
/// This is the pipeline's only destructive operation. Every guard (serial
/// present, feed complete, not running backwards, deletion volume within
/// tolerance) lives with the caller — see `task_bin::nro_store::sweep` —
/// because a sweep run against a partial feed would delete a whole registry.
///
/// Callers must hold [`lock_sweep_tx`] for the whole guard-and-delete
/// sequence, and must re-check the serial direction *after* acquiring it:
/// `IS DISTINCT FROM $1` is re-evaluated at execution time, so rows another
/// producer committed after the caller's own probes are squarely in scope.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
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
