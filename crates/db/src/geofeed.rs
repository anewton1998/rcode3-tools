//! Per-line geofeed entry store (the `geofeed_entries` table).
//!
//! Each valid RFC 8805 line of a downloaded geofeed is persisted as a row,
//! mapped back to the `rdap_results` row that advertised the feed. The
//! `prefix` column is `inet`, so [`find_containing`] answers "which rows'
//! networks equal or contain this IP/CIDR" via `prefix >>= $1` (GiST
//! `inet_ops`).
//!
//! Each row also carries a [`GeofeedClaim`] recording how the line's prefix
//! relates to the IP network of the RDAP query that referenced the feed (its
//! start–end range). [`classify_prefix`] computes it from the prefix and the
//! optional query range; the caller (the dequeue) extracts the range from the
//! RDAP response and assigns the claim before persisting.
//!
//! A second [`GeofeedClaim`], `sig_claim`, records how the line's prefix relates
//! to the address range declared by the feed's RFC 9632 RPKI signature (the
//! `# RPKI Signature:` start–end). It is computed the same way — the signature
//! range plays the role of the query range — and is `NotApplicable` when the feed
//! is unsigned or its signature block is malformed.
//!
//! Writes go through [`replace_entries`], which deletes an address's existing
//! entries and inserts the new set inside the caller's transaction — so the
//! dequeue can make the result upsert and the entry refresh atomic. The same
//! prefix may legitimately appear under several `rdap_result_address` values
//! (different feeds advertising the same network); that is intended
//! provenance, not a bug.
//!
//! Because of that fan-out, the contained-listing reads ([`list_contained`] and
//! [`list_contained_for_registry`]) collapse the duplication and return **one
//! row per distinct prefix** rather than one row per referencing query. They
//! also carry the owning [`Registry`], which lives on
//! `rdap_results` and so is reached by joining back through
//! `rdap_result_address`.
//!
//! `claim = 'contained'` means the prefix lies wholly inside the referencing
//! RDAP network, and NRO delegations are disjoint across RIRs, so a prefix can
//! be contained under at most one registry. That makes the distinct-prefix set
//! a clean partition by RIR — no prefix surfaces twice under two registries.
//! (This does *not* hold for the overclaimed classes, where one prefix may be
//! claimed by unrelated networks across several RIRs.)

use std::net::IpAddr;

use ipnet::IpNet;
use sqlx::{FromRow, Postgres, Transaction, Type};
use strum::{AsRefStr, Display, EnumIter, EnumString};

use crate::error::Result;
use crate::pool::Db;
use crate::results::Registry;

/// How a geofeed line's prefix relates to the IP network of the RDAP query
/// that referenced the feed (the network object's start–end range).
///
/// Mirrors the `geofeed_claim` Postgres enum. The four cases partition the
/// relationship between the line's network `prefix` and the query network
/// `[qs, qe]`:
///
/// - [`GeofeedClaim::Contained`]: `prefix` lies wholly inside the query
///   network (`ps >= qs && pe <= qe`).
/// - [`GeofeedClaim::PartiallyOverclaimed`]: `prefix` overlaps the query
///   network but spills outside it.
/// - [`GeofeedClaim::Overclaimed`]: `prefix` lies wholly outside the query
///   network (disjoint). An address-family mismatch lands here, since a v4
///   network never overlaps a v6 one.
/// - [`GeofeedClaim::NotApplicable`]: the referencing query is not an
///   ip-network query, or its network range is absent/undeterminable, so no
///   containment comparison is possible.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Type, Display, EnumString, EnumIter, AsRefStr,
)]
#[sqlx(type_name = "geofeed_claim", rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
pub enum GeofeedClaim {
    /// The line's prefix is wholly inside the query network.
    Contained,
    /// The line's prefix overlaps the query network but extends outside it.
    PartiallyOverclaimed,
    /// The line's prefix is wholly outside the query network (disjoint).
    Overclaimed,
    /// No comparison is possible (the referencing query is not an ip network).
    NotApplicable,
}

/// Classify `prefix` against the RDAP query network `[qs, qe]`.
///
/// `query` is the referencing RDAP query's network as a start/end address
/// pair. `None` means the query is not an ip-network query (or its range is
/// absent/undeterminable), yielding [`GeofeedClaim::NotApplicable`].
///
/// The comparison is pure address-range arithmetic on the prefix's network and
/// broadcast addresses versus `[qs, qe]`, so it works for query ranges that are
/// not CIDR-aligned (which the `inet` containment operators cannot express).
/// Cross-family pairs (a v4 prefix against a v6 range, or vice versa) are
/// disjoint and classify as [`GeofeedClaim::Overclaimed`] via `IpAddr`'s
/// ordering (all v4 precede all v6).
///
/// Assumes `query` is ordered (`qs <= qe`); callers must enforce this (see the
/// dequeue's `query_network`, which rejects inverted and mixed-family ranges).
/// An inverted range is not re-checked here and would classify as overclaimed or
/// partially-overclaimed rather than [`GeofeedClaim::NotApplicable`].
#[must_use]
pub fn classify_prefix(prefix: IpNet, query: Option<(IpAddr, IpAddr)>) -> GeofeedClaim {
    let Some((qs, qe)) = query else {
        return GeofeedClaim::NotApplicable;
    };
    let ps = prefix.network();
    let pe = prefix.broadcast();
    if ps >= qs && pe <= qe {
        GeofeedClaim::Contained
    } else if pe < qs || ps > qe {
        GeofeedClaim::Overclaimed
    } else {
        GeofeedClaim::PartiallyOverclaimed
    }
}

/// A parsed, valid geofeed line to persist.
#[derive(Debug, Clone)]
pub struct NewGeofeedEntry {
    /// The line's IP network (a bare address is a host route).
    pub prefix: IpNet,
    /// How the prefix relates to the referencing RDAP query network.
    pub claim: GeofeedClaim,
    /// How the prefix relates to the feed's RPKI signature range
    /// (`NotApplicable` when the feed is unsigned).
    pub sig_claim: GeofeedClaim,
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
    /// How the prefix relates to the referencing RDAP query network.
    pub claim: GeofeedClaim,
    /// How the prefix relates to the feed's RPKI signature range.
    pub sig_claim: GeofeedClaim,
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
    claim: GeofeedClaim,
    sig_claim: GeofeedClaim,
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
            claim: self.claim,
            sig_claim: self.sig_claim,
            alpha2code: self.alpha2code,
            region: self.region,
            city: self.city,
            postal_code: self.postal_code,
            line_number: self.line_number,
        }
    }
}

/// A distinct `contained` geofeed prefix, tagged with the RIR that claimed it.
///
/// One row per **distinct prefix**, not one row per referencing RDAP query: the
/// N-way duplication of a shared feed line is collapsed by `DISTINCT ON
/// (prefix)`. Because `contained` attributes a prefix to at most one registry
/// (NRO delegations are disjoint), the collapsed row's [`Self::registry`] is
/// well-defined regardless of which duplicate the query happened to keep.
///
/// That disjointness is a domain invariant, not a database constraint. If it is
/// ever violated — a prefix `contained` under two registries — `DISTINCT ON`
/// silently attributes the row to whichever duplicate has the lowest `id`, with
/// no signal that the prefix was ambiguous.
///
/// The provenance fields ([`Self::rdap_result_address`], [`Self::line_number`])
/// identify the *winning* row (lowest `id`, i.e. the oldest insert) and should
/// be treated as representative rather than authoritative — use
/// [`find_containing`] when per-feed provenance matters.
#[derive(Debug, Clone)]
pub struct ContainedEntryRow {
    /// The RIR of the RDAP query that claimed this prefix.
    pub registry: Registry,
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
    /// Source line number of the winning row.
    pub line_number: i64,
    /// The `rdap_results.address` of the winning row.
    pub rdap_result_address: IpAddr,
}

/// Private decode row for the contained-listing join. Both `inet` columns arrive
/// as `IpNet`; `rdap_result_address` is narrowed to [`std::net::IpAddr`] in
/// [`ContainedEntryRow`], while `prefix` stays a network.
#[derive(Debug, FromRow)]
struct ContainedRow {
    registry: Registry,
    prefix: IpNet,
    alpha2code: Option<String>,
    region: Option<String>,
    city: Option<String>,
    postal_code: Option<String>,
    line_number: i64,
    rdap_result_address: IpNet,
}

impl ContainedRow {
    fn into_row(self) -> ContainedEntryRow {
        ContainedEntryRow {
            registry: self.registry,
            prefix: self.prefix,
            alpha2code: self.alpha2code,
            region: self.region,
            city: self.city,
            postal_code: self.postal_code,
            line_number: self.line_number,
            rdap_result_address: self.rdap_result_address.network(),
        }
    }
}

/// Shared body of [`list_contained`] and [`list_contained_for_registry`].
///
/// `registry = None` means "any registry"; `after` is the last
/// [`ContainedEntryRow::prefix`] from the previous page (`None` for the first).
///
/// # Why four SQL texts instead of `OR` guards
///
/// The tempting single query writes the optional predicates as
/// `($1::rir_registry IS NULL OR r.registry = $1)` and
/// `($2::inet IS NULL OR e.prefix > $2)`. That is a trap for the cursor
/// predicate: under a *generic* plan Postgres cannot fold the guard, so the
/// cursor degrades from an index seek to a post-filter over the whole partial
/// index. Measured on a 10k-row contained set with the cursor near the end:
///
/// ```text
/// OR-guard: Filter: (($1 IS NULL) OR (prefix > $1))  Rows Removed by Filter: 9961   0.549 ms
/// clean:    Index Cond: (prefix > $1)                                              0.023 ms
/// ```
///
/// `plan_cache_mode = auto` hides this by preferring custom plans, but sqlx caches
/// prepared statements per connection and Postgres may promote to the generic plan
/// — so the degradation is a matter of when, not if. Emitting a SQL text per
/// `(registry?, cursor?)` combination keeps `e.prefix > $n` a clean
/// `Index Cond` under both plan flavours.
///
/// `claim = 'contained'` stays a **literal** in every variant for the same
/// reason: a bind parameter there would break the partial index's predicate
/// matching under a generic plan.
async fn list_contained_exec(
    db: &Db,
    registry: Option<Registry>,
    after: Option<IpNet>,
    limit: i64,
) -> Result<Vec<ContainedEntryRow>> {
    const SELECT: &str = "SELECT DISTINCT ON (e.prefix)
                                r.registry,
                                e.prefix,
                                e.alpha2code,
                                e.region,
                                e.city,
                                e.postal_code,
                                e.line_number,
                                e.rdap_result_address
                         FROM geofeed_entries e
                         JOIN rdap_results r ON r.address = e.rdap_result_address
                         WHERE e.claim = 'contained'";
    const TAIL: &str = " ORDER BY e.prefix, e.id LIMIT ";

    let rows = match (registry, after) {
        (None, None) => {
            let sql = format!("{SELECT}{TAIL}$1");
            sqlx::query_as::<_, ContainedRow>(sqlx::AssertSqlSafe(sql))
                .bind(limit)
                .fetch_all(db.pool())
                .await?
        }
        (None, Some(after)) => {
            let sql = format!("{SELECT} AND e.prefix > $1{TAIL}$2");
            sqlx::query_as::<_, ContainedRow>(sqlx::AssertSqlSafe(sql))
                .bind(after)
                .bind(limit)
                .fetch_all(db.pool())
                .await?
        }
        (Some(registry), None) => {
            let sql = format!("{SELECT} AND r.registry = $1{TAIL}$2");
            sqlx::query_as::<_, ContainedRow>(sqlx::AssertSqlSafe(sql))
                .bind(registry)
                .bind(limit)
                .fetch_all(db.pool())
                .await?
        }
        (Some(registry), Some(after)) => {
            let sql = format!("{SELECT} AND r.registry = $1 AND e.prefix > $2{TAIL}$3");
            sqlx::query_as::<_, ContainedRow>(sqlx::AssertSqlSafe(sql))
                .bind(registry)
                .bind(after)
                .bind(limit)
                .fetch_all(db.pool())
                .await?
        }
    };
    Ok(rows.into_iter().map(ContainedRow::into_row).collect())
}

/// Every distinct prefix whose claim is [`GeofeedClaim::Contained`], keyset
/// paginated by prefix.
///
/// Pass `after = None` for the first page, then the last
/// [`ContainedEntryRow::prefix`] of each page for the next. The cursor is
/// exclusive — it never re-yields the row it names — and a page shorter than
/// `limit` means the end of the set has been reached.
///
/// Prefixes come back in Postgres `inet` order: all v4 before all v6, then by
/// address, then by mask length **ascending** (so for one address, `/8` precedes
/// `/16` precedes `/24`).
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure —
/// including `limit <= 0`, which Postgres rejects (`LIMIT must not be negative`).
/// Note that `limit == 0` is accepted but returns an empty page, which is
/// indistinguishable from end-of-set; pass a positive page size.
pub async fn list_contained(
    db: &Db,
    after: Option<IpNet>,
    limit: i64,
) -> Result<Vec<ContainedEntryRow>> {
    list_contained_exec(db, None, after, limit).await
}

/// Every distinct [`GeofeedClaim::Contained`] prefix attributed to `registry`,
/// keyset paginated by prefix.
///
/// The registry lives on `rdap_results`, so this joins back through
/// `rdap_result_address`; the filter is applied after the join, which means the
/// scan walks contained prefixes across all registries until `limit` survive.
///
/// Pagination semantics and ordering are as [`list_contained`].
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure —
/// including `limit <= 0`; see [`list_contained`].
pub async fn list_contained_for_registry(
    db: &Db,
    registry: Registry,
    after: Option<IpNet>,
    limit: i64,
) -> Result<Vec<ContainedEntryRow>> {
    list_contained_exec(db, Some(registry), after, limit).await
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
    let claims: Vec<GeofeedClaim> = entries.iter().map(|e| e.claim).collect();
    let sig_claims: Vec<GeofeedClaim> = entries.iter().map(|e| e.sig_claim).collect();
    let alpha2: Vec<Option<String>> = entries.iter().map(|e| e.alpha2code.clone()).collect();
    let region: Vec<Option<String>> = entries.iter().map(|e| e.region.clone()).collect();
    let city: Vec<Option<String>> = entries.iter().map(|e| e.city.clone()).collect();
    let postal: Vec<Option<String>> = entries.iter().map(|e| e.postal_code.clone()).collect();
    let lines: Vec<i64> = entries.iter().map(|e| e.line_number).collect();

    let res = sqlx::query(
        "INSERT INTO geofeed_entries
             (rdap_result_address, prefix, claim, sig_claim, alpha2code, region, city, postal_code, line_number)
         SELECT $1, v.prefix, v.claim, v.sig_claim, v.alpha2code, v.region, v.city, v.postal_code, v.line_number
         FROM UNNEST($2::inet[], $3::geofeed_claim[], $4::geofeed_claim[], $5::text[], $6::text[], $7::text[], $8::text[], $9::bigint[])
             AS v(prefix, claim, sig_claim, alpha2code, region, city, postal_code, line_number)",
    )
    .bind(addr)
    .bind(&prefixes)
    .bind(&claims)
    .bind(&sig_claims)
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
        "SELECT id, rdap_result_address, prefix, claim, sig_claim, alpha2code, region, city, postal_code, line_number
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

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().expect("prefix parses")
    }

    fn range(s: &str) -> (IpAddr, IpAddr) {
        let n: IpNet = s.parse().expect("range parses");
        (n.network(), n.broadcast())
    }

    #[test]
    fn equal_network_is_contained() {
        // GIVEN a prefix equal to the query network
        // WHEN classified
        // THEN it is contained
        assert_eq!(
            classify_prefix(net("192.0.2.0/24"), Some(range("192.0.2.0/24"))),
            GeofeedClaim::Contained
        );
    }

    #[test]
    fn subnet_is_contained() {
        // GIVEN a prefix wholly inside the query network
        // WHEN classified
        // THEN it is contained
        assert_eq!(
            classify_prefix(net("192.0.2.128/25"), Some(range("192.0.2.0/24"))),
            GeofeedClaim::Contained
        );
        // AND a single host route inside the network is contained too
        assert_eq!(
            classify_prefix(net("192.0.2.7/32"), Some(range("192.0.2.0/24"))),
            GeofeedClaim::Contained
        );
    }

    #[test]
    fn straddling_prefix_is_partially_overclaimed() {
        // GIVEN a query range that is not the whole /24 and a prefix that
        // overlaps it but spills outside on one side
        // WHEN classified
        // THEN it is partially overclaimed
        // query = 192.0.2.64..191; prefix = 192.0.2.0..127 (overlaps 64..127)
        let q = (
            "192.0.2.64".parse::<IpAddr>().unwrap(),
            "192.0.2.191".parse::<IpAddr>().unwrap(),
        );
        assert_eq!(
            classify_prefix(net("192.0.2.0/25"), Some(q)),
            GeofeedClaim::PartiallyOverclaimed
        );
    }

    #[test]
    fn enclosing_prefix_is_partially_overclaimed() {
        // GIVEN a prefix that strictly contains the query network (so it
        // overlaps but is not contained)
        // WHEN classified
        // THEN it is partially overclaimed
        assert_eq!(
            classify_prefix(net("192.0.0.0/22"), Some(range("192.0.2.0/24"))),
            GeofeedClaim::PartiallyOverclaimed
        );
    }

    #[test]
    fn disjoint_prefix_is_overclaimed() {
        // GIVEN prefixes entirely below and entirely above the query network
        // WHEN classified
        // THEN both are overclaimed
        assert_eq!(
            classify_prefix(net("192.0.1.128/25"), Some(range("192.0.2.0/24"))),
            GeofeedClaim::Overclaimed
        );
        assert_eq!(
            classify_prefix(net("192.0.3.0/24"), Some(range("192.0.2.0/24"))),
            GeofeedClaim::Overclaimed
        );
    }

    #[test]
    fn cross_family_prefix_is_overclaimed() {
        // GIVEN a v6 prefix against a v4 query network (and the reverse)
        // WHEN classified
        // THEN both are overclaimed (the families never overlap)
        assert_eq!(
            classify_prefix(net("2001:db8::/32"), Some(range("192.0.2.0/24"))),
            GeofeedClaim::Overclaimed
        );
        assert_eq!(
            classify_prefix(net("192.0.2.0/24"), Some(range("2001:db8::/32"))),
            GeofeedClaim::Overclaimed
        );
    }

    #[test]
    fn same_family_v6_containment_is_contained() {
        // GIVEN a v6 subnet inside a v6 query network
        // WHEN classified
        // THEN it is contained (family matching works both ways)
        assert_eq!(
            classify_prefix(net("2001:db8:0:1::/64"), Some(range("2001:db8::/32"))),
            GeofeedClaim::Contained
        );
    }

    #[test]
    fn absent_query_network_is_not_applicable() {
        // GIVEN no query network (not an ip-network query)
        // WHEN classified with any prefix
        // THEN it is not applicable
        assert_eq!(
            classify_prefix(net("192.0.2.0/24"), None),
            GeofeedClaim::NotApplicable
        );
    }
}
