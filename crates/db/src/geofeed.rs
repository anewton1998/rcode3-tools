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
//! Both of those take a *line* as their subject. The third axis takes the
//! signature itself: how the signed range relates to the RDAP query's network.
//! No per-line column can express it — a feed signed over `192.0.2.0–192.0.3.255`
//! behind a `192.0.2.0/24` query leaves every line `contained` on both axes
//! while the signature claims twice the queried resource. That one lives on
//! [`crate::results::RdapResult::geofeed_sig_query_claim`], since the signature
//! lives on the result row, and is computed by
//! [`classify_range`] rather than [`classify_prefix`] because neither side is
//! necessarily CIDR-aligned.
//!
//! Writes go through [`replace_entries`], which deletes an address's existing
//! entries and inserts the new set inside the caller's transaction — so the
//! dequeue can make the result upsert and the entry refresh atomic. The same
//! prefix may legitimately appear under several `rdap_result_address` values
//! (different feeds advertising the same network); that is intended
//! provenance, not a bug.
//!
//! Because of that fan-out, the contained-listing reads ([`list_contained`],
//! [`list_contained_for_registry`] and [`list_contained_for_country`]) collapse
//! the duplication and return **one row per distinct prefix** rather than one
//! row per referencing query. They also carry the owning [`Registry`], which
//! lives on `rdap_results` and so is reached by joining back through
//! `rdap_result_address`.
//!
//! `claim = 'contained'` means the prefix lies wholly inside the referencing
//! RDAP network, and NRO delegations are disjoint across RIRs, so a prefix can
//! be contained under at most one registry. That makes the distinct-prefix set
//! a clean partition by RIR — no prefix surfaces twice under two registries.
//! (This does *not* hold for the overclaimed classes, where one prefix may be
//! claimed by unrelated networks across several RIRs.)
//!
//! # What "one row per distinct prefix" means under a country filter
//!
//! Within a single country listing the disjointness above still holds, so the
//! collapse is clean and the row's [`Registry`] is well-defined. Across
//! countries it deliberately does not: a prefix that two feeds geolocate
//! differently (one says `DE`, another `FR`) surfaces once in *each* country's
//! listing. That is the point of the country axis — conflicting feeds stay
//! visible per-country rather than being silently merged.
//!
//! The inverse is the sharper edge. The **unfiltered** [`list_contained`] can
//! report a prefix with `alpha2code = NULL` because the lowest-`id` duplicate
//! happened not to declare a country, while [`list_contained_for_country`]
//! shows that same prefix under `DE`. In the unfiltered listing the country is
//! the *winning row's*, not the prefix's — treat it as representative, exactly
//! as [`ContainedEntryRow`]'s other provenance fields already advise.
//!
//! Country matching is case-insensitive at the API and canonical-uppercase in
//! storage: [`replace_entries`] folds every code with [`str::to_ascii_uppercase`]
//! before binding, and the schema's `CHECK` rejects anything that bypasses it.
//! RFC 8805 §2.1.1.2 accepts the code case-insensitively, so without the fold
//! `us` and `US` would index as two different countries.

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
/// Thin wrapper over [`classify_range`]: the prefix contributes its network and
/// broadcast addresses as the subject range, so the two reads share one
/// implementation of the arithmetic.
///
/// Assumes `query` is ordered (`qs <= qe`); callers must enforce this (see the
/// dequeue's `query_network`, which rejects inverted and mixed-family ranges).
/// An inverted range is not re-checked here and would classify as overclaimed or
/// partially-overclaimed rather than [`GeofeedClaim::NotApplicable`].
#[must_use]
pub fn classify_prefix(prefix: IpNet, query: Option<(IpAddr, IpAddr)>) -> GeofeedClaim {
    classify_range(Some((prefix.network(), prefix.broadcast())), query)
}

/// Classify a subject address range against a reference address range.
///
/// Generalises [`classify_prefix`] to *two* arbitrary ranges, which is what the
/// signature-vs-query axis needs: an `IpNet` cannot express either side. The
/// RDAP query network is deliberately a non-CIDR pair (see `query_network`),
/// and an RFC 9632 signature's `# RPKI Signature: <start> - <end>` markers are
/// bare addresses that need not align to a prefix boundary either.
///
/// `None` on either side means that side is absent or undeterminable, yielding
/// [`GeofeedClaim::NotApplicable`] — there is nothing to compare.
///
/// Pure address-range arithmetic, identical to [`classify_prefix`]'s:
///
/// - `subject` wholly inside `reference` → [`GeofeedClaim::Contained`]
/// - overlapping but spilling outside → [`GeofeedClaim::PartiallyOverclaimed`]
/// - disjoint → [`GeofeedClaim::Overclaimed`]
///
/// Cross-family pairs are disjoint and classify as
/// [`GeofeedClaim::Overclaimed`] via `IpAddr`'s ordering (all v4 precede all
/// v6). As with [`classify_prefix`], both pairs are assumed ordered and
/// same-family; callers enforce that upstream.
#[must_use]
pub fn classify_range(
    subject: Option<(IpAddr, IpAddr)>,
    reference: Option<(IpAddr, IpAddr)>,
) -> GeofeedClaim {
    let (Some((ss, se)), Some((rs, re))) = (subject, reference) else {
        return GeofeedClaim::NotApplicable;
    };
    if ss >= rs && se <= re {
        GeofeedClaim::Contained
    } else if se < rs || ss > re {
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
    /// ISO 3166-1 alpha-2 country code, if present. Stored in canonical
    /// uppercase regardless of the case supplied here — see
    /// [`replace_entries`], which applies the fold on the way in.
    pub alpha2code: Option<String>,
    /// ISO 3166-2 region, if present.
    pub region: Option<String>,
    /// City, if present.
    pub city: Option<String>,
    /// Postal code, if present.
    pub postal_code: Option<String>,
    /// 1-based line number within the source feed.
    pub line_number: i64,
    /// Whether the line needed a recoverable-error repair to pass strict
    /// RFC 8805 validation (see the validator's `RecoveryKind`). The geo
    /// fields carry the repaired values.
    pub repaired: bool,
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
    /// Country code in canonical uppercase, if stored.
    pub alpha2code: Option<String>,
    /// Region, if stored.
    pub region: Option<String>,
    /// City, if stored.
    pub city: Option<String>,
    /// Postal code, if stored.
    pub postal_code: Option<String>,
    /// Source line number.
    pub line_number: i64,
    /// Whether the line was accepted only after a recoverable-error repair.
    pub repaired: bool,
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
    repaired: bool,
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
            repaired: self.repaired,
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
    /// Country code in canonical uppercase, if stored.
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

/// Shared body of [`list_contained_for_country`].
///
/// `country` must already be in canonical uppercase — the public wrapper folds
/// it, so this stays a plain equality against the indexed column.
///
/// Two SQL texts rather than one with an `OR`-guarded cursor, for the reason
/// spelled out on [`list_contained_exec`]: under a generic plan the guard turns
/// `prefix > $n` from an index seek into a post-filter over the whole partial
/// index. `claim = 'contained'` stays a literal for the same reason.
///
/// Unlike [`list_contained_exec`], the country predicate lands on the leading
/// column of `geofeed_entries_country_contained_idx`, so the whole read is a
/// seek on that index rather than a walk across the contained set.
async fn list_contained_for_country_exec(
    db: &Db,
    country: &str,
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
                         WHERE e.claim = 'contained' AND e.alpha2code = $1";
    const TAIL: &str = " ORDER BY e.prefix, e.id LIMIT ";

    let rows = match after {
        None => {
            let sql = format!("{SELECT}{TAIL}$2");
            sqlx::query_as::<_, ContainedRow>(sqlx::AssertSqlSafe(sql))
                .bind(country)
                .bind(limit)
                .fetch_all(db.pool())
                .await?
        }
        Some(after) => {
            let sql = format!("{SELECT} AND e.prefix > $2{TAIL}$3");
            sqlx::query_as::<_, ContainedRow>(sqlx::AssertSqlSafe(sql))
                .bind(country)
                .bind(after)
                .bind(limit)
                .fetch_all(db.pool())
                .await?
        }
    };
    Ok(rows.into_iter().map(ContainedRow::into_row).collect())
}

/// Every distinct [`GeofeedClaim::Contained`] prefix geolocated to
/// `alpha2code`, keyset paginated by prefix.
///
/// The country is matched case-insensitively: the argument is folded to ASCII
/// uppercase before binding, which is the case every stored row is written in,
/// so `"us"` and `"US"` return the same set.
///
/// Pagination semantics and ordering are as [`list_contained`]: pass `after =
/// None` for the first page then the last row's prefix for each next one, the
/// cursor is exclusive, and a page shorter than `limit` means the end.
///
/// A prefix that feeds disagree about appears once in each country's listing —
/// see the module docs for why that is intended rather than a collapse failure.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure —
/// including a negative `limit` (Postgres rejects `LIMIT must not be negative`);
/// see [`list_contained`].
///
/// An empty or unknown country code is **not** an error: it yields an empty
/// page. Every stored code is exactly two ASCII `A-Z` bytes (the column's
/// `CHECK`), so a query code that is not one can simply never match — which
/// also means "no such country" and "country with no stored prefixes" are
/// indistinguishable here, and are left for the caller to tell apart.
pub async fn list_contained_for_country(
    db: &Db,
    alpha2code: &str,
    after: Option<IpNet>,
    limit: i64,
) -> Result<Vec<ContainedEntryRow>> {
    list_contained_for_country_exec(db, &alpha2code.to_ascii_uppercase(), after, limit).await
}

/// A country that appears in the contained geofeed set, with how much of the
/// set it accounts for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountrySummary {
    /// ISO 3166-1 alpha-2 code, in canonical uppercase.
    pub alpha2code: String,
    /// How many **distinct** [`GeofeedClaim::Contained`] prefixes are
    /// geolocated to this country.
    ///
    /// Distinct prefixes, not rows: the same feed line is stored once per
    /// referencing RDAP result, so a raw row count would report the fan-out
    /// rather than the address space. This is the count of what
    /// [`list_contained_for_country`] yields for the same country.
    pub prefixes: i64,
}

/// Private decode row for [`list_countries`].
#[derive(Debug, FromRow)]
struct CountryRow {
    alpha2code: String,
    prefixes: i64,
}

impl CountryRow {
    fn into_summary(self) -> CountrySummary {
        CountrySummary {
            alpha2code: self.alpha2code,
            prefixes: self.prefixes,
        }
    }
}

/// Every country that owns at least one [`GeofeedClaim::Contained`] prefix,
/// with its distinct-prefix count, ordered by code.
///
/// Intended for enumerating the choices a country-scoped query offers — the
/// counts let a caller show "DE (412)" rather than a bare code list.
///
/// Scoped to `claim = 'contained'` so the set agrees exactly with
/// [`list_contained_for_country`]: a country listed here always returns
/// something, and nothing outside it returns anything.
///
/// Not paginated, deliberately: the column's `CHECK` admits only two-ASCII-
/// letter codes, so the result is structurally bounded at 26×26 = 676 rows
/// (and in practice by the ~250 ISO 3166-1 assignments), unlike the unbounded
/// prefix listings.
///
/// Lines that declared no country are excluded — an undeclared country is not a
/// country. Neither are the overclaimed classes.
///
/// # SQL shape
///
/// The distinct-prefix count is folded through a nested `SELECT DISTINCT`
/// rather than `COUNT(DISTINCT prefix)`. The inner projection asks for exactly
/// the leading columns of `geofeed_entries_country_contained_idx`, in exactly
/// that order, so the planner satisfies the `DISTINCT` off the index order
/// (a `Unique` over an index-only scan, no `Sort`) and the outer `GROUP BY`
/// then folds an already-ordered stream into a `GroupAggregate`. Measured on a
/// 12k-contained-row table:
///
/// ```text
/// nested DISTINCT:  GroupAggregate -> Unique -> Index Only Scan  Heap Fetches: 0   1.27 ms
/// COUNT(DISTINCT):  GroupAggregate -> Sort (853kB) -> Seq Scan                     5.44 ms
/// ```
///
/// The index-only half of that depends on the visibility map being caught up
/// (autovacuum normally keeps it there). On a freshly bulk-loaded, never-vacuumed
/// table the planner falls back to a heap-reading `HashAggregate` — still the
/// faster of the two shapes, but no longer index-only.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn list_countries(db: &Db) -> Result<Vec<CountrySummary>> {
    let rows = sqlx::query_as::<_, CountryRow>(
        "SELECT d.alpha2code, COUNT(*) AS prefixes
         FROM (
             SELECT DISTINCT alpha2code, prefix
             FROM geofeed_entries
             WHERE claim = 'contained' AND alpha2code IS NOT NULL
         ) d
         GROUP BY d.alpha2code
         ORDER BY d.alpha2code",
    )
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(CountryRow::into_summary).collect())
}

/// Replace every geofeed entry belonging to `rdap_address` with `entries`.
///
/// Runs inside the caller's transaction: a `DELETE` of the address's current
/// rows followed by a bulk `INSERT` (one `UNNEST` statement). Passing an empty
/// `entries` slice clears the address's entries without inserting — used when a
/// feed is absent or became invalid, so stale rows never linger.
///
/// Every `alpha2code` is folded to ASCII uppercase before it is bound, so the
/// stored rows are in the canonical case the country index and the country
/// reads expect. The `NewGeofeedEntry` values the caller holds are left as
/// supplied.
///
/// Returns the number of rows inserted.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure —
/// e.g. the referenced `rdap_results` row not existing, or a country value
/// that is not exactly two ASCII `A-Z` bytes tripping the column's `CHECK`
/// after the fold.
///
/// Because the entries go in as one `UNNEST` statement, **one** bad country
/// value fails the **whole** batch for that address, not just its row. The fold
/// is ASCII-only, so a non-ASCII code arrives at the `CHECK` unchanged and is
/// rejected. This is unreachable through the task pipeline, whose RFC 8805
/// validator rejects a non-`alpha2` code long before it gets here; a direct
/// caller of this function should validate its own codes first.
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
    // Fold the country code to its canonical case on the way in. RFC 8805
    // §2.1.1.2 accepts it case-insensitively, so `us` and `US` name the same
    // country and must not index as two. Doing the fold here — the one write
    // path into the table — keeps the invariant that
    // `geofeed_entries_country_contained_idx` is keyed on, rather than leaving
    // it to every caller to remember; the schema's CHECK is the backstop.
    //
    // Note the asymmetry this creates: the caller's own `NewGeofeedEntry` keeps
    // the case it was handed, so compare against rows read back from the store
    // rather than against the value passed in.
    let alpha2: Vec<Option<String>> = entries
        .iter()
        .map(|e| e.alpha2code.as_deref().map(str::to_ascii_uppercase))
        .collect();
    let region: Vec<Option<String>> = entries.iter().map(|e| e.region.clone()).collect();
    let city: Vec<Option<String>> = entries.iter().map(|e| e.city.clone()).collect();
    let postal: Vec<Option<String>> = entries.iter().map(|e| e.postal_code.clone()).collect();
    let lines: Vec<i64> = entries.iter().map(|e| e.line_number).collect();
    let repaired: Vec<bool> = entries.iter().map(|e| e.repaired).collect();

    let res = sqlx::query(
        "INSERT INTO geofeed_entries
             (rdap_result_address, prefix, claim, sig_claim, alpha2code, region, city, postal_code, line_number, repaired)
         SELECT $1, v.prefix, v.claim, v.sig_claim, v.alpha2code, v.region, v.city, v.postal_code, v.line_number, v.repaired
         FROM UNNEST($2::inet[], $3::geofeed_claim[], $4::geofeed_claim[], $5::text[], $6::text[], $7::text[], $8::text[], $9::bigint[], $10::boolean[])
             AS v(prefix, claim, sig_claim, alpha2code, region, city, postal_code, line_number, repaired)",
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
    .bind(&repaired)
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
        "SELECT id, rdap_result_address, prefix, claim, sig_claim, alpha2code, region, city, postal_code, line_number, repaired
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

    // --- classify_range (the per-signature axis's primitive) -----------------

    /// A raw start/end pair from two address literals — deliberately not derived
    /// from a CIDR, since the ranges this fn exists for are not prefix-aligned.
    fn pair(a: &str, b: &str) -> (IpAddr, IpAddr) {
        (
            a.parse().expect("addr parses"),
            b.parse().expect("addr parses"),
        )
    }

    #[test]
    fn range_inside_reference_is_contained() {
        // GIVEN a subject range wholly inside the reference
        // WHEN classified
        // THEN it is contained
        assert_eq!(
            classify_range(
                Some(pair("192.0.2.64", "192.0.2.128")),
                Some(pair("192.0.2.0", "192.0.2.255")),
            ),
            GeofeedClaim::Contained
        );
    }

    #[test]
    fn range_equal_to_reference_is_contained() {
        // GIVEN identical subject and reference ranges
        // WHEN classified
        // THEN equality counts as containment, not an overclaim
        let r = pair("192.0.2.0", "192.0.2.255");
        assert_eq!(classify_range(Some(r), Some(r)), GeofeedClaim::Contained);
    }

    #[test]
    fn range_spilling_above_is_partially_overclaimed() {
        // GIVEN a subject that starts inside the reference but ends beyond it
        // WHEN classified
        // THEN it partially overclaims
        assert_eq!(
            classify_range(
                Some(pair("192.0.2.128", "192.0.3.64")),
                Some(pair("192.0.2.0", "192.0.2.255")),
            ),
            GeofeedClaim::PartiallyOverclaimed
        );
    }

    #[test]
    fn range_spilling_below_is_partially_overclaimed() {
        // GIVEN a subject that ends inside the reference but starts before it
        // WHEN classified
        // THEN it partially overclaims (the mirror of the case above)
        assert_eq!(
            classify_range(
                Some(pair("192.0.1.128", "192.0.2.64")),
                Some(pair("192.0.2.0", "192.0.2.255")),
            ),
            GeofeedClaim::PartiallyOverclaimed
        );
    }

    #[test]
    fn range_enclosing_reference_is_partially_overclaimed() {
        // GIVEN a subject that strictly contains the reference — the motivating
        // signature case: signed over more than was queried
        // WHEN classified
        // THEN it partially overclaims
        assert_eq!(
            classify_range(
                Some(pair("192.0.2.0", "192.0.3.255")),
                Some(pair("192.0.2.0", "192.0.2.255")),
            ),
            GeofeedClaim::PartiallyOverclaimed
        );
    }

    #[test]
    fn disjoint_range_is_overclaimed() {
        // GIVEN subjects entirely below and entirely above the reference
        // WHEN classified
        // THEN both are overclaimed
        let q = Some(pair("192.0.2.0", "192.0.2.255"));
        assert_eq!(
            classify_range(Some(pair("192.0.1.0", "192.0.1.255")), q),
            GeofeedClaim::Overclaimed
        );
        assert_eq!(
            classify_range(Some(pair("192.0.3.0", "192.0.3.255")), q),
            GeofeedClaim::Overclaimed
        );
    }

    #[test]
    fn ranges_touching_at_the_boundary_are_not_disjoint() {
        // GIVEN a subject ending exactly on the reference's start address
        // WHEN classified
        // THEN they share one address, so this is overlap, not disjointness
        assert_eq!(
            classify_range(
                Some(pair("192.0.1.0", "192.0.2.0")),
                Some(pair("192.0.2.0", "192.0.2.255")),
            ),
            GeofeedClaim::PartiallyOverclaimed
        );
    }

    #[test]
    fn cross_family_ranges_are_overclaimed() {
        // GIVEN a v4 subject against a v6 reference and the reverse
        // WHEN classified
        // THEN both are overclaimed, matching classify_prefix's convention
        assert_eq!(
            classify_range(
                Some(pair("192.0.2.0", "192.0.2.255")),
                Some(pair("2001:db8::", "2001:db8::ffff")),
            ),
            GeofeedClaim::Overclaimed
        );
        assert_eq!(
            classify_range(
                Some(pair("2001:db8::", "2001:db8::ffff")),
                Some(pair("192.0.2.0", "192.0.2.255")),
            ),
            GeofeedClaim::Overclaimed
        );
    }

    #[test]
    fn missing_either_side_is_not_applicable() {
        // GIVEN each of the three ways a comparison can be impossible
        let r = Some(pair("192.0.2.0", "192.0.2.255"));
        // WHEN classified
        // THEN all three are not applicable — there is nothing to compare
        assert_eq!(classify_range(None, r), GeofeedClaim::NotApplicable);
        assert_eq!(classify_range(r, None), GeofeedClaim::NotApplicable);
        assert_eq!(classify_range(None, None), GeofeedClaim::NotApplicable);
    }

    #[test]
    fn single_address_ranges_behave_as_host_routes() {
        // GIVEN one-address ranges on both sides
        // WHEN classified
        // THEN a matching single address is contained and a non-matching one is
        // disjoint (the degenerate case a /32 signature over a /32 query gives)
        assert_eq!(
            classify_range(
                Some(pair("192.0.2.7", "192.0.2.7")),
                Some(pair("192.0.2.7", "192.0.2.7")),
            ),
            GeofeedClaim::Contained
        );
        assert_eq!(
            classify_range(
                Some(pair("192.0.2.7", "192.0.2.7")),
                Some(pair("192.0.2.8", "192.0.2.8")),
            ),
            GeofeedClaim::Overclaimed
        );
        // AND a single address inside a wider range is contained
        assert_eq!(
            classify_range(
                Some(pair("192.0.2.200", "192.0.2.200")),
                Some(pair("192.0.2.0", "192.0.2.255")),
            ),
            GeofeedClaim::Contained
        );
    }

    #[test]
    fn non_aligned_ranges_classify_where_ipnet_cannot() {
        // GIVEN both ranges are non-CIDR-aligned (192.0.2.1..200 inside
        // 192.0.2.0..255) — a shape no IpNet can express on both sides
        // WHEN classified
        // THEN containment still holds, which is why this fn exists alongside
        // the inet operators
        assert_eq!(
            classify_range(
                Some(pair("192.0.2.1", "192.0.2.200")),
                Some(pair("192.0.2.0", "192.0.2.255")),
            ),
            GeofeedClaim::Contained
        );
        // AND a non-aligned subject spilling past a non-aligned reference
        assert_eq!(
            classify_range(
                Some(pair("192.0.2.150", "192.0.2.201")),
                Some(pair("192.0.2.100", "192.0.2.200")),
            ),
            GeofeedClaim::PartiallyOverclaimed
        );
    }

    #[test]
    fn classify_prefix_agrees_with_classify_range() {
        // GIVEN the same subject expressed as a prefix and as its raw pair
        // WHEN both are classified against the same reference
        // THEN the wrapper is exactly equivalent — the refactor changed no
        // behaviour, it only shares the arithmetic
        for cidr in [
            "192.0.2.0/24",
            "192.0.2.128/25",
            "192.0.3.0/24",
            "192.0.0.0/22",
            "2001:db8::/32",
        ] {
            let n = net(cidr);
            let as_range = Some((n.network(), n.broadcast()));
            for q in [
                Some(range("192.0.2.0/24")),
                Some(range("2001:db8::/32")),
                None,
            ] {
                assert_eq!(
                    classify_prefix(n, q),
                    classify_range(as_range, q),
                    "prefix {cidr} against {q:?} must agree between the two fns"
                );
            }
        }
    }
}
