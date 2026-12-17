//! Per-line geofeed entry store (the `geofeed_entries` table).
//!
//! Commentary: `crates/db/src/README.md#geofeed`.
//! Schema rationale: `crates/db/migrations/README.md#geofeed_entries`.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use sqlx::{FromRow, Postgres, Transaction, Type};
use strum::{AsRefStr, Display, EnumIter, EnumString};

use crate::error::Result;
use crate::pool::Db;
use crate::results::Registry;

/// How a geofeed line's prefix relates to the IP network of the RDAP query
/// that referenced the feed (the network object's start–end range).
///
/// Mirrors the `geofeed_claim` Postgres enum.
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
/// `None` means the query is not an ip-network query (or its range is
/// absent/undeterminable), yielding [`GeofeedClaim::NotApplicable`]. Assumes
/// the query is ordered and same-family — see the README.
#[must_use]
pub fn classify_prefix(prefix: IpNet, query: Option<(IpAddr, IpAddr)>) -> GeofeedClaim {
    classify_range(Some((prefix.network(), prefix.broadcast())), query)
}

/// Classify a subject address range against a reference address range.
///
/// Generalises [`classify_prefix`] to *two* arbitrary ranges — what the
/// signature-vs-query axis needs, since neither side need be CIDR-aligned.
/// `None` on either side yields [`GeofeedClaim::NotApplicable`]. Assumes both
/// pairs are ordered and same-family — see the README.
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
    /// uppercase regardless of the case supplied here — see [`replace_entries`],
    /// which applies the fold on the way in.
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
/// One row per **distinct prefix** — the N-way duplication of a shared feed
/// line is collapsed by `DISTINCT ON (prefix)`. The provenance fields
/// ([`Self::rdap_result_address`], [`Self::line_number`]) identify the
/// *winning* row and are representative, not authoritative — see the README.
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
/// Four SQL texts rather than `OR` guards so the cursor stays an index seek
/// under both plan flavours — see the README.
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
/// exclusive; a page shorter than `limit` means the end. Ordering is Postgres
/// `inet` order — see the README.
///
/// # Errors
///
/// `limit < 0` is rejected by Postgres (`LIMIT must not be negative`);
/// `limit == 0` is accepted but returns an empty page indistinguishable from
/// end-of-set — pass a positive page size.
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
/// `rdap_result_address`. Pagination and ordering are as [`list_contained`].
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
/// it, so this stays a plain equality against the indexed column. Two SQL texts
/// rather than one `OR`-guarded cursor, as in [`list_contained_exec`]; here the
/// country predicate lands on the leading column of the country index, so the
/// whole read is a seek.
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
/// The country is matched case-insensitively (the argument is folded to ASCII
/// uppercase before binding). Pagination and ordering are as [`list_contained`].
/// A prefix that feeds disagree about appears once in each country's listing —
/// see the README.
///
/// # Errors
///
/// `limit < 0` is rejected by Postgres (`LIMIT must not be negative`). An empty
/// or unknown country code is **not** an error: it yields an empty page (see
/// the README).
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
/// Intended for enumerating the choices a country-scoped query offers (the
/// counts let a caller show "DE (412)"). Scoped to `claim = 'contained'` so
/// the set agrees exactly with [`list_contained_for_country`]. Not paginated:
/// the column's `CHECK` bounds the result at 676 rows. Lines that declared no
/// country are excluded. The nested-`DISTINCT` SQL shape is deliberate — see
/// the README.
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

/// How a derived geofeed entry set changed relative to the stored hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryChangeKind {
    /// No previous derived-entry hash existed and the new set is non-empty.
    New,
    /// A previous non-empty derived-entry set existed and the new set differs.
    Changed,
    /// A previous non-empty derived-entry set existed and the new set is empty.
    Cleared,
    /// No previous derived-entry hash existed and the new set is empty.
    FirstEmpty,
}

/// Outcome of [`replace_entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaceOutcome {
    /// The derived set differed from the stored one; `rows` rows were written.
    Replaced {
        /// Rows written by the bulk insert.
        rows: u64,
        /// How the derived set changed relative to the stored hash.
        change: EntryChangeKind,
    },
    /// The derived set hashed identically to the stored one; nothing was
    /// written, so the `DELETE` + bulk `INSERT` was skipped.
    Unchanged,
}

/// SHA-256 over the canonical serialization of a derived entry set.
///
/// Covers exactly the columns [`replace_entries`] writes, in slice order, with
/// the same normalisation the write path applies (`alpha2code` folded to ASCII
/// uppercase). A `v1` domain tag prefixes the digest so the encoding can be
/// changed later without old hashes masquerading as new ones.
#[must_use]
pub fn entries_hash(entries: &[NewGeofeedEntry]) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    fn opt_str(h: &mut Sha256, v: &Option<String>) {
        match v {
            None => h.update([0u8]),
            Some(s) => {
                h.update([1u8]);
                h.update((s.len() as u32).to_le_bytes());
                h.update(s.as_bytes());
            }
        }
    }

    // Length-prefixed so adjacent fields can never shift bytes into each other
    // (a future claim variant that prefixes another would otherwise collide).
    fn tagged(h: &mut Sha256, s: &str) {
        h.update((s.len() as u32).to_le_bytes());
        h.update(s.as_bytes());
    }

    let mut h = Sha256::new();
    h.update(b"geofeed_entries:v1");
    h.update((entries.len() as u64).to_le_bytes());
    for e in entries {
        match e.prefix {
            IpNet::V4(n) => {
                h.update([4u8]);
                h.update(n.network().octets());
                h.update([n.prefix_len()]);
            }
            IpNet::V6(n) => {
                h.update([6u8]);
                h.update(n.network().octets());
                h.update([n.prefix_len()]);
            }
        }
        tagged(&mut h, e.claim.as_ref());
        tagged(&mut h, e.sig_claim.as_ref());
        let folded = e.alpha2code.as_deref().map(str::to_ascii_uppercase);
        opt_str(&mut h, &folded);
        opt_str(&mut h, &e.region);
        opt_str(&mut h, &e.city);
        opt_str(&mut h, &e.postal_code);
        h.update(e.line_number.to_le_bytes());
        h.update([u8::from(e.repaired)]);
    }
    h.finalize().into()
}

/// Replace every geofeed entry belonging to `rdap_address` with `entries`,
/// unless the set is unchanged.
///
/// Runs inside the caller's transaction. The derived set is hashed first
/// ([`entries_hash`]) and compared against the hash stored on the address's
/// `rdap_results` row; when they match, the `DELETE` + bulk `INSERT` is
/// skipped entirely and [`ReplaceOutcome::Unchanged`] is returned — the rows
/// already in the table are byte-identical to what would be written. On any
/// difference the replace runs as before (one `DELETE` plus one bulk `INSERT`
/// via `UNNEST`) and the new hash is stored on the result row in the same
/// transaction. The returned `change` distinguishes first non-empty stores,
/// changed non-empty sets, clears, and first empty stores. Passing an empty
/// `entries` slice clears the address's entries without inserting — used when a
/// feed is absent or became invalid, so stale rows never linger.
///
/// The hash covers the *derived* set, not the raw feed bytes: `claim` and
/// `sig_claim` depend on the per-dequeue query network and signature range,
/// so the same bytes can legitimately produce different rows.
///
/// Every `alpha2code` is folded to ASCII uppercase before it is bound (see the
/// README for the invariant this keeps and the batch-failure behaviour).
pub async fn replace_entries(
    tx: &mut Transaction<'_, Postgres>,
    rdap_address: IpAddr,
    entries: &[NewGeofeedEntry],
) -> Result<ReplaceOutcome> {
    let addr = IpNet::from(rdap_address);
    let new_hash = entries_hash(entries);
    // The scalar is `Option<Vec<u8>>` (the column is nullable); `fetch_optional`
    // adds the row-existence layer, hence the `flatten` to one `Option<&[u8]>`.
    let stored = sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT geofeed_entries_hash FROM rdap_results WHERE address = $1",
    )
    .bind(addr)
    .fetch_optional(&mut **tx)
    .await?;
    let stored_hash = stored.flatten();
    if stored_hash.as_deref() == Some(new_hash.as_slice()) {
        return Ok(ReplaceOutcome::Unchanged);
    }

    let empty_hash = entries_hash(&[]);
    let previous_non_empty = stored_hash.is_some_and(|hash| hash != empty_hash.as_slice());
    let change = if entries.is_empty() {
        if previous_non_empty {
            EntryChangeKind::Cleared
        } else {
            EntryChangeKind::FirstEmpty
        }
    } else if previous_non_empty {
        EntryChangeKind::Changed
    } else {
        EntryChangeKind::New
    };

    sqlx::query("DELETE FROM geofeed_entries WHERE rdap_result_address = $1")
        .bind(addr)
        .execute(&mut **tx)
        .await?;

    let rows = if entries.is_empty() {
        0
    } else {
        let prefixes: Vec<IpNet> = entries.iter().map(|e| e.prefix).collect();
        let claims: Vec<GeofeedClaim> = entries.iter().map(|e| e.claim).collect();
        let sig_claims: Vec<GeofeedClaim> = entries.iter().map(|e| e.sig_claim).collect();
        // Fold the country code to its canonical case on the way in (RFC 8805
        // accepts it case-insensitively, so `us` and `US` must not index as two).
        // Doing it here — the one write path — keeps the invariant the country index
        // is keyed on rather than leaving it to every caller; the schema's CHECK is
        // the backstop. Note the asymmetry: the caller's own `NewGeofeedEntry`
        // keeps the case it was handed.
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
        res.rows_affected()
    };

    sqlx::query("UPDATE rdap_results SET geofeed_entries_hash = $2 WHERE address = $1")
        .bind(addr)
        .bind(new_hash.as_slice())
        .execute(&mut **tx)
        .await?;

    Ok(ReplaceOutcome::Replaced { rows, change })
}

/// Find every entry whose network equals or contains `query` (`prefix >>= $1`):
/// a bare address equal to the line, an address inside the line's network, or a
/// CIDR contained within it. Backed by the GiST `inet_ops` index on `prefix`.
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

/// A contained geofeed entry with its full provenance, for the Geofeeds app's
/// result table.
///
/// Unlike [`ContainedEntryRow`] (the distinct-prefix listing), this keeps the
/// per-row `repaired` flag, the row's `created_at`, and the `registry` of the
/// RDAP result the entry hangs off — the fields a reader needs to judge and
/// trace a feed line.
#[derive(Debug, Clone)]
pub struct ContainedDetailRow {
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
    /// Source line number.
    pub line_number: i64,
    /// Whether the line was accepted only after a recoverable-error repair.
    pub repaired: bool,
    /// When the row was written.
    pub created_at: DateTime<Utc>,
    /// The `rdap_results.address` this entry maps back to.
    pub rdap_result_address: IpAddr,
    /// The RIR of that RDAP result.
    pub registry: Registry,
    /// The geofeed URL that advertised this line, if the RDAP result recorded one.
    pub geofeed_href: Option<String>,
}

/// Private decode row: the two `inet` columns arrive as `IpNet`;
/// `rdap_result_address` is narrowed to `IpAddr` in [`ContainedDetailRow`].
#[derive(Debug, FromRow)]
struct DetailRow {
    prefix: IpNet,
    alpha2code: Option<String>,
    region: Option<String>,
    city: Option<String>,
    postal_code: Option<String>,
    line_number: i64,
    repaired: bool,
    created_at: DateTime<Utc>,
    rdap_result_address: IpNet,
    registry: Registry,
    geofeed_href: Option<String>,
}

impl DetailRow {
    fn into_row(self) -> ContainedDetailRow {
        ContainedDetailRow {
            prefix: self.prefix,
            alpha2code: self.alpha2code,
            region: self.region,
            city: self.city,
            postal_code: self.postal_code,
            line_number: self.line_number,
            repaired: self.repaired,
            created_at: self.created_at,
            rdap_result_address: self.rdap_result_address.network(),
            registry: self.registry,
            geofeed_href: self.geofeed_href,
        }
    }
}

/// Every `contained` entry whose `prefix` equals or contains `query`
/// (`prefix >>= $1`), ordered by prefix then id, capped at `limit`.
///
/// This is the Geofeeds app's primary read: feed lines that (a) were contained
/// within their advertising RDAP network (not overclaiming) and (b) whose
/// prefix covers the entered address or block — so every displayed prefix
/// actually contains what was queried.
///
/// The containment test is a GiST `inet_ops` seek on the `geofeed_entries_prefix_idx`
/// index over `prefix`. `inet` containment never crosses address families, so a
/// v4 query can never match a v6 prefix and vice versa.
pub async fn find_contained_covering(
    db: &Db,
    query: IpNet,
    limit: i64,
) -> Result<Vec<ContainedDetailRow>> {
    let rows = sqlx::query_as::<_, DetailRow>(
        "SELECT e.prefix, e.alpha2code, e.region, e.city, e.postal_code, e.line_number,
                e.repaired, e.created_at, e.rdap_result_address, r.registry, r.geofeed_href
         FROM geofeed_entries e
         JOIN rdap_results r ON r.address = e.rdap_result_address
         WHERE e.claim = 'contained'
           AND e.prefix >>= $1
         ORDER BY e.prefix, e.id
         LIMIT $2",
    )
    .bind(query)
    .bind(limit)
    .fetch_all(db.pool())
    .await?;
    Ok(rows.into_iter().map(DetailRow::into_row).collect())
}

/// Count the entries currently stored for `rdap_address`.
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
