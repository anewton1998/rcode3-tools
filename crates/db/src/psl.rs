//! Public Suffix List (ICANN) store + scope resolution (the `psl_entries` table).
//!
//! Each ICANN line of the Public Suffix List is persisted as a row (see the
//! `20261129000000_create_psl_entries.sql` migration for the schema rationale).
//! The list is a set of *public suffixes* — the registry-controlled tail of a
//! domain name (`com`, `co.uk`, the wildcard `*.ck`, the exception `!www.ck`).
//!
//! The headline capability is [`resolve`]: given a domain name, decide whether it
//! is **within the scope of a public suffix** and, if so, return the public
//! suffix (eTLD), the registrable domain (eTLD+1) and the entry that matched.
//!
//! ## Why reversed labels
//!
//! "Is entry X a suffix of domain D" cannot use a b-tree, but "is X a *prefix* of
//! D" can. Every entry is stored with its labels reversed (`co.uk` -> `uk.co`).
//! For a domain `a.b.co.uk` (reversed `uk.co.b.a`) the candidate public suffixes
//! are the dot-prefixes of the reversed string (`uk`, `uk.co`, `uk.co.b`,
//! `uk.co.b.a`); a single `WHERE reversed = ANY($1)` equality lookup against the
//! UNIQUE index on `reversed` returns every matching entry in one round-trip.
//!
//! ## Normalisation
//!
//! Both the stored `suffix`/`reversed` and the query domain are normalised to
//! punycode A-labels via [`idna`], so a Unicode entry (`com.рф`) and its
//! `xn--` spelling collapse to one canonical form and match. [`NewPslEntry`]
//! owns the normalisation on the write side and [`resolve`] mirrors it on the read
//! side, guaranteeing the two sides agree.
//!
//! ## RDAP coverage
//!
//! Each row carries a `has_rdap` flag recording whether its TLD was covered by
//! the IANA RDAP bootstrap at extraction time (the `db` crate only persists it;
//! the `psl-extract` binary computes it). [`resolve`] and [`is_in_scope`] take
//! an [`RdapScope`] so the caller chooses whether RDAP-covered TLDs, non-RDAP
//! TLDs, or both participate in matching. Because the flag is TLD-level, a
//! scope filter removes whole TLDs consistently and never splits a wildcard from
//! its exception, so the match algorithm is unaffected.

use std::collections::HashMap;

use sqlx::{FromRow, Type};
use strum::{Display, EnumString};

use crate::error::Result;
use crate::pool::Db;

/// How a PSL line participates in matching (the `psl_entries.kind` enum).
///
/// Mirrors the `psl_entry_kind` Postgres enum (`#[sqlx(rename_all =
/// "lowercase")]`); `strum` adds the lowercase string conversions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Type, Display, EnumString)]
#[sqlx(type_name = "psl_entry_kind", rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum PslEntryKind {
    /// A plain suffix (`com`, `co.uk`).
    Normal,
    /// A `*.base` line: any single label under `base` is a suffix.
    Wildcard,
    /// A `!name` line: `name` is NOT a suffix (overrides a wildcard).
    Exception,
}

/// A parsed PSL line ready to persist.
///
/// Construct with [`NewPslEntry::from_entry`], which classifies the line, strips
/// the `*.` / `!` markers, normalises to A-labels and computes the reversed match
/// key — so the write side and [`resolve`] use identical normalisation.
#[derive(Debug, Clone)]
pub struct NewPslEntry {
    /// The verbatim PSL line (`com`, `co.uk`, `*.ck`, `!www.ck`).
    pub entry: String,
    /// How the line matches — see [`PslEntryKind`].
    pub kind: PslEntryKind,
    /// The matchable suffix with markers stripped, normalised to A-labels
    /// (`*.ck` -> `ck`, `!www.ck` -> `www.ck`).
    pub suffix: String,
    /// The A-label suffix with its labels reversed (`co.uk` -> `uk.co`).
    pub reversed: String,
    /// Number of dot-separated labels in [`suffix`](Self::suffix).
    pub nlabels: i32,
    /// The top-level A-label of the suffix (provenance / filtering).
    pub tld: String,
    /// Whether the entry's TLD is covered by the IANA RDAP bootstrap at
    /// extraction time. The caller (the `psl-extract` binary) computes this by
    /// checking the entry's normalised [`tld`](Self::tld) against the bootstrap
    /// set; the `db` crate only persists it and stays RDAP-agnostic. Defaults to
    /// `false` from [`from_entry`](Self::from_entry).
    pub has_rdap: bool,
}

impl NewPslEntry {
    /// Parse one raw PSL entry line into a persistable row.
    ///
    /// Returns `None` for a blank line or one whose suffix is not a valid IDNA
    /// domain (e.g. an empty label), so a caller can `filter_map` a whole list.
    /// The `*.` / `!` markers are stripped before normalisation, and any residual
    /// `*` (e.g. a malformed `*bar.foo`) is rejected — `idna` itself does not
    /// reject `*`, so the guard keeps marker debris out of the match key.
    pub fn from_entry(line: &str) -> Option<Self> {
        let line = line.trim();
        if line.is_empty() {
            return None;
        }
        let (kind, suffix) = if let Some(rest) = line.strip_prefix('!') {
            (PslEntryKind::Exception, rest)
        } else if let Some(rest) = line.strip_prefix("*.") {
            (PslEntryKind::Wildcard, rest)
        } else {
            (PslEntryKind::Normal, line)
        };
        let ascii = normalize_ascii(suffix)?;
        // Only the leftmost `*.` wildcard marker is legal, and it was already
        // stripped; a surviving `*` means a malformed line.
        if ascii.contains('*') {
            return None;
        }
        let labels = ascii.split('.').collect::<Vec<_>>();
        if labels.iter().any(|l| l.is_empty()) {
            return None;
        }
        // Derive every borrowed field before moving `ascii` into the struct.
        let reversed = labels.iter().rev().copied().collect::<Vec<_>>().join(".");
        let nlabels = labels.len() as i32;
        let tld = labels.last()?.to_string();
        Some(Self {
            entry: line.to_string(),
            kind,
            suffix: ascii,
            reversed,
            nlabels,
            tld,
            has_rdap: false,
        })
    }
}

/// The outcome of resolving a domain against the stored public suffixes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PslScope {
    /// The public suffix (eTLD) in original label order (`co.uk`, `a.ck`).
    pub public_suffix: String,
    /// The registrable domain (eTLD+1) in original order, or `None` when the
    /// domain *is* the public suffix (no registrable label beneath it).
    pub registrable_domain: Option<String>,
    /// The verbatim PSL entry that produced the match (`co.uk`, `*.ck`, …).
    pub matched_entry: String,
    /// The kind of the matched entry.
    pub kind: PslEntryKind,
}

/// Which TLDs a resolution considers, by RDAP coverage.
///
/// The coverage flag is **TLD-level**: every stored row under a given TLD
/// carries the same `has_rdap` value. Filtering by scope therefore removes
/// whole TLDs consistently — a wildcard base (`*.ck`) and its exception
/// (`!www.ck`) share TLD `ck` and the same flag, so they are kept or dropped
/// together and the longest-match / exception-override semantics stay intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdapScope {
    /// Every stored suffix, regardless of RDAP coverage.
    All,
    /// Only suffixes whose TLD is RDAP-covered (`has_rdap = true`).
    RdapOnly,
    /// Only suffixes whose TLD is non-RDAP (`has_rdap = false`).
    NonRdapOnly,
}

impl RdapScope {
    /// The SQL predicate appended to the candidate lookup for this scope.
    ///
    /// `All` adds nothing; the others constrain on the `has_rdap` column. The
    /// predicate is combined with the indexed `reversed = ANY($1)` match, so the
    /// UNIQUE index on `reversed` still drives the lookup.
    fn sql_predicate(self) -> &'static str {
        match self {
            RdapScope::All => "",
            RdapScope::RdapOnly => " AND has_rdap",
            RdapScope::NonRdapOnly => " AND NOT has_rdap",
        }
    }
}

/// Private decode row for the scope query: only the columns the resolver reads.
#[derive(Debug, FromRow)]
struct MatchRow {
    entry: String,
    kind: PslEntryKind,
    reversed: String,
}

/// Replace the entire `psl_entries` table with `entries` in one transaction.
///
/// A `DELETE` of every existing row followed by a bulk `INSERT` (one `UNNEST`
/// statement), so the table always reflects exactly the supplied list — the PSL
/// is a snapshot, not an append-only log. `list_version` / `list_commit` carry
/// the source provenance onto every row, and each row's `has_rdap` flag records
/// whether its TLD was RDAP-covered at extraction time (computed by the
/// caller). An empty slice clears the table.
///
/// Returns the number of rows inserted.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure
/// (e.g. a duplicate `reversed` key from a malformed list, which aborts the
/// whole replace rather than storing an ambiguous suffix).
pub async fn replace_all(
    db: &Db,
    entries: &[NewPslEntry],
    list_version: &str,
    list_commit: &str,
) -> Result<u64> {
    let mut tx = db.pool().begin().await?;
    sqlx::query("DELETE FROM psl_entries")
        .execute(&mut *tx)
        .await?;

    if entries.is_empty() {
        tx.commit().await?;
        return Ok(0);
    }

    let entry: Vec<String> = entries.iter().map(|e| e.entry.clone()).collect();
    let kind: Vec<PslEntryKind> = entries.iter().map(|e| e.kind).collect();
    let suffix: Vec<String> = entries.iter().map(|e| e.suffix.clone()).collect();
    let reversed: Vec<String> = entries.iter().map(|e| e.reversed.clone()).collect();
    let nlabels: Vec<i32> = entries.iter().map(|e| e.nlabels).collect();
    let tld: Vec<String> = entries.iter().map(|e| e.tld.clone()).collect();
    let has_rdap: Vec<bool> = entries.iter().map(|e| e.has_rdap).collect();

    let res = sqlx::query(
        "INSERT INTO psl_entries
             (entry, kind, suffix, reversed, nlabels, tld, has_rdap, list_version, list_commit)
         SELECT v.entry, v.kind, v.suffix, v.reversed, v.nlabels, v.tld, v.has_rdap, $1, $2
         FROM UNNEST($3::text[], $4::psl_entry_kind[], $5::text[], $6::text[],
                    $7::integer[], $8::text[], $9::boolean[])
             AS v(entry, kind, suffix, reversed, nlabels, tld, has_rdap)",
    )
    .bind(list_version)
    .bind(list_commit)
    .bind(&entry)
    .bind(&kind)
    .bind(&suffix)
    .bind(&reversed)
    .bind(&nlabels)
    .bind(&tld)
    .bind(&has_rdap)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(res.rows_affected())
}

/// Resolve `domain` against the stored public suffixes.
///
/// Returns [`Some(PslScope)`] when the domain is within the scope of a public
/// suffix (the eTLD, the registrable eTLD+1 if any, and the matched entry), or
/// `None` when no stored suffix matches (an unknown TLD) or the domain cannot be
/// normalised. Wildcard (`*.ck`) and exception (`!www.ck`) semantics are honoured
/// per the PSL algorithm: the longest match wins, and an exception overrides the
/// wildcard it sits under.
///
/// `scope` selects which TLDs participate by RDAP coverage: [`RdapScope::All`]
/// considers every suffix, [`RdapScope::RdapOnly`] only RDAP-covered TLDs, and
/// [`RdapScope::NonRdapOnly`] only non-RDAP TLDs. A domain under a TLD excluded
/// by `scope` resolves to `None`. Because coverage is TLD-level, filtering never
/// splits a wildcard from its exception, so match semantics are preserved.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn resolve(db: &Db, domain: &str, scope: RdapScope) -> Result<Option<PslScope>> {
    let Some(ascii) = normalize_ascii(domain) else {
        return Ok(None);
    };
    let Some(rev) = reversed_labels(&ascii) else {
        return Ok(None);
    };
    let candidates = dot_prefixes(&rev);

    let sql = format!(
        "SELECT entry, kind, reversed
         FROM psl_entries
         WHERE reversed = ANY($1){}",
        scope.sql_predicate()
    );
    // The appended predicate is a compile-time constant chosen by `scope` (no
    // user input reaches the SQL string), so the dynamic-SQL audit is satisfied.
    let rows = sqlx::query_as::<_, MatchRow>(sqlx::AssertSqlSafe(sql))
        .bind(&candidates)
        .fetch_all(db.pool())
        .await?;

    let by_reversed: HashMap<&str, &MatchRow> =
        rows.iter().map(|r| (r.reversed.as_str(), r)).collect();

    Ok(resolve_matches(&rev, &candidates, &by_reversed))
}

/// Whether `domain` is within the scope of any stored public suffix.
///
/// A thin wrapper over [`resolve`]; `true` whenever a public suffix matches
/// under the given RDAP `scope` (see [`RdapScope`]).
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn is_in_scope(db: &Db, domain: &str, scope: RdapScope) -> Result<bool> {
    Ok(resolve(db, domain, scope).await?.is_some())
}

/// Count the rows currently stored.
///
/// # Errors
///
/// Returns [`DbError::Sql`](crate::error::DbError::Sql) on a database failure.
pub async fn count(db: &Db) -> Result<i64> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM psl_entries")
        .fetch_one(db.pool())
        .await?;
    Ok(n)
}

/// Normalise a domain / suffix to lowercase punycode A-labels.
///
/// Trims surrounding whitespace and a single trailing dot, then runs
/// `idna::domain_to_ascii`. Returns `None` for an empty result or a value that
/// fails IDNA validation (the caller treats that as "not matchable").
fn normalize_ascii(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return None;
    }
    idna::domain_to_ascii(trimmed).ok()
}

/// Split a normalised domain into its labels in **reversed** order.
///
/// Returns `None` if any label is empty (a malformed name like `a..b`).
fn reversed_labels(ascii: &str) -> Option<Vec<&str>> {
    let labels = ascii.split('.').collect::<Vec<_>>();
    if labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    Some(labels.into_iter().rev().collect())
}

/// The dot-prefixed reversed candidates for a reversed label slice.
///
/// For `rev = [uk, co, b, a]` this yields `["uk", "uk.co", "uk.co.b",
/// "uk.co.b.a"]` — i.e. `c[i]` is the first `i` reversed labels joined by `.`.
fn dot_prefixes(rev: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(rev.len());
    let mut acc = String::new();
    for (idx, label) in rev.iter().enumerate() {
        if idx > 0 {
            acc.push('.');
        }
        acc.push_str(label);
        out.push(acc.clone());
    }
    out
}

/// The original-order suffix of the last `k` labels of a reversed label slice.
///
/// `rev` is reversed-order labels, so the last `k` original labels are
/// `rev[..k]` read back-to-front.
fn original_order(rev: &[&str], k: usize) -> String {
    rev[..k].iter().rev().copied().collect::<Vec<_>>().join(".")
}

/// Pure PSL resolution over the candidate list and the matched rows.
///
/// `rev` holds the query domain's reversed labels, `candidates[i-1]` is `c[i]`
/// (the first `i` reversed labels joined), and `by_reversed` maps a reversed
/// suffix to its stored row. Iterating `i` from longest to shortest returns the
/// longest-matching rule:
/// - exception at `c[i]` (needs `i >= 2`) -> eTLD = `c[i-1]` (the exception
///   minus its leftmost label), registrable = the exception name itself;
/// - normal at `c[i]` -> eTLD = `c[i]`;
/// - wildcard at `c[i-1]` (needs `i >= 2`) -> eTLD = `c[i]` (base + one label).
///
/// Returns `None` when no rule matches.
fn resolve_matches(
    rev: &[&str],
    candidates: &[String],
    by_reversed: &HashMap<&str, &MatchRow>,
) -> Option<PslScope> {
    let n = rev.len();
    for i in (1..=n).rev() {
        let cand = candidates[i - 1].as_str();

        // Exception overrides the wildcard it sits under: eTLD drops the
        // exception's leftmost label.
        if i >= 2
            && let Some(row) = by_reversed.get(cand)
            && row.kind == PslEntryKind::Exception
        {
            return Some(PslScope {
                public_suffix: original_order(rev, i - 1),
                registrable_domain: Some(original_order(rev, i)),
                matched_entry: row.entry.clone(),
                kind: PslEntryKind::Exception,
            });
        }

        // Plain suffix match.
        if let Some(row) = by_reversed.get(cand)
            && row.kind == PslEntryKind::Normal
        {
            return Some(PslScope {
                public_suffix: original_order(rev, i),
                registrable_domain: registrable(rev, i),
                matched_entry: row.entry.clone(),
                kind: PslEntryKind::Normal,
            });
        }

        // Wildcard: a `*.base` row whose base is the candidate one level shorter
        // makes `base + one label` the public suffix.
        if i >= 2 {
            let base = candidates[i - 2].as_str();
            if let Some(row) = by_reversed.get(base)
                && row.kind == PslEntryKind::Wildcard
            {
                return Some(PslScope {
                    public_suffix: original_order(rev, i),
                    registrable_domain: registrable(rev, i),
                    matched_entry: row.entry.clone(),
                    kind: PslEntryKind::Wildcard,
                });
            }
        }
    }
    None
}

/// The registrable domain (eTLD+1) for an eTLD of `etld_labels` labels, or
/// `None` when the domain has no label beneath the eTLD.
fn registrable(rev: &[&str], etld_labels: usize) -> Option<String> {
    if rev.len() > etld_labels {
        Some(original_order(rev, etld_labels + 1))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(reversed: &str, kind: PslEntryKind, entry: &str) -> MatchRow {
        MatchRow {
            entry: entry.to_string(),
            kind,
            reversed: reversed.to_string(),
        }
    }

    /// Build the candidate list + match map for a normalised domain, then resolve.
    fn resolve_synthetic(domain: &str, rows: &[MatchRow]) -> Option<PslScope> {
        let rev = reversed_labels(domain).expect("domain splits");
        let candidates = dot_prefixes(&rev);
        let map: HashMap<&str, &MatchRow> = rows.iter().map(|r| (r.reversed.as_str(), r)).collect();
        resolve_matches(&rev, &candidates, &map)
    }

    #[test]
    fn from_entry_classifies_and_reverses() {
        // GIVEN each kind of PSL line
        let normal = NewPslEntry::from_entry("co.uk").expect("normal parses");
        let wildcard = NewPslEntry::from_entry("*.ck").expect("wildcard parses");
        let exception = NewPslEntry::from_entry("!www.ck").expect("exception parses");
        // THEN kind, suffix, reversed and tld are all derived correctly
        assert_eq!(normal.kind, PslEntryKind::Normal);
        assert_eq!(normal.suffix, "co.uk");
        assert_eq!(normal.reversed, "uk.co");
        assert_eq!(normal.nlabels, 2);
        assert_eq!(normal.tld, "uk");

        assert_eq!(wildcard.kind, PslEntryKind::Wildcard);
        assert_eq!(wildcard.suffix, "ck");
        assert_eq!(wildcard.reversed, "ck");
        assert_eq!(wildcard.nlabels, 1);

        assert_eq!(exception.kind, PslEntryKind::Exception);
        assert_eq!(exception.suffix, "www.ck");
        assert_eq!(exception.reversed, "ck.www");
        assert_eq!(exception.nlabels, 2);
    }

    #[test]
    fn from_entry_normalises_unicode_to_alabel() {
        // GIVEN a Unicode suffix
        let entry = NewPslEntry::from_entry("com.рф").expect("unicode parses");
        // THEN it is stored as a punycode A-label
        assert_eq!(entry.suffix, "com.xn--p1ai");
        assert_eq!(entry.reversed, "xn--p1ai.com");
        assert_eq!(entry.tld, "xn--p1ai");
    }

    #[test]
    fn from_entry_rejects_blank_and_invalid() {
        // GIVEN a blank line and one with an empty label
        // THEN both are rejected
        assert!(NewPslEntry::from_entry("   ").is_none());
        assert!(NewPslEntry::from_entry("a..b").is_none());
    }

    #[test]
    fn dot_prefixes_lists_reversed_prefixes() {
        // GIVEN reversed labels [uk, co, b, a]
        let rev = ["uk", "co", "b", "a"];
        // WHEN the dot-prefixes are built
        let cands = dot_prefixes(&rev);
        // THEN each is the first i labels joined
        assert_eq!(cands, vec!["uk", "uk.co", "uk.co.b", "uk.co.b.a"]);
    }

    #[test]
    fn original_order_reads_reversed_slice_back() {
        // GIVEN reversed labels [uk, co, b, a]
        let rev = ["uk", "co", "b", "a"];
        // THEN the last k original labels are the reversed slice read back
        assert_eq!(original_order(&rev, 1), "uk");
        assert_eq!(original_order(&rev, 2), "co.uk");
        assert_eq!(original_order(&rev, 3), "b.co.uk");
    }

    #[test]
    fn resolves_a_multi_label_normal_suffix() {
        // GIVEN `co.uk` stored as a normal entry
        let rows = vec![row("uk.co", PslEntryKind::Normal, "co.uk")];
        // WHEN resolving `a.b.co.uk`
        let scope = resolve_synthetic("a.b.co.uk", &rows).expect("in scope");
        // THEN the eTLD is co.uk and the registrable domain is b.co.uk
        assert_eq!(scope.public_suffix, "co.uk");
        assert_eq!(scope.registrable_domain.as_deref(), Some("b.co.uk"));
        assert_eq!(scope.matched_entry, "co.uk");
        assert_eq!(scope.kind, PslEntryKind::Normal);
    }

    #[test]
    fn resolves_a_single_label_tld() {
        // GIVEN `com` stored as a normal entry
        let rows = vec![row("com", PslEntryKind::Normal, "com")];
        // WHEN resolving `example.com`
        let scope = resolve_synthetic("example.com", &rows).expect("in scope");
        // THEN the eTLD is com and the registrable domain is example.com
        assert_eq!(scope.public_suffix, "com");
        assert_eq!(scope.registrable_domain.as_deref(), Some("example.com"));
    }

    #[test]
    fn domain_equal_to_the_public_suffix_has_no_registrable_domain() {
        // GIVEN `com` stored
        let rows = vec![row("com", PslEntryKind::Normal, "com")];
        // WHEN resolving `com` itself
        let scope = resolve_synthetic("com", &rows).expect("in scope");
        // THEN there is no registrable label beneath the eTLD
        assert_eq!(scope.public_suffix, "com");
        assert_eq!(scope.registrable_domain, None);
    }

    #[test]
    fn resolves_a_wildcard_suffix() {
        // GIVEN `*.ck` stored as a wildcard (base `ck`)
        let rows = vec![row("ck", PslEntryKind::Wildcard, "*.ck")];
        // WHEN resolving `b.a.ck`
        let scope = resolve_synthetic("b.a.ck", &rows).expect("in scope");
        // THEN the eTLD is the base plus one label (a.ck), registrable b.a.ck
        assert_eq!(scope.public_suffix, "a.ck");
        assert_eq!(scope.registrable_domain.as_deref(), Some("b.a.ck"));
        assert_eq!(scope.kind, PslEntryKind::Wildcard);
    }

    #[test]
    fn wildcard_directly_under_base_has_no_registrable_domain() {
        // GIVEN `*.ck` stored
        let rows = vec![row("ck", PslEntryKind::Wildcard, "*.ck")];
        // WHEN resolving `a.ck` (the wildcard expansion itself)
        let scope = resolve_synthetic("a.ck", &rows).expect("in scope");
        // THEN the eTLD is a.ck with nothing registrable beneath it
        assert_eq!(scope.public_suffix, "a.ck");
        assert_eq!(scope.registrable_domain, None);
    }

    #[test]
    fn exception_overrides_the_wildcard() {
        // GIVEN `*.ck` and its exception `!www.ck`
        let rows = vec![
            row("ck", PslEntryKind::Wildcard, "*.ck"),
            row("ck.www", PslEntryKind::Exception, "!www.ck"),
        ];
        // WHEN resolving `www.ck`
        let scope = resolve_synthetic("www.ck", &rows).expect("in scope");
        // THEN the exception wins: eTLD is ck, registrable is www.ck
        assert_eq!(scope.public_suffix, "ck");
        assert_eq!(scope.registrable_domain.as_deref(), Some("www.ck"));
        assert_eq!(scope.matched_entry, "!www.ck");
        assert_eq!(scope.kind, PslEntryKind::Exception);
    }

    #[test]
    fn exception_does_not_affect_other_labels_under_the_wildcard() {
        // GIVEN `*.ck` and `!www.ck`
        let rows = vec![
            row("ck", PslEntryKind::Wildcard, "*.ck"),
            row("ck.www", PslEntryKind::Exception, "!www.ck"),
        ];
        // WHEN resolving `b.foo.ck` (not the exception name)
        let scope = resolve_synthetic("b.foo.ck", &rows).expect("in scope");
        // THEN the wildcard still applies normally
        assert_eq!(scope.public_suffix, "foo.ck");
        assert_eq!(scope.registrable_domain.as_deref(), Some("b.foo.ck"));
        assert_eq!(scope.kind, PslEntryKind::Wildcard);
    }

    #[test]
    fn longest_normal_match_wins() {
        // GIVEN both `uk` and `co.uk` stored as normal entries
        let rows = vec![
            row("uk", PslEntryKind::Normal, "uk"),
            row("uk.co", PslEntryKind::Normal, "co.uk"),
        ];
        // WHEN resolving `example.co.uk`
        let scope = resolve_synthetic("example.co.uk", &rows).expect("in scope");
        // THEN the longer suffix wins
        assert_eq!(scope.public_suffix, "co.uk");
        assert_eq!(scope.registrable_domain.as_deref(), Some("example.co.uk"));
    }

    #[test]
    fn exception_wins_at_depth() {
        // GIVEN `*.ck` and `!www.ck`, with extra labels above the exception name
        let rows = vec![
            row("ck", PslEntryKind::Wildcard, "*.ck"),
            row("ck.www", PslEntryKind::Exception, "!www.ck"),
        ];
        // WHEN resolving `a.www.ck`
        let scope = resolve_synthetic("a.www.ck", &rows).expect("in scope");
        // THEN the exception still wins: eTLD ck, registrable www.ck
        assert_eq!(scope.public_suffix, "ck");
        assert_eq!(scope.registrable_domain.as_deref(), Some("www.ck"));
        assert_eq!(scope.kind, PslEntryKind::Exception);
    }

    #[test]
    fn from_entry_rejects_residual_wildcard_star() {
        // GIVEN malformed lines that keep a `*` after marker stripping
        // THEN they are rejected (idna alone would let `*` through)
        assert!(NewPslEntry::from_entry("*bar.foo").is_none());
        assert!(NewPslEntry::from_entry("!*.ck").is_none());
    }

    #[test]
    fn normalize_strips_a_single_trailing_dot() {
        // GIVEN a domain with one trailing dot
        // THEN exactly one trailing dot is removed before normalisation
        assert_eq!(
            normalize_ascii("example.com.").as_deref(),
            Some("example.com")
        );
        // A second trailing dot survives normalisation (idna keeps it); the
        // empty-label guard lives downstream in `reversed_labels`/`from_entry`.
        assert_eq!(
            normalize_ascii("example.com..").as_deref(),
            Some("example.com.")
        );
        // AND the leftover empty label makes the name unmatchable.
        assert!(reversed_labels("example.com.").is_none());
    }

    #[test]
    fn unknown_tld_is_out_of_scope() {
        // GIVEN only `com` stored
        let rows = vec![row("com", PslEntryKind::Normal, "com")];
        // WHEN resolving a domain under an unknown TLD
        // THEN nothing matches
        assert!(resolve_synthetic("example.unknown", &rows).is_none());
    }

    #[test]
    fn reversed_labels_rejects_empty_label() {
        // GIVEN a name with an empty label
        // THEN it is not matchable
        assert!(reversed_labels("a..b").is_none());
    }
}
