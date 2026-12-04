//! Integration tests for the Public Suffix List store (scope resolution,
//! wildcard/exception semantics, IDN round-trip, atomic replace), against a real
//! Postgres via `db::testutil`. Run with `cargo test -p db --features testutil`.

use db::psl::{self, NewPslEntry, PslEntryKind};
use db::testutil::fresh_db;

/// Persist a set of raw PSL lines (each parsed via `from_entry`) as the whole
/// table contents, returning the test context and the inserted row count.
///
/// `from_entry` defaults `has_rdap` to `false`; these tests exercise scope
/// resolution, not RDAP coverage, so the flag is left at its default except in
/// the dedicated coverage test.
async fn load(lines: &[&str]) -> (db::testutil::TestDb, u64) {
    let ctx = fresh_db().await;
    let entries: Vec<NewPslEntry> = lines
        .iter()
        .filter_map(|l| NewPslEntry::from_entry(l))
        .collect();
    let n = psl::replace_all(&ctx.db, &entries, "TEST_VERSION", "TEST_COMMIT")
        .await
        .expect("replace_all");
    (ctx, n)
}

#[tokio::test]
async fn resolves_a_multi_label_public_suffix() {
    // GIVEN `co.uk` stored as a normal suffix
    let (ctx, n) = load(&["co.uk"]).await;
    assert_eq!(n, 1);
    // WHEN resolving a domain beneath it
    let scope = psl::resolve(&ctx.db, "example.co.uk")
        .await
        .expect("resolve")
        .expect("in scope");
    // THEN the eTLD is co.uk and the registrable domain is example.co.uk
    assert_eq!(scope.public_suffix, "co.uk");
    assert_eq!(scope.registrable_domain.as_deref(), Some("example.co.uk"));
    assert_eq!(scope.kind, PslEntryKind::Normal);
}

#[tokio::test]
async fn resolves_a_single_label_tld() {
    // GIVEN `com` stored
    let (ctx, _) = load(&["com"]).await;
    // WHEN resolving `foo.com`
    let scope = psl::resolve(&ctx.db, "foo.com")
        .await
        .expect("resolve")
        .expect("in scope");
    // THEN the eTLD is com and the registrable domain is foo.com
    assert_eq!(scope.public_suffix, "com");
    assert_eq!(scope.registrable_domain.as_deref(), Some("foo.com"));
}

#[tokio::test]
async fn resolves_a_wildcard_suffix() {
    // GIVEN `*.ck` stored as a wildcard
    let (ctx, _) = load(&["*.ck"]).await;
    // WHEN resolving `b.a.ck`
    let scope = psl::resolve(&ctx.db, "b.a.ck")
        .await
        .expect("resolve")
        .expect("in scope");
    // THEN the eTLD is base + one label (a.ck), registrable b.a.ck
    assert_eq!(scope.public_suffix, "a.ck");
    assert_eq!(scope.registrable_domain.as_deref(), Some("b.a.ck"));
    assert_eq!(scope.kind, PslEntryKind::Wildcard);
}

#[tokio::test]
async fn exception_overrides_the_wildcard() {
    // GIVEN `*.ck` and its exception `!www.ck`
    let (ctx, _) = load(&["*.ck", "!www.ck"]).await;
    // WHEN resolving the exception name `www.ck`
    let scope = psl::resolve(&ctx.db, "www.ck")
        .await
        .expect("resolve")
        .expect("in scope");
    // THEN the exception wins: eTLD ck, registrable www.ck
    assert_eq!(scope.public_suffix, "ck");
    assert_eq!(scope.registrable_domain.as_deref(), Some("www.ck"));
    assert_eq!(scope.matched_entry, "!www.ck");
    assert_eq!(scope.kind, PslEntryKind::Exception);
}

#[tokio::test]
async fn unicode_domain_matches_a_punycoded_suffix() {
    // GIVEN a Unicode suffix stored as an A-label
    let (ctx, _) = load(&["com.рф"]).await;
    // WHEN resolving a Unicode domain and its punycode spelling
    let unicode = psl::resolve(&ctx.db, "a.com.рф")
        .await
        .expect("resolve")
        .expect("unicode in scope");
    let puny = psl::resolve(&ctx.db, "a.com.xn--p1ai")
        .await
        .expect("resolve")
        .expect("punycode in scope");
    // THEN both normalise to the same eTLD and registrable domain
    assert_eq!(unicode.public_suffix, "com.xn--p1ai");
    assert_eq!(
        unicode.registrable_domain.as_deref(),
        Some("a.com.xn--p1ai")
    );
    assert_eq!(puny.public_suffix, unicode.public_suffix);
    assert_eq!(puny.registrable_domain, unicode.registrable_domain);
}

#[tokio::test]
async fn unknown_tld_is_out_of_scope() {
    // GIVEN only `com` stored
    let (ctx, _) = load(&["com"]).await;
    // WHEN resolving a domain under an unknown TLD
    let scope = psl::resolve(&ctx.db, "example.unknown")
        .await
        .expect("resolve");
    // THEN nothing matches
    assert!(scope.is_none());
    assert!(!psl::is_in_scope(&ctx.db, "example.unknown").await.unwrap());
}

#[tokio::test]
async fn is_in_scope_reports_true_for_a_match() {
    // GIVEN `co.uk` stored
    let (ctx, _) = load(&["co.uk"]).await;
    // WHEN checking a domain within scope
    // THEN is_in_scope is true
    assert!(psl::is_in_scope(&ctx.db, "shop.co.uk").await.unwrap());
}

#[tokio::test]
async fn replace_all_clears_previous_rows() {
    // GIVEN a table seeded with two entries
    let ctx = fresh_db().await;
    let first: Vec<NewPslEntry> = ["co.uk", "com"]
        .iter()
        .filter_map(|l| NewPslEntry::from_entry(l))
        .collect();
    psl::replace_all(&ctx.db, &first, "V1", "C1")
        .await
        .expect("first replace");
    assert_eq!(psl::count(&ctx.db).await.unwrap(), 2);
    // WHEN the table is replaced with a single entry
    let second: Vec<NewPslEntry> = ["org"]
        .iter()
        .filter_map(|l| NewPslEntry::from_entry(l))
        .collect();
    let n = psl::replace_all(&ctx.db, &second, "V2", "C2")
        .await
        .expect("second replace");
    // THEN only the new entry remains
    assert_eq!(n, 1);
    assert_eq!(psl::count(&ctx.db).await.unwrap(), 1);
    assert!(!psl::is_in_scope(&ctx.db, "example.co.uk").await.unwrap());
    assert!(psl::is_in_scope(&ctx.db, "example.org").await.unwrap());
}

#[tokio::test]
async fn empty_replace_clears_the_table() {
    // GIVEN a seeded table
    let ctx = fresh_db().await;
    let entries: Vec<NewPslEntry> = ["com"]
        .iter()
        .filter_map(|l| NewPslEntry::from_entry(l))
        .collect();
    psl::replace_all(&ctx.db, &entries, "V1", "C1")
        .await
        .expect("seed");
    // WHEN replaced with an empty set
    let n = psl::replace_all(&ctx.db, &[], "V2", "C2")
        .await
        .expect("empty replace");
    // THEN the table is empty and nothing resolves
    assert_eq!(n, 0);
    assert_eq!(psl::count(&ctx.db).await.unwrap(), 0);
    assert!(
        psl::resolve(&ctx.db, "example.com")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn malformed_duplicate_reversed_aborts_the_replace() {
    // GIVEN two lines that normalise to the same reversed match key
    // (a normal `co.uk` and an exception `!co.uk` both reverse to `uk.co`)
    let ctx = fresh_db().await;
    let entries = vec![
        NewPslEntry::from_entry("co.uk").expect("normal parses"),
        NewPslEntry::from_entry("!co.uk").expect("exception parses"),
    ];
    // WHEN the replace runs
    let result = psl::replace_all(&ctx.db, &entries, "V", "C").await;
    // THEN the UNIQUE constraint rejects it and the transaction rolls back
    assert!(result.is_err(), "expected a unique-violation rollback");
    assert_eq!(psl::count(&ctx.db).await.unwrap(), 0);
}

#[tokio::test]
async fn has_rdap_flag_persists_and_distinguishes_coverage() {
    // GIVEN one RDAP-covered entry and one non-RDAP entry
    let ctx = fresh_db().await;
    let mut covered = NewPslEntry::from_entry("com").expect("parses");
    covered.has_rdap = true;
    let mut absent = NewPslEntry::from_entry("de").expect("parses");
    absent.has_rdap = false;
    // WHEN both are persisted
    let n = psl::replace_all(&ctx.db, &[covered, absent], "V", "C")
        .await
        .expect("replace_all");
    // THEN both rows are written
    assert_eq!(n, 2);
    // AND the flag round-trips: exactly one row is RDAP-covered, and it is `com`
    let covered_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM psl_entries WHERE has_rdap")
        .fetch_one(ctx.db.pool())
        .await
        .expect("count covered");
    let absent_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM psl_entries WHERE NOT has_rdap")
            .fetch_one(ctx.db.pool())
            .await
            .expect("count absent");
    assert_eq!(covered_count, 1, "one RDAP-covered row expected");
    assert_eq!(absent_count, 1, "one non-RDAP row expected");

    let covered_tld: String = sqlx::query_scalar("SELECT tld FROM psl_entries WHERE has_rdap")
        .fetch_one(ctx.db.pool())
        .await
        .expect("covered tld");
    assert_eq!(covered_tld, "com");
}
