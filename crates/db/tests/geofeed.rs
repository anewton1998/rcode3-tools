//! Integration tests for the per-line geofeed entry store (containment queries,
//! atomic replace, FK cascade), against a real Postgres via `db::testutil`.
//! Run with `cargo test -p db --features testutil`.

use std::net::IpAddr;

use db::geofeed::{self, EntryChangeKind, GeofeedClaim, NewGeofeedEntry, ReplaceOutcome};
use db::results::{self, Registry};
use db::testutil::{TestDb, fresh_db};
use ipnet::IpNet;

fn entry(prefix: &str, line: i64) -> NewGeofeedEntry {
    entry_with_claim(prefix, line, GeofeedClaim::Contained)
}

fn entry_with_claim(prefix: &str, line: i64, claim: GeofeedClaim) -> NewGeofeedEntry {
    NewGeofeedEntry {
        prefix: prefix.parse().expect("prefix parses"),
        claim,
        sig_claim: GeofeedClaim::NotApplicable,
        alpha2code: Some("US".into()),
        region: Some("US-CA".into()),
        city: None,
        postal_code: None,
        line_number: line,
        repaired: false,
    }
}

fn entry_with_claims(
    prefix: &str,
    line: i64,
    claim: GeofeedClaim,
    sig_claim: GeofeedClaim,
) -> NewGeofeedEntry {
    NewGeofeedEntry {
        prefix: prefix.parse().expect("prefix parses"),
        claim,
        sig_claim,
        alpha2code: Some("US".into()),
        region: Some("US-CA".into()),
        city: None,
        postal_code: None,
        line_number: line,
        repaired: false,
    }
}

/// A `contained` entry with an explicit country (`None` = the line declared
/// none). Region is left unset on purpose: it plays no part in the country reads,
/// and setting it would suggest it participates in matching.
fn entry_country(prefix: &str, line: i64, country: Option<&str>) -> NewGeofeedEntry {
    NewGeofeedEntry {
        prefix: prefix.parse().expect("prefix parses"),
        claim: GeofeedClaim::Contained,
        sig_claim: GeofeedClaim::NotApplicable,
        alpha2code: country.map(str::to_string),
        region: None,
        city: None,
        postal_code: None,
        line_number: line,
        repaired: false,
    }
}

/// The country codes of a country listing, for order/identity assertions.
fn codes(summaries: &[geofeed::CountrySummary]) -> Vec<String> {
    summaries.iter().map(|c| c.alpha2code.clone()).collect()
}

async fn seed_result_with_registry(ctx: &TestDb, addr: IpAddr, registry: Registry) {
    results::upsert_rdap_result(
        &ctx.db, addr, registry, None, None, "{}", None, None, None, None,
    )
    .await
    .expect("seed result");
}

async fn seed_result(ctx: &TestDb, addr: IpAddr) {
    seed_result_with_registry(ctx, addr, Registry::Arin).await;
}

async fn store_outcome(ctx: &TestDb, addr: IpAddr, entries: &[NewGeofeedEntry]) -> ReplaceOutcome {
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let outcome = geofeed::replace_entries(&mut tx, addr, entries)
        .await
        .expect("replace entries");
    tx.commit().await.expect("commit");
    outcome
}

async fn store(ctx: &TestDb, addr: IpAddr, entries: &[NewGeofeedEntry]) -> u64 {
    match store_outcome(ctx, addr, entries).await {
        ReplaceOutcome::Replaced { rows, .. } => rows,
        ReplaceOutcome::Unchanged => 0,
    }
}

/// A distinct, schema-valid alpha-2 code per index: `AA`, `AB`, … `AZ`, `BA`, …
/// Two ASCII uppercase letters, which is exactly what the `alpha2code` column's
/// `CHECK` admits. Used as a positional witness that survives the shape gate.
fn alpha2_for(i: i64) -> String {
    let hi = (b'A' + (i % 26) as u8) as char;
    let lo = (b'A' + ((i / 26) % 26) as u8) as char;
    format!("{hi}{lo}")
}

/// [`store`], but hands back the `Result` instead of unwinding, so a test can
/// assert that a write was *rejected*. The transaction rolls back on drop when
/// the replace fails, so a rejected write leaves nothing behind.
async fn try_store(ctx: &TestDb, addr: IpAddr, entries: &[NewGeofeedEntry]) -> db::Result<u64> {
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let outcome = geofeed::replace_entries(&mut tx, addr, entries).await?;
    tx.commit().await.expect("commit");
    Ok(match outcome {
        ReplaceOutcome::Replaced { rows, .. } => rows,
        ReplaceOutcome::Unchanged => 0,
    })
}

/// The `id`s of `addr`'s entry rows, ascending. A rewrite mints new ids; a
/// skipped rewrite leaves them untouched — the physical-row witness.
async fn entry_ids(ctx: &TestDb, addr: IpAddr) -> Vec<i64> {
    sqlx::query_scalar("SELECT id FROM geofeed_entries WHERE rdap_result_address = $1 ORDER BY id")
        .bind(IpNet::from(addr))
        .fetch_all(ctx.db.pool())
        .await
        .expect("entry ids")
}

#[tokio::test]
async fn finds_a_host_route_equal_to_the_query() {
    // GIVEN an entry whose prefix is a /32 host route
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("192.0.2.1/32", 1)]).await;
    // WHEN querying that exact address
    let hits = geofeed::find_containing(&ctx.db, IpNet::from(addr))
        .await
        .expect("find");
    // THEN the equal host route matches and maps back to the result
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rdap_result_address, addr);
}

#[tokio::test]
async fn finds_an_address_inside_a_network() {
    // GIVEN a /24 entry
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("192.0.2.0/24", 1)]).await;
    // WHEN querying an address inside the network
    let q: IpAddr = "192.0.2.137".parse().unwrap();
    let hits = geofeed::find_containing(&ctx.db, IpNet::from(q))
        .await
        .expect("find");
    // THEN it is contained
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].prefix, "192.0.2.0/24".parse::<IpNet>().unwrap());
}

#[tokio::test]
async fn finds_a_cidr_contained_within_the_row_network() {
    // GIVEN a /24 entry
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("192.0.2.0/24", 1)]).await;
    // WHEN querying a /25 subnet of it
    let q: IpNet = "192.0.2.0/25".parse().unwrap();
    let hits = geofeed::find_containing(&ctx.db, q).await.expect("find");
    // THEN the enclosing /24 row matches
    assert_eq!(hits.len(), 1);
}

#[tokio::test]
async fn does_not_match_outside_the_network() {
    // GIVEN a /24 entry
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("192.0.2.0/24", 1)]).await;
    // WHEN querying an unrelated address
    let q: IpAddr = "198.51.100.5".parse().unwrap();
    let hits = geofeed::find_containing(&ctx.db, IpNet::from(q))
        .await
        .expect("find");
    // THEN nothing matches
    assert!(hits.is_empty());
}

#[tokio::test]
async fn finds_ipv6_inside_a_network() {
    // GIVEN a v6 /32 entry
    let ctx = fresh_db().await;
    let addr: IpAddr = "2001:db8::1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("2001:db8::/32", 1)]).await;
    // WHEN querying an address inside it
    let q: IpAddr = "2001:db8::5".parse().unwrap();
    let hits = geofeed::find_containing(&ctx.db, IpNet::from(q))
        .await
        .expect("find");
    // THEN it matches
    assert_eq!(hits.len(), 1);
}

#[tokio::test]
async fn replace_entries_clears_previous_rows() {
    // GIVEN two entries for an address
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[entry("192.0.2.0/24", 1), entry("192.0.3.0/24", 2)],
    )
    .await;
    assert_eq!(geofeed::count_for_result(&ctx.db, addr).await.unwrap(), 2);
    // WHEN the set is replaced with a single entry
    let inserted = store(&ctx, addr, &[entry("198.51.100.0/24", 9)]).await;
    // THEN only the new entry remains
    assert_eq!(inserted, 1);
    assert_eq!(geofeed::count_for_result(&ctx.db, addr).await.unwrap(), 1);
}

#[tokio::test]
async fn empty_replace_clears_all_rows() {
    // GIVEN an address with entries
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("192.0.2.0/24", 1)]).await;
    // WHEN replaced with an empty set (feed became invalid)
    let inserted = store(&ctx, addr, &[]).await;
    // THEN all rows are cleared
    assert_eq!(inserted, 0);
    assert_eq!(geofeed::count_for_result(&ctx.db, addr).await.unwrap(), 0);
}

#[tokio::test]
async fn replace_entries_skips_when_set_unchanged() {
    // GIVEN a stored two-entry set
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    let entries = [entry("192.0.2.0/24", 1), entry("192.0.3.0/24", 2)];
    store(&ctx, addr, &entries).await;
    let before = entry_ids(&ctx, addr).await;
    assert_eq!(before.len(), 2);
    // WHEN the identical set is replaced again
    let outcome = store_outcome(&ctx, addr, &entries).await;
    // THEN the rewrite is skipped
    assert_eq!(outcome, ReplaceOutcome::Unchanged);
    // AND the rows are the same physical rows — no DELETE+INSERT happened
    assert_eq!(entry_ids(&ctx, addr).await, before);
}

#[tokio::test]
async fn replace_entries_rewrites_when_a_field_changes() {
    // GIVEN a stored set
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("192.0.2.0/24", 1)]).await;
    let before = entry_ids(&ctx, addr).await;
    // WHEN the same line comes back with a changed city
    let mut changed = entry("192.0.2.0/24", 1);
    changed.city = Some("Changed".into());
    let outcome = store_outcome(&ctx, addr, &[changed]).await;
    // THEN the set is rewritten
    assert!(matches!(
        outcome,
        ReplaceOutcome::Replaced {
            rows: 1,
            change: EntryChangeKind::Changed
        }
    ));
    // AND it is a different physical row
    assert_ne!(entry_ids(&ctx, addr).await, before);
}

#[tokio::test]
async fn replace_entries_rewrites_when_claim_axis_changes() {
    // GIVEN a stored set whose lines are `contained`
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[entry_with_claim("192.0.2.0/24", 1, GeofeedClaim::Contained)],
    )
    .await;
    // WHEN the same raw line arrives with a different claim (a different query
    // network would classify it so)
    let outcome = store_outcome(
        &ctx,
        addr,
        &[entry_with_claim(
            "192.0.2.0/24",
            1,
            GeofeedClaim::Overclaimed,
        )],
    )
    .await;
    // THEN the set is rewritten — the hash covers the derived set, not the
    // raw feed bytes
    assert!(matches!(
        outcome,
        ReplaceOutcome::Replaced {
            rows: 1,
            change: EntryChangeKind::Changed
        }
    ));
}

#[tokio::test]
async fn replace_entries_treats_case_folded_country_as_unchanged() {
    // GIVEN a set stored with a lowercase country code
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[entry_country("198.51.100.0/24", 1, Some("us"))],
    )
    .await;
    // WHEN the same line arrives with the canonical case
    let outcome = store_outcome(
        &ctx,
        addr,
        &[entry_country("198.51.100.0/24", 1, Some("US"))],
    )
    .await;
    // THEN the fold makes the derived set identical, so the rewrite is skipped
    assert_eq!(outcome, ReplaceOutcome::Unchanged);
}

#[tokio::test]
async fn empty_set_stores_its_hash_then_stays_unchanged() {
    // GIVEN a result whose entries were never replaced (hash NULL)
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    // WHEN an empty set is stored
    let first = store_outcome(&ctx, addr, &[]).await;
    // THEN it counts as a replace (zero rows) and records the empty-set hash
    assert!(matches!(
        first,
        ReplaceOutcome::Replaced {
            rows: 0,
            change: EntryChangeKind::FirstEmpty
        }
    ));
    // AND a second empty replace is skipped
    let second = store_outcome(&ctx, addr, &[]).await;
    assert_eq!(second, ReplaceOutcome::Unchanged);
}

#[tokio::test]
async fn empty_hash_to_nonempty_is_new() {
    // GIVEN a result whose stored hash is the empty-set hash
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store_outcome(&ctx, addr, &[]).await;
    // WHEN a non-empty set is stored over the empty-set hash
    let outcome = store_outcome(&ctx, addr, &[entry("192.0.2.0/24", 1)]).await;
    // THEN it is a first non-empty store, not a change
    assert!(matches!(
        outcome,
        ReplaceOutcome::Replaced {
            rows: 1,
            change: EntryChangeKind::New
        }
    ));
}

#[tokio::test]
async fn nonempty_to_empty_is_cleared() {
    // GIVEN a stored non-empty set
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("192.0.2.0/24", 1)]).await;
    // WHEN an empty set replaces it
    let outcome = store_outcome(&ctx, addr, &[]).await;
    // THEN the previous non-empty set is reported as cleared
    assert!(matches!(
        outcome,
        ReplaceOutcome::Replaced {
            rows: 0,
            change: EntryChangeKind::Cleared
        }
    ));
}

#[tokio::test]
async fn rewrite_records_the_new_hash() {
    // GIVEN a stored set A
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("192.0.2.0/24", 1)]).await;
    // WHEN a changed set B is stored
    let b = [entry("192.0.3.0/24", 2)];
    let first = store_outcome(&ctx, addr, &b).await;
    assert!(matches!(
        first,
        ReplaceOutcome::Replaced {
            rows: 1,
            change: EntryChangeKind::Changed
        }
    ));
    // AND storing B again
    let second = store_outcome(&ctx, addr, &b).await;
    // THEN the rewrite recorded B's hash, so the second B is skipped
    assert_eq!(second, ReplaceOutcome::Unchanged);
}

#[tokio::test]
async fn result_upsert_preserves_the_entries_hash() {
    // GIVEN a stored entry set (hash recorded on the result row)
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    let entries = [entry("192.0.2.0/24", 1)];
    store(&ctx, addr, &entries).await;
    // WHEN a fresh transaction upserts the result row and then replaces the
    // same entries — the exact shape of the dequeue store path
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    results::upsert_rdap_result_tx(
        &mut tx,
        addr,
        Registry::Arin,
        Some(9),
        None,
        "{}",
        None,
        None,
        None,
        None,
    )
    .await
    .expect("upsert result tx");
    let outcome = geofeed::replace_entries(&mut tx, addr, &entries)
        .await
        .expect("replace entries");
    tx.commit().await.expect("commit");
    // THEN the upsert left the hash column untouched, so the replace still
    // skips — the invariant the whole skip mechanism depends on
    assert_eq!(outcome, ReplaceOutcome::Unchanged);
}

#[test]
fn entries_hash_is_deterministic_and_field_sensitive() {
    // GIVEN two identical entry sets
    let a = entry("192.0.2.0/24", 1);
    let b = entry("192.0.2.0/24", 1);
    // WHEN hashing them
    // THEN equal sets hash equal
    assert_eq!(
        geofeed::entries_hash(std::slice::from_ref(&a)),
        geofeed::entries_hash(std::slice::from_ref(&b))
    );
    // AND a changed field changes the hash
    let mut city_changed = entry("192.0.2.0/24", 1);
    city_changed.city = Some("X".into());
    assert_ne!(
        geofeed::entries_hash(std::slice::from_ref(&a)),
        geofeed::entries_hash(std::slice::from_ref(&city_changed))
    );
    // AND a changed claim changes the hash
    let claim_changed = entry_with_claim("192.0.2.0/24", 1, GeofeedClaim::Overclaimed);
    assert_ne!(
        geofeed::entries_hash(std::slice::from_ref(&a)),
        geofeed::entries_hash(std::slice::from_ref(&claim_changed))
    );
    // AND order is part of the hash
    let s1 = [entry("10.0.0.0/24", 1), entry("10.1.0.0/24", 2)];
    let s2 = [entry("10.1.0.0/24", 2), entry("10.0.0.0/24", 1)];
    assert_ne!(geofeed::entries_hash(&s1), geofeed::entries_hash(&s2));
    // AND the folded country case does not change the hash
    assert_eq!(
        geofeed::entries_hash(&[entry_country("198.51.100.0/24", 1, Some("us"))]),
        geofeed::entries_hash(&[entry_country("198.51.100.0/24", 1, Some("US"))])
    );
    // AND every remaining field participates in the hash
    let mut sig_changed = entry("192.0.2.0/24", 1);
    sig_changed.sig_claim = GeofeedClaim::Overclaimed;
    assert_ne!(
        geofeed::entries_hash(std::slice::from_ref(&a)),
        geofeed::entries_hash(std::slice::from_ref(&sig_changed))
    );
    let line_changed = entry("192.0.2.0/24", 2);
    assert_ne!(
        geofeed::entries_hash(std::slice::from_ref(&a)),
        geofeed::entries_hash(std::slice::from_ref(&line_changed))
    );
    let mut repaired = entry("192.0.2.0/24", 1);
    repaired.repaired = true;
    assert_ne!(
        geofeed::entries_hash(std::slice::from_ref(&a)),
        geofeed::entries_hash(std::slice::from_ref(&repaired))
    );
    let mask_changed = entry("192.0.2.0/25", 1);
    assert_ne!(
        geofeed::entries_hash(std::slice::from_ref(&a)),
        geofeed::entries_hash(std::slice::from_ref(&mask_changed))
    );
    // AND the empty set hashes stably
    assert_eq!(geofeed::entries_hash(&[]), geofeed::entries_hash(&[]));
}

#[tokio::test]
async fn deleting_the_result_cascades_to_entries() {
    // GIVEN a result with entries
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("192.0.2.0/24", 1)]).await;
    // WHEN the result row is deleted
    let deleted = results::delete_rdap_result(&ctx.db, addr)
        .await
        .expect("delete");
    // THEN its entries are removed by the FK cascade
    assert_eq!(deleted, 1);
    assert_eq!(geofeed::count_for_result(&ctx.db, addr).await.unwrap(), 0);
}

#[tokio::test]
async fn same_prefix_from_two_results_coexists() {
    // GIVEN two different results advertising the same prefix
    let ctx = fresh_db().await;
    let a: IpAddr = "1.1.1.1".parse().unwrap();
    let b: IpAddr = "2.2.2.2".parse().unwrap();
    seed_result(&ctx, a).await;
    seed_result(&ctx, b).await;
    store(&ctx, a, &[entry("192.0.2.0/24", 1)]).await;
    store(&ctx, b, &[entry("192.0.2.0/24", 1)]).await;
    // WHEN querying inside that prefix
    let q: IpAddr = "192.0.2.7".parse().unwrap();
    let hits = geofeed::find_containing(&ctx.db, IpNet::from(q))
        .await
        .expect("find");
    // THEN both provenance rows are returned (deliberate cross-feed duplication)
    assert_eq!(hits.len(), 2);
    let mut addrs: Vec<IpAddr> = hits.iter().map(|h| h.rdap_result_address).collect();
    addrs.sort();
    assert_eq!(addrs, vec![a, b]);
}

#[tokio::test]
async fn replace_entries_without_parent_result_fails() {
    // GIVEN an address with no rdap_results row
    let ctx = fresh_db().await;
    let addr: IpAddr = "203.0.113.9".parse().unwrap();
    // WHEN entries are inserted for it
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let res = geofeed::replace_entries(&mut tx, addr, &[entry("203.0.113.0/24", 1)]).await;
    // THEN the foreign-key check rejects the insert
    assert!(
        res.is_err(),
        "expected FK violation for missing parent result"
    );
    tx.rollback().await.expect("rollback");
}

#[tokio::test]
async fn combined_tx_stores_result_and_entries_atomically() {
    // GIVEN a single transaction that upserts the result and its entries
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    results::upsert_rdap_result_tx(
        &mut tx,
        addr,
        Registry::Arin,
        Some(7),
        None,
        "{}",
        Some("https://example.com/geo.csv"),
        Some(b"192.0.2.0/24,US,,"),
        None,
        None,
    )
    .await
    .expect("upsert result tx");
    let n = geofeed::replace_entries(&mut tx, addr, &[entry("192.0.2.0/24", 1)])
        .await
        .expect("replace entries tx");
    tx.commit().await.expect("commit");
    // THEN both writes landed and the entry maps back to the result
    assert_eq!(
        n,
        ReplaceOutcome::Replaced {
            rows: 1,
            change: EntryChangeKind::New
        }
    );
    let q: IpAddr = "192.0.2.9".parse().unwrap();
    let hits = geofeed::find_containing(&ctx.db, IpNet::from(q))
        .await
        .expect("find");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rdap_result_address, addr);
}

#[tokio::test]
async fn large_batch_preserves_positional_alignment() {
    // GIVEN a 120-row batch with mixed NULLs across every column
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    let entries: Vec<NewGeofeedEntry> = (0..120i64)
        .map(|i| NewGeofeedEntry {
            prefix: format!("10.0.{i}.0/24").parse().expect("prefix parses"),
            claim: match i % 4 {
                0 => GeofeedClaim::Contained,
                1 => GeofeedClaim::PartiallyOverclaimed,
                2 => GeofeedClaim::Overclaimed,
                _ => GeofeedClaim::NotApplicable,
            },
            // Cycle sig_claim on an offset pattern so it is an independent
            // positional witness from `claim`.
            sig_claim: match (i + 1) % 4 {
                0 => GeofeedClaim::Contained,
                1 => GeofeedClaim::PartiallyOverclaimed,
                2 => GeofeedClaim::Overclaimed,
                _ => GeofeedClaim::NotApplicable,
            },
            alpha2code: if i % 2 == 0 {
                Some(alpha2_for(i))
            } else {
                None
            },
            region: if i % 3 == 0 {
                Some("US-CA".into())
            } else {
                None
            },
            city: if i % 5 == 0 {
                Some(format!("City{i}"))
            } else {
                None
            },
            postal_code: if i % 7 == 0 {
                Some(format!("{i}"))
            } else {
                None
            },
            line_number: i + 1,
            repaired: false,
        })
        .collect();
    // WHEN the batch is stored
    let inserted = store(&ctx, addr, &entries).await;
    // THEN all rows landed
    assert_eq!(inserted, 120);
    assert_eq!(geofeed::count_for_result(&ctx.db, addr).await.unwrap(), 120);
    // AND each row's fields line up with its line number across the UNNESTed
    // arrays (the per-column NULL pattern is the alignment witness)
    for i in [0i64, 1, 2, 7, 35, 119] {
        let q: IpNet = format!("10.0.{i}.0/24").parse().unwrap();
        let hits = geofeed::find_containing(&ctx.db, q).await.expect("find");
        assert_eq!(hits.len(), 1, "prefix {q} should match exactly one row");
        let row = &hits[0];
        assert_eq!(row.line_number, i + 1);
        assert_eq!(row.alpha2code.is_some(), i % 2 == 0, "row {i} alpha2");
        if i % 2 == 0 {
            // AND the value itself lines up, not just its presence
            assert_eq!(
                row.alpha2code.as_deref(),
                Some(alpha2_for(i).as_str()),
                "row {i} alpha2 value must line up with its position"
            );
        }
        assert_eq!(row.region.is_some(), i % 3 == 0, "row {i} region");
        assert_eq!(row.city.is_some(), i % 5 == 0, "row {i} city");
        assert_eq!(row.postal_code.is_some(), i % 7 == 0, "row {i} postal");
        // AND the claim cycles with the same i % 4 pattern it was written with
        let expected = match i % 4 {
            0 => GeofeedClaim::Contained,
            1 => GeofeedClaim::PartiallyOverclaimed,
            2 => GeofeedClaim::Overclaimed,
            _ => GeofeedClaim::NotApplicable,
        };
        assert_eq!(row.claim, expected, "row {i} claim");
        // AND sig_claim cycles on its own (i + 1) % 4 pattern
        let expected_sig = match (i + 1) % 4 {
            0 => GeofeedClaim::Contained,
            1 => GeofeedClaim::PartiallyOverclaimed,
            2 => GeofeedClaim::Overclaimed,
            _ => GeofeedClaim::NotApplicable,
        };
        assert_eq!(row.sig_claim, expected_sig, "row {i} sig_claim");
    }
}

#[tokio::test]
async fn claim_round_trips_per_prefix() {
    // GIVEN three entries under one result, each with a different claim
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[
            entry_with_claim("198.51.100.0/24", 1, GeofeedClaim::Contained),
            entry_with_claim("203.0.113.0/24", 2, GeofeedClaim::PartiallyOverclaimed),
            entry_with_claim("203.0.114.0/24", 3, GeofeedClaim::Overclaimed),
        ],
    )
    .await;
    // WHEN each prefix is queried back
    // THEN each row carries the claim it was stored with
    let cases = [
        ("198.51.100.0/24", GeofeedClaim::Contained),
        ("203.0.113.0/24", GeofeedClaim::PartiallyOverclaimed),
        ("203.0.114.0/24", GeofeedClaim::Overclaimed),
    ];
    for (prefix, expected) in cases {
        let q: IpNet = prefix.parse().unwrap();
        let hits = geofeed::find_containing(&ctx.db, q).await.expect("find");
        assert_eq!(hits.len(), 1, "prefix {prefix} should match one row");
        assert_eq!(hits[0].claim, expected, "prefix {prefix} claim");
    }
}

#[tokio::test]
async fn sig_claim_round_trips_per_prefix() {
    // GIVEN three entries under one result, each with a distinct sig_claim
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[
            entry_with_claims(
                "198.51.100.0/24",
                1,
                GeofeedClaim::Contained,
                GeofeedClaim::Contained,
            ),
            entry_with_claims(
                "203.0.113.0/24",
                2,
                GeofeedClaim::Contained,
                GeofeedClaim::Overclaimed,
            ),
            entry_with_claims(
                "203.0.114.0/24",
                3,
                GeofeedClaim::Contained,
                GeofeedClaim::NotApplicable,
            ),
        ],
    )
    .await;
    // WHEN each prefix is queried back
    // THEN each row carries the sig_claim it was stored with (independent of claim)
    let cases = [
        ("198.51.100.0/24", GeofeedClaim::Contained),
        ("203.0.113.0/24", GeofeedClaim::Overclaimed),
        ("203.0.114.0/24", GeofeedClaim::NotApplicable),
    ];
    for (prefix, expected_sig) in cases {
        let q: IpNet = prefix.parse().unwrap();
        let hits = geofeed::find_containing(&ctx.db, q).await.expect("find");
        assert_eq!(hits.len(), 1, "prefix {prefix} should match one row");
        assert_eq!(
            hits[0].claim,
            GeofeedClaim::Contained,
            "prefix {prefix} claim"
        );
        assert_eq!(hits[0].sig_claim, expected_sig, "prefix {prefix} sig_claim");
    }
}

#[tokio::test]
async fn list_contained_collapses_a_prefix_shared_by_two_results() {
    // GIVEN the same contained prefix stored under two different rdap results
    let ctx = fresh_db().await;
    let a: IpAddr = "192.0.2.1".parse().unwrap();
    let b: IpAddr = "192.0.2.2".parse().unwrap();
    seed_result(&ctx, a).await;
    seed_result(&ctx, b).await;
    store(&ctx, a, &[entry("198.51.100.0/24", 1)]).await;
    store(&ctx, b, &[entry("198.51.100.0/24", 7)]).await;
    // AND the raw table really does hold the duplication (one row per result)
    assert_eq!(geofeed::count_for_result(&ctx.db, a).await.unwrap(), 1);
    assert_eq!(geofeed::count_for_result(&ctx.db, b).await.unwrap(), 1);
    // WHEN listing contained prefixes
    let rows = geofeed::list_contained(&ctx.db, None, 10)
        .await
        .expect("list");
    // THEN the fan-out is collapsed to one row per distinct prefix
    assert_eq!(rows.len(), 1, "shared prefix should yield one row");
    assert_eq!(rows[0].prefix.to_string(), "198.51.100.0/24");
    // AND the tiebreak keeps the lowest-`id` row, i.e. the first one inserted
    assert_eq!(
        rows[0].line_number, 1,
        "lowest-id (oldest) row should win the DISTINCT ON tiebreak"
    );
    assert_eq!(
        rows[0].rdap_result_address, a,
        "winning row should belong to the first-seeded result"
    );
}

#[tokio::test]
async fn list_contained_for_registry_filters_to_one_rir() {
    // GIVEN a contained prefix under an apnic result and one under an arin result
    let ctx = fresh_db().await;
    let apnic_addr: IpAddr = "198.51.100.1".parse().unwrap();
    let arin_addr: IpAddr = "203.0.113.1".parse().unwrap();
    seed_result_with_registry(&ctx, apnic_addr, Registry::Apnic).await;
    seed_result_with_registry(&ctx, arin_addr, Registry::Arin).await;
    store(&ctx, apnic_addr, &[entry("198.51.100.0/24", 1)]).await;
    store(&ctx, arin_addr, &[entry("203.0.113.0/24", 1)]).await;
    // WHEN filtering to apnic
    let apnic = geofeed::list_contained_for_registry(&ctx.db, Registry::Apnic, None, 10)
        .await
        .expect("list apnic");
    // THEN only the apnic-attributed prefix comes back, tagged with its registry
    assert_eq!(apnic.len(), 1, "apnic should see exactly one prefix");
    assert_eq!(apnic[0].prefix.to_string(), "198.51.100.0/24");
    assert_eq!(apnic[0].registry, Registry::Apnic);
    // AND filtering to a registry with nothing seeded yields no rows
    let afrinic = geofeed::list_contained_for_registry(&ctx.db, Registry::Afrinic, None, 10)
        .await
        .expect("list afrinic");
    assert!(afrinic.is_empty(), "no afrinic rows were seeded");
    // AND the unfiltered listing sees both
    let all = geofeed::list_contained(&ctx.db, None, 10)
        .await
        .expect("list all");
    assert_eq!(
        all.len(),
        2,
        "unfiltered listing should see both registries"
    );
}

#[tokio::test]
async fn list_contained_excludes_other_claim_classes() {
    // GIVEN one prefix per claim class under a single result
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[
            entry_with_claim("198.51.100.0/24", 1, GeofeedClaim::Contained),
            entry_with_claim("203.0.113.0/24", 2, GeofeedClaim::PartiallyOverclaimed),
            entry_with_claim("203.0.114.0/24", 3, GeofeedClaim::Overclaimed),
            entry_with_claim("203.0.115.0/24", 4, GeofeedClaim::NotApplicable),
        ],
    )
    .await;
    // WHEN listing contained prefixes, both unfiltered and by registry
    let all = geofeed::list_contained(&ctx.db, None, 10)
        .await
        .expect("list");
    let filtered = geofeed::list_contained_for_registry(&ctx.db, Registry::Arin, None, 10)
        .await
        .expect("list filtered");
    // THEN only the contained row appears, in either variant
    assert_eq!(all.len(), 1, "only the contained prefix should be listed");
    assert_eq!(all[0].prefix.to_string(), "198.51.100.0/24");
    assert_eq!(
        filtered.len(),
        1,
        "registry filter should not widen the set"
    );
    assert_eq!(filtered[0].prefix.to_string(), "198.51.100.0/24");
}

/// Mirrors Postgres `inet` ordering: family first (v4 before v6), then address,
/// then mask length ascending (verified against PG: `/8` precedes `/16` for the
/// same address). Lets the walk assert strict forward progress across the family
/// boundary and the same-address mask tiebreak.
fn pg_inet_key(n: IpNet) -> (u8, IpAddr, u8) {
    let family = if n.network().is_ipv4() { 0 } else { 1 };
    (family, n.network(), n.prefix_len())
}

#[tokio::test]
async fn list_contained_keyset_walk_covers_every_prefix_once() {
    // GIVEN ten distinct contained prefixes straddling the ordering boundaries
    // that matter: a same-address mask tiebreak (/8 vs /16), ordinary v4
    // prefixes, and a v6 pair at the far end.
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    let prefixes: Vec<String> = [
        "10.0.0.0/8",
        "10.0.0.0/16",
        "10.1.0.0/24",
        "10.2.0.0/24",
        "10.3.0.0/24",
        "10.4.0.0/24",
        "10.5.0.0/24",
        "10.6.0.0/24",
        "2001:db8::/32",
        "2001:db8:1::/48",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let entries: Vec<NewGeofeedEntry> = prefixes
        .iter()
        .enumerate()
        .map(|(i, p)| entry(p, i as i64 + 1))
        .collect();
    store(&ctx, addr, &entries).await;
    // WHEN paging through with a page size of 3 until a short page arrives
    let mut got: Vec<IpNet> = Vec::new();
    let mut after: Option<IpNet> = None;
    let mut pages = 0usize;
    loop {
        let page = geofeed::list_contained(&ctx.db, after, 3)
            .await
            .expect("page");
        let len = page.len();
        pages += 1;
        for row in page {
            after = Some(row.prefix);
            got.push(row.prefix);
        }
        assert!(pages <= 20, "keyset walk failed to terminate");
        if len < 3 {
            break;
        }
    }
    // THEN the walk covered exactly the seeded set, with no repeats
    let expected: std::collections::HashSet<IpNet> =
        prefixes.iter().map(|p| p.parse().unwrap()).collect();
    let seen: std::collections::HashSet<IpNet> = got.iter().copied().collect();
    assert_eq!(
        seen, expected,
        "walk should cover exactly the seeded prefixes"
    );
    assert_eq!(got.len(), 10, "no prefix should repeat across pages");
    // AND the walk advanced strictly forward
    for w in got.windows(2) {
        assert!(
            pg_inet_key(w[0]) < pg_inet_key(w[1]),
            "walk must be strictly increasing: {} then {}",
            w[0],
            w[1]
        );
    }
    // AND the same-address mask tiebreak came back ascending by mask
    assert_eq!(got[0].to_string(), "10.0.0.0/8");
    assert_eq!(got[1].to_string(), "10.0.0.0/16");
    // AND the v6 pair closed the walk, after every v4 prefix
    assert_eq!(got[8].to_string(), "2001:db8::/32");
    assert_eq!(got[9].to_string(), "2001:db8:1::/48");
}

#[tokio::test]
async fn list_contained_returns_inet_order_across_families() {
    // GIVEN contained prefixes in both families, deliberately stored unsorted
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[
            entry("2001:db8::/32", 1),
            entry("10.0.0.0/8", 2),
            entry("2001:db8:1::/48", 3),
            entry("192.168.0.0/16", 4),
            entry("10.0.0.0/16", 5),
            entry("10.0.0.0/24", 6),
        ],
    )
    .await;
    // WHEN listing them
    let rows = geofeed::list_contained(&ctx.db, None, 10)
        .await
        .expect("list");
    // THEN all v4 precede all v6, each family ascending by address, and equal
    // addresses sort ascending by mask length (/8, then /16, then /24)
    let got: Vec<String> = rows.iter().map(|r| r.prefix.to_string()).collect();
    assert_eq!(
        got,
        vec![
            "10.0.0.0/8",
            "10.0.0.0/16",
            "10.0.0.0/24",
            "192.168.0.0/16",
            "2001:db8::/32",
            "2001:db8:1::/48",
        ],
    );
}

#[tokio::test]
async fn list_contained_cursor_is_exclusive_at_and_above_the_end() {
    // GIVEN a single contained prefix
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry("198.51.100.0/24", 1)]).await;
    // AND the first page does return it
    let first = geofeed::list_contained(&ctx.db, None, 10)
        .await
        .expect("first page");
    assert_eq!(first.len(), 1);
    // WHEN asking for pages at, and above, the last prefix
    let at = first[0].prefix;
    let above = "198.51.101.0/24".parse::<IpNet>().unwrap();
    let after_at = geofeed::list_contained(&ctx.db, Some(at), 10)
        .await
        .expect("list at end");
    let after_above = geofeed::list_contained(&ctx.db, Some(above), 10)
        .await
        .expect("list above end");
    // THEN both are empty — the cursor excludes the row it names
    assert!(
        after_at.is_empty(),
        "cursor is exclusive: the row itself must not reappear"
    );
    assert!(after_above.is_empty(), "nothing exists above the cursor");
}

#[tokio::test]
async fn list_contained_for_country_filters_to_one_country() {
    // GIVEN a contained prefix geolocated to DE under one result and one to FR
    // under another
    let ctx = fresh_db().await;
    let de_addr: IpAddr = "198.51.100.1".parse().unwrap();
    let fr_addr: IpAddr = "203.0.113.1".parse().unwrap();
    seed_result_with_registry(&ctx, de_addr, Registry::Apnic).await;
    seed_result_with_registry(&ctx, fr_addr, Registry::Arin).await;
    store(
        &ctx,
        de_addr,
        &[entry_country("198.51.100.0/24", 1, Some("DE"))],
    )
    .await;
    store(
        &ctx,
        fr_addr,
        &[entry_country("203.0.113.0/24", 1, Some("FR"))],
    )
    .await;
    // WHEN filtering to DE
    let de = geofeed::list_contained_for_country(&ctx.db, "DE", None, 10)
        .await
        .expect("list DE");
    // THEN only the DE-attributed prefix comes back, tagged with its registry
    assert_eq!(de.len(), 1, "DE should see exactly one prefix");
    assert_eq!(de[0].prefix.to_string(), "198.51.100.0/24");
    assert_eq!(de[0].alpha2code.as_deref(), Some("DE"));
    assert_eq!(de[0].registry, Registry::Apnic);
    // AND filtering to FR sees the other one
    let fr = geofeed::list_contained_for_country(&ctx.db, "FR", None, 10)
        .await
        .expect("list FR");
    assert_eq!(fr.len(), 1, "FR should see exactly one prefix");
    assert_eq!(fr[0].prefix.to_string(), "203.0.113.0/24");
    assert_eq!(fr[0].registry, Registry::Arin);
    // AND a country with nothing seeded yields no rows
    let gb = geofeed::list_contained_for_country(&ctx.db, "GB", None, 10)
        .await
        .expect("list GB");
    assert!(gb.is_empty(), "no GB rows were seeded");
    // AND the unfiltered listing sees both
    let all = geofeed::list_contained(&ctx.db, None, 10)
        .await
        .expect("list all");
    assert_eq!(all.len(), 2, "unfiltered listing should see both countries");
}

#[tokio::test]
async fn list_contained_for_country_matches_lowercase_input() {
    // GIVEN an entry written from a feed that used a lowercase country code
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[entry_country("198.51.100.0/24", 1, Some("de"))],
    )
    .await;
    // AND the write path folded it to the canonical case on the way in
    let hits = geofeed::find_containing(&ctx.db, "198.51.100.9/32".parse::<IpNet>().unwrap())
        .await
        .expect("find");
    assert_eq!(
        hits[0].alpha2code.as_deref(),
        Some("DE"),
        "replace_entries must store the canonical case"
    );
    // WHEN querying with either case
    let lower = geofeed::list_contained_for_country(&ctx.db, "de", None, 10)
        .await
        .expect("lowercase query");
    let upper = geofeed::list_contained_for_country(&ctx.db, "DE", None, 10)
        .await
        .expect("uppercase query");
    // THEN both return the same row — the API is case-insensitive
    assert_eq!(lower.len(), 1, "lowercase input must still match");
    assert_eq!(upper.len(), 1);
    assert_eq!(lower[0].prefix, upper[0].prefix);
}

#[tokio::test]
async fn list_contained_for_country_excludes_null_country() {
    // GIVEN a contained entry that declared no country at all
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(&ctx, addr, &[entry_country("198.51.100.0/24", 1, None)]).await;
    assert_eq!(
        geofeed::count_for_result(&ctx.db, addr).await.unwrap(),
        1,
        "the row exists"
    );
    // WHEN listing for a real country, and for the empty code
    let de = geofeed::list_contained_for_country(&ctx.db, "DE", None, 10)
        .await
        .expect("list DE");
    let empty = geofeed::list_contained_for_country(&ctx.db, "", None, 10)
        .await
        .expect("list empty");
    // THEN neither surfaces the un-geolocated row
    assert!(de.is_empty(), "a NULL country matches no country code");
    assert!(empty.is_empty(), "the empty code is not a country either");
    // AND the unfiltered listing still sees it, with its country absent
    let all = geofeed::list_contained(&ctx.db, None, 10)
        .await
        .expect("list all");
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].alpha2code, None);
}

#[tokio::test]
async fn list_contained_for_country_excludes_other_claim_classes() {
    // GIVEN one prefix per claim class, every one geolocated to DE
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    let mut entries = Vec::new();
    for (prefix, line, claim) in [
        ("198.51.100.0/24", 1, GeofeedClaim::Contained),
        ("203.0.113.0/24", 2, GeofeedClaim::PartiallyOverclaimed),
        ("203.0.114.0/24", 3, GeofeedClaim::Overclaimed),
        ("203.0.115.0/24", 4, GeofeedClaim::NotApplicable),
    ] {
        let mut e = entry_with_claim(prefix, line, claim);
        e.alpha2code = Some("DE".into());
        entries.push(e);
    }
    store(&ctx, addr, &entries).await;
    // WHEN listing by country
    let de = geofeed::list_contained_for_country(&ctx.db, "DE", None, 10)
        .await
        .expect("list DE");
    // THEN only the contained prefix appears — the country filter must not
    // widen the set past the claim boundary the other listings respect
    assert_eq!(de.len(), 1, "only the contained prefix should be listed");
    assert_eq!(de[0].prefix.to_string(), "198.51.100.0/24");
}

#[tokio::test]
async fn list_contained_for_country_collapses_a_prefix_shared_by_two_results() {
    // GIVEN the same contained prefix stored under two results, both geolocated
    // to the same country
    let ctx = fresh_db().await;
    let a: IpAddr = "192.0.2.1".parse().unwrap();
    let b: IpAddr = "192.0.2.2".parse().unwrap();
    seed_result(&ctx, a).await;
    seed_result(&ctx, b).await;
    store(&ctx, a, &[entry_country("198.51.100.0/24", 1, Some("DE"))]).await;
    store(&ctx, b, &[entry_country("198.51.100.0/24", 7, Some("DE"))]).await;
    // AND the raw table really does hold the duplication
    assert_eq!(geofeed::count_for_result(&ctx.db, a).await.unwrap(), 1);
    assert_eq!(geofeed::count_for_result(&ctx.db, b).await.unwrap(), 1);
    // WHEN listing by country
    let de = geofeed::list_contained_for_country(&ctx.db, "DE", None, 10)
        .await
        .expect("list DE");
    // THEN the fan-out collapses to one row per distinct prefix, keeping the
    // lowest-`id` (oldest) insert as the representative
    assert_eq!(de.len(), 1, "shared prefix should yield one row");
    assert_eq!(
        de[0].line_number, 1,
        "lowest-id (oldest) row should win the DISTINCT ON tiebreak"
    );
    assert_eq!(de[0].rdap_result_address, a);
}

#[tokio::test]
async fn list_contained_for_country_shows_a_disputed_prefix_in_both_countries() {
    // GIVEN one prefix that two feeds geolocate differently: DE under one
    // result, FR under another
    let ctx = fresh_db().await;
    let de_addr: IpAddr = "192.0.2.1".parse().unwrap();
    let fr_addr: IpAddr = "192.0.2.2".parse().unwrap();
    seed_result(&ctx, de_addr).await;
    seed_result(&ctx, fr_addr).await;
    store(
        &ctx,
        de_addr,
        &[entry_country("198.51.100.0/24", 1, Some("DE"))],
    )
    .await;
    store(
        &ctx,
        fr_addr,
        &[entry_country("198.51.100.0/24", 2, Some("FR"))],
    )
    .await;
    // WHEN listing each country
    let de = geofeed::list_contained_for_country(&ctx.db, "DE", None, 10)
        .await
        .expect("list DE");
    let fr = geofeed::list_contained_for_country(&ctx.db, "FR", None, 10)
        .await
        .expect("list FR");
    // THEN the disputed prefix surfaces once in each listing — the country axis
    // keeps conflicting feeds visible rather than silently merging them
    assert_eq!(de.len(), 1, "DE should see the prefix");
    assert_eq!(de[0].alpha2code.as_deref(), Some("DE"));
    assert_eq!(fr.len(), 1, "FR should see the same prefix too");
    assert_eq!(fr[0].alpha2code.as_deref(), Some("FR"));
    assert_eq!(de[0].prefix, fr[0].prefix, "both listings name one prefix");
    // AND the unfiltered listing still collapses it to a single row, whose
    // country is the winning row's rather than the prefix's
    let all = geofeed::list_contained(&ctx.db, None, 10)
        .await
        .expect("list all");
    assert_eq!(all.len(), 1, "unfiltered listing collapses to one row");
    assert_eq!(
        all[0].alpha2code.as_deref(),
        Some("DE"),
        "the collapsed row reports the lowest-id row's country, not the prefix's"
    );
}

#[tokio::test]
async fn list_contained_for_country_keyset_walk_covers_every_prefix_once() {
    // GIVEN eight distinct contained prefixes all geolocated to DE, straddling
    // the ordering boundaries that matter (a same-address /8-vs-/16 tiebreak,
    // and the v4/v6 family boundary), plus two FR decoys that must never enter
    // the walk
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    let de_prefixes = [
        "10.0.0.0/8",
        "10.0.0.0/16",
        "10.1.0.0/24",
        "10.2.0.0/24",
        "10.3.0.0/24",
        "10.4.0.0/24",
        "2001:db8::/32",
        "2001:db8:1::/48",
    ];
    let mut entries: Vec<NewGeofeedEntry> = de_prefixes
        .iter()
        .enumerate()
        .map(|(i, p)| entry_country(p, i as i64 + 1, Some("DE")))
        .collect();
    entries.push(entry_country("172.16.0.0/12", 100, Some("FR")));
    entries.push(entry_country("172.17.0.0/16", 101, Some("FR")));
    store(&ctx, addr, &entries).await;
    // WHEN paging through DE with a page size of 3 until a short page arrives
    let mut got: Vec<IpNet> = Vec::new();
    let mut after: Option<IpNet> = None;
    let mut pages = 0usize;
    loop {
        let page = geofeed::list_contained_for_country(&ctx.db, "DE", after, 3)
            .await
            .expect("page");
        let len = page.len();
        pages += 1;
        for row in page {
            assert_eq!(
                row.alpha2code.as_deref(),
                Some("DE"),
                "no other country may leak into the walk"
            );
            after = Some(row.prefix);
            got.push(row.prefix);
        }
        assert!(pages <= 20, "keyset walk failed to terminate");
        if len < 3 {
            break;
        }
    }
    // THEN the walk covered exactly the DE set, with no repeats and no decoys
    let expected: std::collections::HashSet<IpNet> =
        de_prefixes.iter().map(|p| p.parse().unwrap()).collect();
    let seen: std::collections::HashSet<IpNet> = got.iter().copied().collect();
    assert_eq!(seen, expected, "walk should cover exactly the DE prefixes");
    assert_eq!(got.len(), 8, "no prefix should repeat across pages");
    // AND the walk advanced strictly forward
    for w in got.windows(2) {
        assert!(
            pg_inet_key(w[0]) < pg_inet_key(w[1]),
            "walk must be strictly increasing: {} then {}",
            w[0],
            w[1]
        );
    }
    // AND the same-address mask tiebreak came back ascending by mask
    assert_eq!(got[0].to_string(), "10.0.0.0/8");
    assert_eq!(got[1].to_string(), "10.0.0.0/16");
    // AND the v6 pair closed the walk, after every v4 prefix
    assert_eq!(got[6].to_string(), "2001:db8::/32");
    assert_eq!(got[7].to_string(), "2001:db8:1::/48");
}

#[tokio::test]
async fn list_countries_returns_each_country_once_sorted() {
    // GIVEN contained prefixes across three countries, seeded out of order and
    // with DE written twice (once lowercase)
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[
            entry_country("10.1.0.0/24", 1, Some("FR")),
            entry_country("10.2.0.0/24", 2, Some("DE")),
            entry_country("10.3.0.0/24", 3, Some("GB")),
            entry_country("10.4.0.0/24", 4, Some("de")),
        ],
    )
    .await;
    // WHEN listing the countries
    let got = codes(&geofeed::list_countries(&ctx.db).await.expect("countries"));
    // THEN each country appears exactly once, in canonical uppercase, ordered
    // by code — the lowercase write folded into the same entry as its twin
    assert_eq!(got, vec!["DE", "FR", "GB"]);
}

#[tokio::test]
async fn list_countries_counts_distinct_prefixes_not_rows() {
    // GIVEN one DE prefix stored under two results (the fan-out) plus a second
    // distinct DE prefix
    let ctx = fresh_db().await;
    let a: IpAddr = "192.0.2.1".parse().unwrap();
    let b: IpAddr = "192.0.2.2".parse().unwrap();
    seed_result(&ctx, a).await;
    seed_result(&ctx, b).await;
    store(
        &ctx,
        a,
        &[
            entry_country("198.51.100.0/24", 1, Some("DE")),
            entry_country("198.51.101.0/24", 2, Some("DE")),
        ],
    )
    .await;
    store(&ctx, b, &[entry_country("198.51.100.0/24", 3, Some("DE"))]).await;
    // AND the raw table really does hold three DE rows
    assert_eq!(geofeed::count_for_result(&ctx.db, a).await.unwrap(), 2);
    assert_eq!(geofeed::count_for_result(&ctx.db, b).await.unwrap(), 1);
    // WHEN counting by country
    let countries = geofeed::list_countries(&ctx.db).await.expect("countries");
    // THEN the count is distinct prefixes, not rows — the fan-out must not
    // inflate the address space a country appears to own
    assert_eq!(countries.len(), 1);
    assert_eq!(countries[0].alpha2code, "DE");
    assert_eq!(
        countries[0].prefixes, 2,
        "three rows must collapse to two distinct prefixes"
    );
}

#[tokio::test]
async fn list_countries_excludes_null_country_and_other_claims() {
    // GIVEN a contained DE prefix, a contained prefix with no country, and an
    // overclaimed FR prefix
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    let mut overclaimed = entry_with_claim("203.0.113.0/24", 3, GeofeedClaim::Overclaimed);
    overclaimed.alpha2code = Some("FR".into());
    store(
        &ctx,
        addr,
        &[
            entry_country("198.51.100.0/24", 1, Some("DE")),
            entry_country("198.51.102.0/24", 2, None),
            overclaimed,
        ],
    )
    .await;
    // WHEN listing countries
    let got = codes(&geofeed::list_countries(&ctx.db).await.expect("countries"));
    // THEN only the contained, country-bearing prefix contributes: an
    // undeclared country is not a country, and the listing is scoped to the
    // same claim class `list_contained_for_country` reads
    assert_eq!(got, vec!["DE"]);
}

#[tokio::test]
async fn list_countries_agrees_with_the_country_listings() {
    // GIVEN three countries with different prefix counts, plus fan-out and a
    // country-less row
    let ctx = fresh_db().await;
    let a: IpAddr = "192.0.2.1".parse().unwrap();
    let b: IpAddr = "192.0.2.2".parse().unwrap();
    seed_result(&ctx, a).await;
    seed_result(&ctx, b).await;
    store(
        &ctx,
        a,
        &[
            entry_country("10.1.0.0/24", 1, Some("DE")),
            entry_country("10.2.0.0/24", 2, Some("DE")),
            entry_country("10.3.0.0/24", 3, Some("FR")),
            entry_country("10.4.0.0/24", 4, None),
        ],
    )
    .await;
    store(
        &ctx,
        b,
        &[
            entry_country("10.1.0.0/24", 5, Some("DE")),
            entry_country("10.5.0.0/24", 6, Some("GB")),
        ],
    )
    .await;
    // WHEN comparing each summary against the listing it claims to describe
    let countries = geofeed::list_countries(&ctx.db).await.expect("countries");
    // THEN every summary's count equals the rows its country listing returns —
    // the two reads must stay honest with each other
    assert_eq!(countries.len(), 3, "DE, FR and GB own prefixes");
    for summary in &countries {
        let rows = geofeed::list_contained_for_country(&ctx.db, &summary.alpha2code, None, 1000)
            .await
            .expect("listing");
        assert_eq!(
            rows.len() as i64,
            summary.prefixes,
            "{}: summary count must match the listing",
            summary.alpha2code
        );
    }
    // AND the split is what the seed data says it is
    let counts: Vec<(&str, i64)> = countries
        .iter()
        .map(|c| (c.alpha2code.as_str(), c.prefixes))
        .collect();
    assert_eq!(counts, vec![("DE", 2), ("FR", 1), ("GB", 1)]);
}

#[tokio::test]
async fn replace_entries_stores_alpha2code_uppercase() {
    // GIVEN entries written in mixed case, one already canonical, and one with
    // no country
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[
            entry_country("198.51.100.0/24", 1, Some("us")),
            entry_country("198.51.101.0/24", 2, Some("De")),
            entry_country("198.51.102.0/24", 3, Some("JP")),
            entry_country("198.51.103.0/24", 4, None),
        ],
    )
    .await;
    // WHEN reading the rows back (listing order is inet order: 100, 101, 102, 103)
    let rows = geofeed::list_contained(&ctx.db, None, 10)
        .await
        .expect("list");
    // THEN every stored code is uppercase, and an absent country stayed absent
    // rather than being folded into a sentinel
    let stored: Vec<Option<String>> = rows.iter().map(|r| r.alpha2code.clone()).collect();
    assert_eq!(
        stored,
        vec![
            Some("US".into()),
            Some("DE".into()),
            Some("JP".into()),
            None,
        ]
    );
}

#[tokio::test]
async fn repaired_flag_round_trips() {
    // GIVEN one repaired line and one strict-valid line
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    let mut repaired = entry("198.51.100.0/24", 1);
    repaired.repaired = true;
    store(&ctx, addr, &[repaired, entry("198.51.101.0/24", 2)]).await;
    // WHEN reading each line's own /24 back (`prefix >>= $q` matches the
    // equal network)
    let mut flags: Vec<(i64, bool)> = Vec::new();
    for cidr in ["198.51.100.0/24", "198.51.101.0/24"] {
        let rows = geofeed::find_containing(&ctx.db, cidr.parse().unwrap())
            .await
            .expect("find");
        flags.extend(rows.iter().map(|r| (r.line_number, r.repaired)));
    }
    // THEN the repaired line reads back repaired and the strict one does not
    flags.sort();
    assert_eq!(flags, vec![(1, true), (2, false)]);
}

#[tokio::test]
async fn lowercase_insert_bypassing_replace_entries_is_rejected() {
    // GIVEN a seeded result to satisfy the foreign key
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    const INSERT: &str = "INSERT INTO geofeed_entries
         (rdap_result_address, prefix, claim, sig_claim, alpha2code, line_number)
     VALUES ($1, $2, 'contained', 'not_applicable', $3, 1)";
    // WHEN a raw insert bypasses `replace_entries` with a lowercase code
    let bad = sqlx::query(INSERT)
        .bind(IpNet::from(addr))
        .bind("198.51.100.0/24".parse::<IpNet>().unwrap())
        .bind("us")
        .execute(ctx.db.pool())
        .await;
    // THEN the column CHECK rejects it: the canonical-case invariant the
    // country index is keyed on cannot be bypassed by a writer that skips the
    // crate's own write path
    assert!(
        bad.is_err(),
        "the CHECK must reject a non-uppercase country code"
    );
    // AND the same raw path accepts a canonical code
    let ok = sqlx::query(INSERT)
        .bind(IpNet::from(addr))
        .bind("198.51.101.0/24".parse::<IpNet>().unwrap())
        .bind("US")
        .execute(ctx.db.pool())
        .await;
    assert!(ok.is_ok(), "a canonical code must pass the CHECK");
    // AND a NULL country is still allowed through the raw path
    let null_ok = sqlx::query(INSERT)
        .bind(IpNet::from(addr))
        .bind("198.51.102.0/24".parse::<IpNet>().unwrap())
        .bind(None::<String>)
        .execute(ctx.db.pool())
        .await;
    assert!(null_ok.is_ok(), "an undeclared country must pass the CHECK");
}

#[tokio::test]
async fn replace_entries_rejects_empty_country() {
    // GIVEN an otherwise-valid batch whose country is the empty string. The old
    // case-only CHECK let this through (`'' = upper('')` is true), and it then
    // surfaced as a country in `list_countries`.
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    // WHEN storing it
    let res = try_store(&ctx, addr, &[entry_country("198.51.100.0/24", 1, Some(""))]).await;
    // THEN the shape CHECK rejects it
    assert!(res.is_err(), "an empty country code must be rejected");
    // AND nothing was stored
    assert_eq!(
        geofeed::count_for_result(&ctx.db, addr).await.unwrap(),
        0,
        "a rejected write must leave no row"
    );
}

#[tokio::test]
async fn replace_entries_rejects_malformed_country() {
    // GIVEN codes that are uppercase-but-not-a-country: too long, too short,
    // non-alphabetic, non-ASCII, and whitespace
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    // WHEN each is stored
    for bad in ["USA", "D1", "1", "ZZZ", "DÉ", " ", "2"] {
        let res = try_store(
            &ctx,
            addr,
            &[entry_country("198.51.100.0/24", 1, Some(bad))],
        )
        .await;
        // THEN each is rejected by the shape CHECK
        assert!(res.is_err(), "{bad:?} must be rejected as a country code");
    }
    assert_eq!(geofeed::count_for_result(&ctx.db, addr).await.unwrap(), 0);
    // AND a well-formed code through the same helper does store, so the gate is
    // the shape and not something blanket about the batch
    let ok = try_store(
        &ctx,
        addr,
        &[entry_country("198.51.100.0/24", 1, Some("DE"))],
    )
    .await;
    assert!(ok.is_ok(), "a well-formed code must be accepted");
}

#[tokio::test]
async fn one_bad_country_fails_the_whole_batch() {
    // GIVEN a batch of valid entries with one malformed country in the middle
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    let entries = [
        entry_country("198.51.100.0/24", 1, Some("DE")),
        entry_country("198.51.101.0/24", 2, Some("USA")),
        entry_country("198.51.102.0/24", 3, Some("FR")),
    ];
    // WHEN storing the batch
    let res = try_store(&ctx, addr, &entries).await;
    // THEN the single UNNEST insert fails for all three rows, not just the bad
    // one — the batch-failure mode documented on `replace_entries`
    assert!(res.is_err(), "one bad code must fail the whole batch");
    assert_eq!(
        geofeed::count_for_result(&ctx.db, addr).await.unwrap(),
        0,
        "the failed batch must leave no partial rows"
    );
}

#[tokio::test]
async fn list_contained_for_country_limit_contract() {
    // GIVEN one contained DE prefix
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[entry_country("198.51.100.0/24", 1, Some("DE"))],
    )
    .await;
    // WHEN asking for a zero-sized page
    let zero = geofeed::list_contained_for_country(&ctx.db, "DE", None, 0)
        .await
        .expect("zero limit");
    // THEN the page is empty — indistinguishable from end-of-set, exactly as
    // `list_contained` behaves and the shared contract says
    assert!(zero.is_empty(), "limit 0 yields an empty page");
    // AND a negative limit is a database error rather than a silent empty page
    let negative = geofeed::list_contained_for_country(&ctx.db, "DE", None, -1).await;
    assert!(negative.is_err(), "a negative limit must be rejected");
}

#[tokio::test]
async fn list_countries_on_an_empty_database_returns_nothing() {
    // GIVEN a fresh database with no geofeed entries at all
    let ctx = fresh_db().await;
    // WHEN listing countries
    let got = geofeed::list_countries(&ctx.db).await.expect("countries");
    // THEN the result is an empty list, not an error and not a NULL row
    assert!(got.is_empty(), "no entries means no countries");
}

#[tokio::test]
async fn list_contained_for_country_cursor_from_another_country_pages_correctly() {
    // GIVEN a DE prefix below an FR prefix, and a second DE prefix above it
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    seed_result(&ctx, addr).await;
    store(
        &ctx,
        addr,
        &[
            entry_country("10.0.0.0/8", 1, Some("DE")),
            entry_country("10.128.0.0/9", 2, Some("FR")),
            entry_country("172.16.0.0/12", 3, Some("DE")),
        ],
    )
    .await;
    // WHEN resuming the DE listing from a cursor that names the FR prefix
    let cursor = "10.128.0.0/9".parse::<IpNet>().unwrap();
    let page = geofeed::list_contained_for_country(&ctx.db, "DE", Some(cursor), 10)
        .await
        .expect("page");
    // THEN the walk resumes above the cursor: the DE prefix below it is behind
    // it, and the FR row the cursor names is never yielded into this listing
    let got: Vec<String> = page.iter().map(|r| r.prefix.to_string()).collect();
    assert_eq!(got, vec!["172.16.0.0/12"]);
    // AND from no cursor the DE listing sees both of its own prefixes
    let all = geofeed::list_contained_for_country(&ctx.db, "DE", None, 10)
        .await
        .expect("first page");
    let all_got: Vec<String> = all.iter().map(|r| r.prefix.to_string()).collect();
    assert_eq!(all_got, vec!["10.0.0.0/8", "172.16.0.0/12"]);
}
