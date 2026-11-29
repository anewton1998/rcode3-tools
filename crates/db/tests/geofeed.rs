//! Integration tests for the per-line geofeed entry store (containment queries,
//! atomic replace, FK cascade), against a real Postgres via `db::testutil`.
//! Run with `cargo test -p db --features testutil`.

use std::net::IpAddr;

use db::geofeed::{self, GeofeedClaim, NewGeofeedEntry};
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
    }
}

async fn seed_result(ctx: &TestDb, addr: IpAddr) {
    results::upsert_rdap_result(
        &ctx.db,
        addr,
        Registry::Arin,
        None,
        None,
        "{}",
        None,
        None,
        None,
    )
    .await
    .expect("seed result");
}

async fn store(ctx: &TestDb, addr: IpAddr, entries: &[NewGeofeedEntry]) -> u64 {
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let n = geofeed::replace_entries(&mut tx, addr, entries)
        .await
        .expect("replace entries");
    tx.commit().await.expect("commit");
    n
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
    )
    .await
    .expect("upsert result tx");
    let n = geofeed::replace_entries(&mut tx, addr, &[entry("192.0.2.0/24", 1)])
        .await
        .expect("replace entries tx");
    tx.commit().await.expect("commit");
    // THEN both writes landed and the entry maps back to the result
    assert_eq!(n, 1);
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
                Some(format!("C{i}"))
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
