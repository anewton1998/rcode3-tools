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

async fn seed_result_with_registry(ctx: &TestDb, addr: IpAddr, registry: Registry) {
    results::upsert_rdap_result(&ctx.db, addr, registry, None, None, "{}", None, None, None)
        .await
        .expect("seed result");
}

async fn seed_result(ctx: &TestDb, addr: IpAddr) {
    seed_result_with_registry(ctx, addr, Registry::Arin).await;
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
