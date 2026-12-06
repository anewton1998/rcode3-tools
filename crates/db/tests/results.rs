//! Integration tests for the RDAP result store (inet round-trip + latest-per-
//! address upsert), against a real Postgres via `db::testutil`.
//! Run with `cargo test -p db --features testutil`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::NaiveDate;
use db::geofeed::{self, GeofeedClaim, NewGeofeedEntry};
use db::nro::{self, NewIpNetwork};
use db::results::{self, RdapResult, Registry};
use db::testutil::fresh_db;
use ipnet::IpNet;

/// A signature over `start`–`end` with a filler blob, for the sig-vs-query tests.
fn sig(start: &str, end: &str) -> results::NewGeofeedSignature {
    results::NewGeofeedSignature {
        start: start.parse().unwrap(),
        end: end.parse().unwrap(),
        base64: "AAAA".into(),
    }
}

/// A start/end pair from two address literals.
fn range(start: &str, end: &str) -> (IpAddr, IpAddr) {
    (start.parse().unwrap(), end.parse().unwrap())
}

#[tokio::test]
async fn upsert_then_get_roundtrips_an_ipv4() {
    // GIVEN a fresh database
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    // WHEN a result is upserted and read back
    results::upsert_rdap_result(
        &ctx.db,
        addr,
        Registry::Arin,
        Some(42),
        Some("https://rdap.example/ip/192.0.2.10"),
        r#"{"objectClassName":"ip network"}"#,
        Some("https://example.com/geo.csv"),
        Some(b"prefix,geo\n"),
        None,
        None,
    )
    .await
    .expect("upsert");
    let got = results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get")
        .expect("present");
    // THEN the inet column round-trips to the same address and fields persist
    assert_eq!(got.address, addr);
    assert_eq!(got.registry, Registry::Arin);
    assert_eq!(got.job_id, Some(42));
    assert_eq!(
        got.geofeed_href.as_deref(),
        Some("https://example.com/geo.csv")
    );
    assert_eq!(got.geofeed_csv.as_deref(), Some(&b"prefix,geo\n"[..]));
}

#[tokio::test]
async fn upsert_roundtrips_an_ipv6() {
    // GIVEN a fresh database
    let ctx = fresh_db().await;
    let addr: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    // WHEN a v6 result is stored and read back
    results::upsert_rdap_result(
        &ctx.db,
        addr,
        Registry::Ripencc,
        None,
        None,
        "{}",
        None,
        None,
        None,
        None,
    )
    .await
    .expect("upsert v6");
    let got = results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get")
        .expect("present");
    // THEN the address survives the inet round-trip
    assert_eq!(got.address, addr);
    assert_eq!(got.registry, Registry::Ripencc);
}

#[tokio::test]
async fn upsert_overwrites_latest_per_address() {
    // GIVEN an address that already has a stored result
    let ctx = fresh_db().await;
    let addr: IpAddr = Ipv4Addr::new(203, 0, 113, 7).into();
    results::upsert_rdap_result(
        &ctx.db,
        addr,
        Registry::Arin,
        Some(1),
        None,
        r#"{"v":1}"#,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("first upsert");
    // WHEN the same address is upserted again with new data
    results::upsert_rdap_result(
        &ctx.db,
        addr,
        Registry::Apnic,
        Some(2),
        Some("https://new/url"),
        r#"{"v":2}"#,
        None,
        None,
        None,
        None,
    )
    .await
    .expect("second upsert");
    // THEN there is still exactly one row and it reflects the latest write
    let got: RdapResult = results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(got.registry, Registry::Apnic);
    assert_eq!(got.job_id, Some(2));
    assert_eq!(got.request_url.as_deref(), Some("https://new/url"));
    // jsonb normalises whitespace, so assert on content rather than exact text:
    // the new body (value 2) replaced the old one (value 1).
    assert!(got.response.contains('2'), "expected the new body: {got:?}");
    assert!(
        !got.response.contains('1'),
        "old body should be gone: {got:?}"
    );
}

#[tokio::test]
async fn get_missing_returns_none() {
    // GIVEN a fresh database
    let ctx = fresh_db().await;
    // WHEN an unknown address is looked up
    let got = results::get_rdap_result(&ctx.db, "198.51.100.9".parse().unwrap())
        .await
        .expect("get");
    // THEN nothing is returned
    assert!(got.is_none());
}

#[tokio::test]
async fn upsert_roundtrips_a_geofeed_signature() {
    // GIVEN a result carrying an RFC 9632 RPKI signature
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.20".parse().unwrap();
    let s = results::NewGeofeedSignature {
        start: "192.0.2.0".parse().unwrap(),
        end: "192.0.2.255".parse().unwrap(),
        base64: "MIIGlwYJKoZIhvcNAQcC...base64...G6Kk=".into(),
    };
    // WHEN upserted and read back
    results::upsert_rdap_result(
        &ctx.db,
        addr,
        Registry::Arin,
        None,
        None,
        "{}",
        Some("https://example.com/geo.csv"),
        Some(b"192.0.2.0/24,US,,"),
        Some(&s),
        None,
    )
    .await
    .expect("upsert with signature");
    let got = results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get")
        .expect("present");
    // THEN the signature range (narrowed to host addresses) and blob round-trip
    assert_eq!(got.geofeed_sig_start, Some("192.0.2.0".parse().unwrap()));
    assert_eq!(got.geofeed_sig_end, Some("192.0.2.255".parse().unwrap()));
    assert_eq!(
        got.geofeed_sig_base64.as_deref(),
        Some("MIIGlwYJKoZIhvcNAQcC...base64...G6Kk=")
    );
}

#[tokio::test]
async fn upsert_clears_signature_when_feed_becomes_unsigned() {
    // GIVEN a result that previously carried a signature
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.21".parse().unwrap();
    let s = results::NewGeofeedSignature {
        start: "192.0.2.0".parse().unwrap(),
        end: "192.0.2.255".parse().unwrap(),
        base64: "AAAA".into(),
    };
    results::upsert_rdap_result(
        &ctx.db,
        addr,
        Registry::Arin,
        None,
        None,
        "{}",
        None,
        None,
        Some(&s),
        Some(range("192.0.2.0", "192.0.2.255")),
    )
    .await
    .expect("first upsert");
    // Sanity: while signed and comparable the claim axis is populated
    let signed = results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(signed.geofeed_sig_query_claim, GeofeedClaim::Contained);
    // WHEN the same address is re-upserted without a signature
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
        Some(range("192.0.2.0", "192.0.2.255")),
    )
    .await
    .expect("second upsert");
    // THEN the signature columns are cleared (latest-wins)
    let got = results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get")
        .expect("present");
    assert_eq!(got.geofeed_sig_start, None);
    assert_eq!(got.geofeed_sig_end, None);
    assert_eq!(got.geofeed_sig_base64, None);
    // AND the derived claim falls back to not_applicable rather than keeping the
    // stale `contained` from when the signature existed
    assert_eq!(
        got.geofeed_sig_query_claim,
        GeofeedClaim::NotApplicable,
        "dropping the signature must drop the claim derived from it"
    );
}

// --- the per-signature overclaim axis (geofeed_sig_query_claim) ---------------

/// Store `addr` with `signature` and `query_network`, and read the derived claim
/// back out.
async fn claim_for(
    ctx: &db::testutil::TestDb,
    addr: IpAddr,
    signature: Option<&results::NewGeofeedSignature>,
    query_network: Option<(IpAddr, IpAddr)>,
) -> RdapResult {
    results::upsert_rdap_result(
        &ctx.db,
        addr,
        Registry::Arin,
        None,
        None,
        "{}",
        None,
        None,
        signature,
        query_network,
    )
    .await
    .expect("upsert");
    results::get_rdap_result(&ctx.db, addr)
        .await
        .expect("get")
        .expect("present")
}

#[tokio::test]
async fn sig_query_claim_contained_when_signature_inside_query() {
    // GIVEN a signature range wholly inside the queried network
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.1".parse().unwrap();
    let s = sig("192.0.2.64", "192.0.2.128");
    // WHEN stored against a wider query network
    let got = claim_for(
        &ctx,
        addr,
        Some(&s),
        Some(range("192.0.2.0", "192.0.2.255")),
    )
    .await;
    // THEN the signature does not overclaim
    assert_eq!(got.geofeed_sig_query_claim, GeofeedClaim::Contained);
}

#[tokio::test]
async fn sig_query_claim_contained_when_ranges_are_equal() {
    // GIVEN a signature covering exactly the queried network
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.2".parse().unwrap();
    let s = sig("192.0.2.0", "192.0.2.255");
    // WHEN stored against that same range
    let got = claim_for(
        &ctx,
        addr,
        Some(&s),
        Some(range("192.0.2.0", "192.0.2.255")),
    )
    .await;
    // THEN equality is containment, not an overclaim
    assert_eq!(got.geofeed_sig_query_claim, GeofeedClaim::Contained);
}

#[tokio::test]
async fn sig_query_claim_partially_overclaimed_when_signature_spills_out() {
    // GIVEN the motivating case: a signature over twice the queried /24. Every
    // per-line claim can still read `contained` while the authenticator itself
    // reaches beyond the resource that was queried.
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.3".parse().unwrap();
    let s = sig("192.0.2.0", "192.0.3.255");
    // WHEN stored against the /24 query network
    let got = claim_for(
        &ctx,
        addr,
        Some(&s),
        Some(range("192.0.2.0", "192.0.2.255")),
    )
    .await;
    // THEN the signature spills outside it
    assert_eq!(
        got.geofeed_sig_query_claim,
        GeofeedClaim::PartiallyOverclaimed
    );
}

#[tokio::test]
async fn sig_query_claim_overclaimed_when_signature_disjoint() {
    // GIVEN a signature over an unrelated block
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.4".parse().unwrap();
    let s = sig("198.51.100.0", "198.51.100.255");
    // WHEN stored against a 192.0.2.0/24 query network
    let got = claim_for(
        &ctx,
        addr,
        Some(&s),
        Some(range("192.0.2.0", "192.0.2.255")),
    )
    .await;
    // THEN the signed range is wholly outside what was queried
    assert_eq!(got.geofeed_sig_query_claim, GeofeedClaim::Overclaimed);
}

#[tokio::test]
async fn sig_query_claim_not_applicable_without_a_query_network() {
    // GIVEN a signed feed whose RDAP response carried no comparable network
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.5".parse().unwrap();
    let s = sig("192.0.2.0", "192.0.2.255");
    // WHEN stored with `query_network = None`
    let got = claim_for(&ctx, addr, Some(&s), None).await;
    // THEN nothing can be said about the relationship
    assert_eq!(
        got.geofeed_sig_query_claim,
        GeofeedClaim::NotApplicable,
        "a signed feed with no query network must not claim containment"
    );
    // AND the two sources of `not_applicable` stay distinguishable: this row IS
    // signed, unlike the unsigned case below
    assert!(
        got.geofeed_sig_start.is_some(),
        "the signature must still be recorded; only the comparison is impossible"
    );
}

#[tokio::test]
async fn sig_query_claim_not_applicable_when_unsigned() {
    // GIVEN an unsigned feed, even beside a perfectly good query network
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.6".parse().unwrap();
    // WHEN stored with no signature
    let got = claim_for(&ctx, addr, None, Some(range("192.0.2.0", "192.0.2.255"))).await;
    // THEN there is no signature to place
    assert_eq!(
        got.geofeed_sig_query_claim,
        GeofeedClaim::NotApplicable,
        "an unsigned feed has no signature to classify"
    );
    assert_eq!(got.geofeed_sig_start, None);
}

#[tokio::test]
async fn sig_query_claim_cross_family_signature_is_overclaimed() {
    // GIVEN a v4-signed feed behind a v6 query network (the families cannot
    // overlap, so the signed range is disjoint from what was queried)
    let ctx = fresh_db().await;
    let addr: IpAddr = "2001:db8::1".parse().unwrap();
    let s = sig("192.0.2.0", "192.0.2.255");
    // WHEN stored against a v6 query network
    let got = claim_for(
        &ctx,
        addr,
        Some(&s),
        Some(range("2001:db8::", "2001:db8::ffff")),
    )
    .await;
    // THEN cross-family lands on overclaimed, matching the per-line convention
    assert_eq!(got.geofeed_sig_query_claim, GeofeedClaim::Overclaimed);
}

#[tokio::test]
async fn sig_query_claim_recomputed_on_each_upsert() {
    // GIVEN a signed row whose signature was contained in its query network
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.7".parse().unwrap();
    let wide = sig("192.0.2.0", "192.0.3.255");
    let first = claim_for(
        &ctx,
        addr,
        Some(&sig("192.0.2.64", "192.0.2.128")),
        Some(range("192.0.2.0", "192.0.2.255")),
    )
    .await;
    assert_eq!(first.geofeed_sig_query_claim, GeofeedClaim::Contained);
    // WHEN the same address is re-upserted with a signature that spills out
    let second = claim_for(
        &ctx,
        addr,
        Some(&wide),
        Some(range("192.0.2.0", "192.0.2.255")),
    )
    .await;
    // THEN the claim follows the new signature rather than the old one
    assert_eq!(
        second.geofeed_sig_query_claim,
        GeofeedClaim::PartiallyOverclaimed
    );
    // AND it is recomputed from the query network too: narrowing the query to
    // the signature's own range makes it contained again
    let third = claim_for(
        &ctx,
        addr,
        Some(&wide),
        Some(range("192.0.2.0", "192.0.3.255")),
    )
    .await;
    assert_eq!(third.geofeed_sig_query_claim, GeofeedClaim::Contained);
}

// --- stale purge (count / batched delete / cascade) ------------------------

/// A minimal delegated network row for `registry` covering `network`.
fn delegated(registry: Registry, network: &str) -> NewIpNetwork {
    NewIpNetwork {
        registry,
        reg_id: Some("ORG-1".into()),
        network: network.parse().expect("network parses"),
        cc: Some("US".into()),
        status: "assigned".into(),
        record_date: NaiveDate::from_ymd_opt(2020, 1, 2),
        record_count: Some(256),
        snapshot_serial: Some("775178".into()),
    }
}

/// Store a minimal RDAP result row for `addr` under `registry`.
async fn store_result(ctx: &db::testutil::TestDb, addr: IpAddr, registry: Registry) {
    results::upsert_rdap_result(
        &ctx.db, addr, registry, None, None, "{}", None, None, None, None,
    )
    .await
    .expect("upsert result");
}

/// Insert delegation rows in their own transaction.
async fn delegate(ctx: &db::testutil::TestDb, nets: &[NewIpNetwork]) {
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    nro::upsert_ip_networks_tx(&mut tx, nets)
        .await
        .expect("upsert networks");
    tx.commit().await.expect("commit");
}

/// Attach `n` geofeed entry rows to the result for `addr`.
async fn attach_entries(ctx: &db::testutil::TestDb, addr: IpAddr, n: u64) {
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let entries: Vec<NewGeofeedEntry> = (0..n)
        .map(|i| NewGeofeedEntry {
            prefix: format!("198.51.100.{i}/32").parse::<IpNet>().unwrap(),
            claim: GeofeedClaim::Contained,
            sig_claim: GeofeedClaim::NotApplicable,
            alpha2code: Some("US".into()),
            region: None,
            city: None,
            postal_code: None,
            line_number: i as i64 + 1,
            repaired: false,
        })
        .collect();
    geofeed::replace_entries(&mut tx, addr, &entries)
        .await
        .expect("replace entries");
    tx.commit().await.expect("commit");
}

/// Count all `geofeed_entries` rows for `addr`.
async fn entry_count(ctx: &db::testutil::TestDb, addr: IpAddr) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM geofeed_entries WHERE rdap_result_address = $1")
        .bind(IpNet::from(addr))
        .fetch_one(ctx.db.pool())
        .await
        .expect("count entries")
}

#[tokio::test]
async fn a_result_with_no_delegation_is_stale() {
    // GIVEN a stored result and no delegation rows at all
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store_result(&ctx, addr, Registry::Arin).await;
    // THEN it counts as stale
    assert_eq!(
        results::count_stale_results(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        1
    );
    // AND deleting removes exactly it
    let mut tx = ctx.db.pool().begin().await.unwrap();
    let (deleted, cascaded) = results::delete_stale_results_tx(&mut tx, Registry::Arin, 10)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!((deleted, cascaded), (1, 0));
    assert_eq!(
        results::count_stale_results(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        0
    );
    assert!(
        results::get_rdap_result(&ctx.db, addr)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_result_inside_a_same_registry_delegation_is_fresh() {
    // GIVEN a result inside a delegation held by the same registry
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store_result(&ctx, addr, Registry::Arin).await;
    delegate(&ctx, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
    // THEN it is not stale, and a sweep deletes nothing
    assert_eq!(
        results::count_stale_results(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        0
    );
    let mut tx = ctx.db.pool().begin().await.unwrap();
    assert_eq!(
        results::delete_stale_results_tx(&mut tx, Registry::Arin, 10)
            .await
            .unwrap(),
        (0, 0)
    );
    tx.commit().await.unwrap();
    assert!(
        results::get_rdap_result(&ctx.db, addr)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn a_result_covered_only_by_another_registry_is_stale() {
    // GIVEN a result whose address is delegated, but to a different RIR
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store_result(&ctx, addr, Registry::Arin).await;
    delegate(&ctx, &[delegated(Registry::Lacnic, "192.0.2.0/24")]).await;
    // THEN the registry mismatch makes it stale (the re-delegation case)
    assert_eq!(
        results::count_stale_results(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        1
    );
    // AND the lacnic-side result set (empty) is untouched by an arin sweep
    assert_eq!(
        results::count_stale_results(&ctx.db, Registry::Lacnic)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn deleting_a_stale_result_cascades_its_geofeed_entries() {
    // GIVEN a stale result carrying three geofeed entry rows
    let ctx = fresh_db().await;
    let addr: IpAddr = "192.0.2.10".parse().unwrap();
    store_result(&ctx, addr, Registry::Arin).await;
    attach_entries(&ctx, addr, 3).await;
    assert_eq!(entry_count(&ctx, addr).await, 3);
    // AND the cascade count agrees with what is attached
    assert_eq!(
        results::count_stale_entries(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        3
    );
    // WHEN the stale result is deleted
    let mut tx = ctx.db.pool().begin().await.unwrap();
    let (deleted, cascaded) = results::delete_stale_results_tx(&mut tx, Registry::Arin, 10)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // THEN the delete reports the cascaded entry rows, and they are gone
    assert_eq!((deleted, cascaded), (1, 3));
    assert_eq!(entry_count(&ctx, addr).await, 0);
}

#[tokio::test]
async fn the_delete_drains_in_bounded_batches() {
    // GIVEN five stale results and a batch size of two
    let ctx = fresh_db().await;
    for i in 0..5u8 {
        let addr: IpAddr = format!("192.0.2.{i}").parse().unwrap();
        store_result(&ctx, addr, Registry::Arin).await;
    }
    let mut tx = ctx.db.pool().begin().await.unwrap();
    // WHEN deleting until a pass removes none
    let mut rounds = Vec::new();
    loop {
        let (deleted, _) = results::delete_stale_results_tx(&mut tx, Registry::Arin, 2)
            .await
            .unwrap();
        rounds.push(deleted);
        if deleted == 0 {
            break;
        }
    }
    tx.commit().await.unwrap();
    // THEN each round was bounded by the batch size and the total drained all five
    assert_eq!(rounds, vec![2, 2, 1, 0]);
    assert_eq!(
        results::count_stale_results(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn the_delete_only_touches_the_named_registry() {
    // GIVEN stale results under two registries
    let ctx = fresh_db().await;
    let arin_addr: IpAddr = "192.0.2.10".parse().unwrap();
    let ripe_addr: IpAddr = "198.51.100.10".parse().unwrap();
    store_result(&ctx, arin_addr, Registry::Arin).await;
    store_result(&ctx, ripe_addr, Registry::Ripencc).await;
    // WHEN only arin is swept
    let mut tx = ctx.db.pool().begin().await.unwrap();
    let (deleted, _) = results::delete_stale_results_tx(&mut tx, Registry::Arin, 10)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // THEN only the arin row went
    assert_eq!(deleted, 1);
    assert!(
        results::get_rdap_result(&ctx.db, arin_addr)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        results::get_rdap_result(&ctx.db, ripe_addr)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn count_results_for_registry_counts_every_row_of_that_registry() {
    // GIVEN two arin results (one fresh, one stale) and one ripe result
    let ctx = fresh_db().await;
    let fresh: IpAddr = "192.0.2.10".parse().unwrap();
    let stale: IpAddr = "192.0.3.10".parse().unwrap();
    let ripe: IpAddr = "198.51.100.10".parse().unwrap();
    store_result(&ctx, fresh, Registry::Arin).await;
    store_result(&ctx, stale, Registry::Arin).await;
    store_result(&ctx, ripe, Registry::Ripencc).await;
    delegate(&ctx, &[delegated(Registry::Arin, "192.0.2.0/24")]).await;
    // THEN the total counts both arin rows regardless of staleness,
    // and the stale count sees only the uncovered one
    assert_eq!(
        results::count_results_for_registry(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        results::count_stale_results(&ctx.db, Registry::Arin)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        results::count_results_for_registry(&ctx.db, Registry::Ripencc)
            .await
            .unwrap(),
        1
    );
}
