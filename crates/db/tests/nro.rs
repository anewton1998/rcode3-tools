//! Integration tests for the NRO delegation store (containment, by-org lookups,
//! cross-resource org resolution, idempotent UPSERT), against a real Postgres
//! via `db::testutil`. Run with `cargo test -p db --features testutil`.

use chrono::NaiveDate;
use db::nro::{self, NewAsnAllocation, NewIpNetwork};
use db::results::Registry;
use db::testutil::fresh_db;
use ipnet::IpNet;

fn ip_net(
    registry: Registry,
    reg_id: &str,
    network: &str,
    status: &str,
    count: Option<i64>,
) -> NewIpNetwork {
    NewIpNetwork {
        registry,
        reg_id: Some(reg_id.to_string()),
        network: network.parse().expect("network parses"),
        cc: Some("US".into()),
        status: status.to_string(),
        record_date: NaiveDate::from_ymd_opt(2020, 1, 2),
        record_count: count,
        snapshot_serial: Some("775178".into()),
    }
}

fn asn(registry: Registry, reg_id: &str, start: i64, end: i64, status: &str) -> NewAsnAllocation {
    NewAsnAllocation {
        registry,
        reg_id: Some(reg_id.to_string()),
        asn_start: start,
        asn_end: end,
        cc: Some("US".into()),
        status: status.to_string(),
        record_date: NaiveDate::from_ymd_opt(2020, 1, 2),
        snapshot_serial: Some("775178".into()),
    }
}

async fn store(ctx: &db::testutil::TestDb, nets: &[NewIpNetwork], asns: &[NewAsnAllocation]) {
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    nro::upsert_ip_networks_tx(&mut tx, nets)
        .await
        .expect("upsert nets");
    nro::upsert_asn_allocations_tx(&mut tx, asns)
        .await
        .expect("upsert asns");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn upserts_and_counts_rows() {
    // GIVEN one network and one ASN range
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[ip_net(
            Registry::Arin,
            "ORG1",
            "192.0.2.0/24",
            "assigned",
            Some(256),
        )],
        &[asn(Registry::Arin, "ORG1", 64496, 64500, "assigned")],
    )
    .await;
    // THEN both tables hold one row
    assert_eq!(nro::count_ip_networks(&ctx.db).await.unwrap(), 1);
    assert_eq!(nro::count_asn_allocations(&ctx.db).await.unwrap(), 1);
}

#[tokio::test]
async fn finds_networks_contained_by_a_cidr() {
    // GIVEN two /25 blocks inside a /24
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[
            ip_net(Registry::Arin, "A", "192.0.2.0/25", "assigned", Some(128)),
            ip_net(Registry::Arin, "A", "192.0.2.128/25", "assigned", Some(128)),
        ],
        &[],
    )
    .await;
    // WHEN querying the enclosing /24 with the "contained by" operator
    let q: IpNet = "192.0.2.0/24".parse().unwrap();
    let hits = nro::networks_contained_by(&ctx.db, q).await.unwrap();
    // THEN both /25 blocks are returned
    assert_eq!(hits.len(), 2);
}

#[tokio::test]
async fn finds_networks_containing_an_address() {
    // GIVEN a /24
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[ip_net(
            Registry::Ripencc,
            "R1",
            "198.51.100.0/24",
            "assigned",
            Some(256),
        )],
        &[],
    )
    .await;
    // WHEN querying an address inside it
    let q: IpNet = "198.51.100.77/32".parse().unwrap();
    let hits = nro::networks_containing(&ctx.db, q).await.unwrap();
    // THEN the enclosing /24 matches
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].network, "198.51.100.0/24".parse::<IpNet>().unwrap());
    assert_eq!(hits[0].family, 4);
}

#[tokio::test]
async fn lists_resources_for_an_organization() {
    // GIVEN an org with two networks and two ASN ranges, and a sibling org
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[
            ip_net(
                Registry::Apnic,
                "ORG1",
                "203.0.113.0/24",
                "assigned",
                Some(256),
            ),
            ip_net(Registry::Apnic, "ORG1", "2001:db8::/32", "assigned", None),
            ip_net(
                Registry::Apnic,
                "OTHER",
                "203.0.114.0/24",
                "assigned",
                Some(256),
            ),
        ],
        &[
            asn(Registry::Apnic, "ORG1", 65000, 65010, "assigned"),
            asn(Registry::Apnic, "OTHER", 65100, 65100, "assigned"),
        ],
    )
    .await;
    // WHEN looking up ORG1
    let nets = nro::networks_for_org(&ctx.db, Registry::Apnic, "ORG1")
        .await
        .unwrap();
    let asns = nro::asns_for_org(&ctx.db, Registry::Apnic, "ORG1")
        .await
        .unwrap();
    // THEN only ORG1's resources are returned (v4 + v6 networks, two ranges)
    assert_eq!(nets.len(), 2);
    assert_eq!(asns.len(), 1);
    assert_eq!(asns[0].asn_start, 65000);
    assert_eq!(asns[0].asn_end, 65010);
}

#[tokio::test]
async fn given_an_ip_returns_the_orgs_asns() {
    // GIVEN ORG1 owns 192.0.2.0/24 and ASNs 64496-64500
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[ip_net(
            Registry::Arin,
            "ORG1",
            "192.0.2.0/24",
            "assigned",
            Some(256),
        )],
        &[asn(Registry::Arin, "ORG1", 64496, 64500, "assigned")],
    )
    .await;
    // WHEN resolving an address inside the network
    let q: IpNet = "192.0.2.5/32".parse().unwrap();
    let asns = nro::asns_for_ip(&ctx.db, q).await.unwrap();
    // THEN the org's ASN range is returned
    assert_eq!(asns.len(), 1);
    assert_eq!(asns[0].reg_id.as_deref(), Some("ORG1"));
}

#[tokio::test]
async fn given_an_asn_returns_the_orgs_networks() {
    // GIVEN ORG1 owns ASNs 64496-64500 and two networks
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[
            ip_net(
                Registry::Arin,
                "ORG1",
                "192.0.2.0/24",
                "assigned",
                Some(256),
            ),
            ip_net(
                Registry::Arin,
                "ORG1",
                "198.51.100.0/24",
                "assigned",
                Some(256),
            ),
        ],
        &[asn(Registry::Arin, "ORG1", 64496, 64500, "assigned")],
    )
    .await;
    // WHEN resolving an ASN inside the range
    let nets = nro::networks_for_asn(&ctx.db, 64498).await.unwrap();
    // THEN both of the org's networks are returned
    assert_eq!(nets.len(), 2);
    let mut cidrs: Vec<String> = nets.iter().map(|n| n.network.to_string()).collect();
    cidrs.sort();
    assert_eq!(cidrs, vec!["192.0.2.0/24", "198.51.100.0/24"]);
}

#[tokio::test]
async fn cross_registry_orgs_do_not_collide() {
    // GIVEN the same reg-id string under two different registries (org identity
    // is the (registry, reg_id) pair, not reg-id alone)
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[
            ip_net(
                Registry::Arin,
                "SAME",
                "192.0.2.0/24",
                "assigned",
                Some(256),
            ),
            ip_net(
                Registry::Ripencc,
                "SAME",
                "198.51.100.0/24",
                "assigned",
                Some(256),
            ),
        ],
        &[],
    )
    .await;
    // WHEN looking up the org under each registry
    let arin = nro::networks_for_org(&ctx.db, Registry::Arin, "SAME")
        .await
        .unwrap();
    let ripe = nro::networks_for_org(&ctx.db, Registry::Ripencc, "SAME")
        .await
        .unwrap();
    // THEN each registry sees only its own network
    assert_eq!(arin.len(), 1);
    assert_eq!(ripe.len(), 1);
    assert_ne!(arin[0].network, ripe[0].network);
}

#[tokio::test]
async fn upsert_is_idempotent_and_refreshes_in_place() {
    // GIVEN a network row
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[ip_net(
            Registry::Arin,
            "ORG1",
            "192.0.2.0/24",
            "assigned",
            Some(256),
        )],
        &[],
    )
    .await;
    assert_eq!(nro::count_ip_networks(&ctx.db).await.unwrap(), 1);
    // WHEN the same network is UPSERTed with a changed status and owner
    store(
        &ctx,
        &[ip_net(
            Registry::Arin,
            "ORG2",
            "192.0.2.0/24",
            "reserved",
            Some(256),
        )],
        &[],
    )
    .await;
    // THEN there is still exactly one row, refreshed to the new values
    assert_eq!(nro::count_ip_networks(&ctx.db).await.unwrap(), 1);
    let hits = nro::networks_for_org(&ctx.db, Registry::Arin, "ORG2")
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].status, "reserved");
    // AND the old owner no longer resolves it
    assert!(
        nro::networks_for_org(&ctx.db, Registry::Arin, "ORG1")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn null_reg_id_rows_are_skipped_by_org_resolution() {
    // GIVEN a network with no reg-id (cannot resolve an org)
    let ctx = fresh_db().await;
    let mut no_org = ip_net(Registry::Arin, "X", "203.0.113.0/24", "reserved", Some(256));
    no_org.reg_id = None;
    store(&ctx, &[no_org], &[]).await;
    // WHEN resolving ASNs for an address inside it
    let q: IpNet = "203.0.113.5/32".parse().unwrap();
    let asns = nro::asns_for_ip(&ctx.db, q).await.unwrap();
    // THEN nothing resolves (the NULL reg-id cannot name an org)
    assert!(asns.is_empty());
    // BUT the network is still found by containment
    let nets = nro::networks_containing(&ctx.db, q).await.unwrap();
    assert_eq!(nets.len(), 1);
}

#[tokio::test]
async fn empty_upserts_are_noops() {
    // GIVEN empty slices
    let ctx = fresh_db().await;
    // WHEN upserted
    let mut tx = ctx.db.pool().begin().await.expect("begin");
    let n = nro::upsert_ip_networks_tx(&mut tx, &[]).await.unwrap();
    let m = nro::upsert_asn_allocations_tx(&mut tx, &[]).await.unwrap();
    tx.commit().await.expect("commit");
    // THEN nothing is written
    assert_eq!(n, 0);
    assert_eq!(m, 0);
    assert_eq!(nro::count_ip_networks(&ctx.db).await.unwrap(), 0);
}

#[tokio::test]
async fn intra_batch_duplicate_networks_do_not_abort_the_upsert() {
    // GIVEN a batch that lists the same network twice (a repeated line, or two
    // spellings that canonicalise to one block) — `DO UPDATE` cannot affect a
    // row twice, so the loader must collapse duplicates (keep-last) first
    let ctx = fresh_db().await;
    let mut first = ip_net(
        Registry::Arin,
        "ORG1",
        "192.0.2.0/24",
        "assigned",
        Some(256),
    );
    let second = ip_net(
        Registry::Arin,
        "ORG2",
        "192.0.2.0/24",
        "reserved",
        Some(256),
    );
    // WHEN both are upserted in one batch
    store(&ctx, &[first.clone(), second], &[]).await;
    // THEN exactly one row survives, holding the LAST occurrence's values
    assert_eq!(nro::count_ip_networks(&ctx.db).await.unwrap(), 1);
    let hits = nro::networks_for_org(&ctx.db, Registry::Arin, "ORG2")
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].status, "reserved");
    // AND the first owner no longer resolves it
    first.reg_id = Some("ORG1".into());
    assert!(
        nro::networks_for_org(&ctx.db, Registry::Arin, "ORG1")
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn intra_batch_duplicate_asn_starts_do_not_abort_the_upsert() {
    // GIVEN a batch with the same (registry, asn_start) twice
    let ctx = fresh_db().await;
    let a = asn(Registry::Arin, "ORG1", 64496, 64500, "assigned");
    let b = asn(Registry::Arin, "ORG2", 64496, 64510, "reserved");
    // WHEN upserted together
    store(&ctx, &[], &[a, b]).await;
    // THEN one row survives with the last occurrence's range and owner
    assert_eq!(nro::count_asn_allocations(&ctx.db).await.unwrap(), 1);
    let hits = nro::asns_for_org(&ctx.db, Registry::Arin, "ORG2")
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!((hits[0].asn_start, hits[0].asn_end), (64496, 64510));
}

// ---- byte-decomposed containment bounds ------------------------------------

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn byte_bounds_encode_big_endian_network_and_broadcast() {
    // GIVEN blocks whose prefix length and top-bit pattern cover the interesting cases
    let cases = [
        ("1.2.3.4/32", "01020304", "01020304"),
        ("10.0.0.0/24", "0a000000", "0a0000ff"),
        ("0.0.0.0/0", "00000000", "ffffffff"),
        ("255.255.255.255/32", "ffffffff", "ffffffff"),
        (
            "2001:db8::/32",
            "20010db8000000000000000000000000",
            "20010db8ffffffffffffffffffffffff",
        ),
        (
            "::/0",
            "00000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffff",
        ),
        // Top bit set: a signed-integer encoding would sort this *below* every
        // v6 address without it. Big-endian memcmp gets it right for free.
        (
            "ff00::/8",
            "ff000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffff",
        ),
    ];
    for (cidr, start, end) in cases {
        // WHEN decomposed
        let net: IpNet = cidr.parse().expect("cidr parses");
        let (s, e) = nro::byte_bounds(net);
        // THEN start is the masked network, end the broadcast, both big-endian
        assert_eq!(hex(&s), start, "net_start of {cidr}");
        assert_eq!(hex(&e), end, "net_end of {cidr}");
        assert_eq!(s.len(), e.len(), "bound lengths agree for {cidr}");
    }
}

#[tokio::test]
async fn inet_addr_bytes_matches_the_wire_format() {
    // The stale predicate pulls the raw address out of `inet` with
    // `substring(inet_send(x) FROM 5)`, which assumes the wire header is
    // exactly 4 bytes (family tag, prefix bits, CIDR flag, address length).
    // Pin that: if a Postgres upgrade reshuffled the header, every containment
    // bound would shift by a byte and silently mis-decode.
    let ctx = fresh_db().await;
    let rows: Vec<(i32, String, i32)> = sqlx::query_as(
        "SELECT family(a), encode(substring(inet_send(a) FROM 5), 'hex'), \
                octet_length(substring(inet_send(a) FROM 5)) \
         FROM (VALUES ('1.2.3.4/32'::inet), ('2001:db8::/32'::inet)) t(a) \
         ORDER BY family(a)",
    )
    .fetch_all(ctx.db.pool())
    .await
    .expect("wire format");

    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], (4, "01020304".into(), 4));
    assert_eq!(rows[1], (6, "20010db8000000000000000000000000".into(), 16));
}

#[tokio::test]
async fn stored_bounds_match_the_sql_extraction_of_the_network_column() {
    // The loader owns these columns; the SQL probe reads them. If the two ever
    // disagree by a byte, the next load silently breaks containment.
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[
            ip_net(Registry::Arin, "O", "10.0.0.0/24", "assigned", Some(256)),
            ip_net(Registry::Apnic, "O", "2001:db8::/32", "assigned", None),
        ],
        &[],
    )
    .await;
    // Compare against the exact masked/broadcast expression a backfill would use.
    let mismatched: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM nro_ip_networks \
         WHERE net_start <> substring(inet_send(network(network)) FROM 5) \
            OR net_end <> substring(inet_send(broadcast(network)) FROM 5)",
    )
    .fetch_one(ctx.db.pool())
    .await
    .expect("bounds compare");
    assert_eq!(mismatched, 0, "loader bounds must equal the SQL expression");
}

// ---- the disjointness audit -------------------------------------------------

#[tokio::test]
async fn the_overlap_audit_is_zero_for_disjoint_and_adjacent_networks() {
    // GIVEN networks that are disjoint, including pairs that merely touch
    // end-to-start (adjacency is not overlap)
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[
            ip_net(Registry::Arin, "O", "10.0.0.0/25", "assigned", Some(128)),
            ip_net(Registry::Arin, "O", "10.0.0.128/25", "assigned", Some(128)),
            ip_net(Registry::Arin, "O", "10.0.1.0/24", "assigned", Some(256)),
        ],
        &[],
    )
    .await;
    // WHEN audited
    // THEN nothing is flagged
    assert_eq!(
        nro::count_within_registry_overlaps(&ctx.db).await.unwrap(),
        0
    );
}

#[tokio::test]
async fn the_overlap_audit_detects_a_within_registry_overlap() {
    // GIVEN 10.0.0.0/24 and a smaller block with a larger start inside it —
    // the exact shape that makes the single-candidate probe answer "not
    // covered" for an address that is
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[
            ip_net(Registry::Arin, "O", "10.0.0.0/24", "assigned", Some(256)),
            ip_net(Registry::Arin, "O", "10.0.0.3/31", "assigned", Some(2)),
        ],
        &[],
    )
    .await;
    // WHEN audited
    // THEN the overlap is caught
    assert_eq!(
        nro::count_within_registry_overlaps(&ctx.db).await.unwrap(),
        1
    );
}

#[tokio::test]
async fn the_overlap_audit_ignores_cross_registry_and_cross_family_pairs() {
    // GIVEN identical ranges held by different registries, and a v4/v6 pair
    // whose byte lengths would collide if family were not partitioned on
    let ctx = fresh_db().await;
    store(
        &ctx,
        &[
            ip_net(Registry::Arin, "O", "10.0.0.0/24", "assigned", Some(256)),
            ip_net(Registry::Apnic, "O", "10.0.0.0/24", "assigned", Some(256)),
            ip_net(Registry::Arin, "O", "2001:db8::/32", "assigned", None),
        ],
        &[],
    )
    .await;
    // WHEN audited
    // THEN neither the cross-registry twin nor the other family counts
    assert_eq!(
        nro::count_within_registry_overlaps(&ctx.db).await.unwrap(),
        0
    );
}

// ---- the probe itself -------------------------------------------------------

#[tokio::test]
async fn the_btree_probe_agrees_with_gist_containment_over_an_exhaustive_sweep() {
    // GIVEN a controlled disjoint set stored through the loader, and *every*
    // address in and around it: inside each block, across the gaps between
    // them, and above the top of range.
    let ctx = fresh_db().await;
    let nets: Vec<NewIpNetwork> = [
        "10.0.0.0/28",
        "10.0.0.16/28",
        "10.0.0.32/27",
        "10.0.0.64/26",
        "10.0.1.0/24",
        "10.0.3.0/24",
    ]
    .iter()
    .map(|cidr| ip_net(Registry::Arin, "O", cidr, "assigned", None))
    .collect();
    store(&ctx, &nets, &[]).await;

    // WHEN the b-tree single-candidate probe is compared with the GiST
    // containment it replaced, over all 1028 addresses
    let (total, covered, disagree): (i64, i64, i64) = sqlx::query_as(
        "WITH sweep AS ( \
             SELECT ('10.0.0.0/32'::inet + n) AS addr FROM generate_series(0, 1023) n \
             UNION ALL \
             SELECT ('10.0.4.0/32'::inet + n) FROM generate_series(0, 3) n \
         ) \
         SELECT count(*), \
                count(*) FILTER (WHERE old_cov), \
                count(*) FILTER (WHERE old_cov IS DISTINCT FROM new_cov) \
         FROM ( \
             SELECT (EXISTS (SELECT 1 FROM nro_ip_networks n \
                            WHERE n.registry = 'arin' AND n.network >>= s.addr)) AS old_cov, \
                    (EXISTS (SELECT 1 FROM LATERAL ( \
                          SELECT b.net_end AS cand_end FROM nro_ip_networks b \
                          WHERE b.registry = 'arin' \
                            AND b.family = family(s.addr) \
                            AND b.net_start <= substring(inet_send(s.addr) FROM 5) \
                          ORDER BY b.net_start DESC LIMIT 1) c \
                          WHERE c.cand_end >= substring(inet_send(s.addr) FROM 5))) AS new_cov \
             FROM sweep s \
         ) d",
    )
    .fetch_one(ctx.db.pool())
    .await
    .expect("sweep compare");

    // THEN every address is seen, the fixture really covers the six blocks'
    // 640 addresses (so the test cannot pass against an empty table), and the
    // two probes agree everywhere.
    assert_eq!(total, 1028);
    assert_eq!(covered, 640, "fixture did not load as expected");
    assert_eq!(disagree, 0, "b-tree probe diverged from GiST containment");
}

#[tokio::test]
async fn the_btree_probe_agrees_with_gist_containment_over_an_exhaustive_v6_sweep() {
    // The v4 sweep above cannot catch a 128-bit ordering bug, and v6 is the
    // majority of the delegation table. Same shape, v6 blocks, every address
    // in and around them.
    let ctx = fresh_db().await;
    let nets: Vec<NewIpNetwork> = [
        "2001:db8:dead:beef::/126",   //  ..:00 - ..:03
        "2001:db8:dead:beef::4/126",  //  ..:04 - ..:07  (adjacent)
        "2001:db8:dead:beef::8/125",  //  ..:08 - ..:0f
        "2001:db8:dead:beef::20/124", //  ..:20 - ..:2f  (gap before it)
    ]
    .iter()
    .map(|cidr| ip_net(Registry::Apnic, "O", cidr, "assigned", None))
    .collect();
    store(&ctx, &nets, &[]).await;

    let (total, covered, disagree): (i64, i64, i64) = sqlx::query_as(
        "WITH sweep AS ( \
             SELECT ('2001:db8:dead:beef::'::inet + n) AS addr FROM generate_series(0, 63) n \
         ) \
         SELECT count(*), \
                count(*) FILTER (WHERE old_cov), \
                count(*) FILTER (WHERE old_cov IS DISTINCT FROM new_cov) \
         FROM ( \
             SELECT (EXISTS (SELECT 1 FROM nro_ip_networks n \
                            WHERE n.registry = 'apnic' AND n.network >>= s.addr)) AS old_cov, \
                    (EXISTS (SELECT 1 FROM LATERAL ( \
                          SELECT b.net_end AS cand_end FROM nro_ip_networks b \
                          WHERE b.registry = 'apnic' \
                            AND b.family = family(s.addr) \
                            AND b.net_start <= substring(inet_send(s.addr) FROM 5) \
                          ORDER BY b.net_start DESC LIMIT 1) c \
                          WHERE c.cand_end >= substring(inet_send(s.addr) FROM 5))) AS new_cov \
             FROM sweep s \
         ) d",
    )
    .fetch_one(ctx.db.pool())
    .await
    .expect("v6 sweep compare");

    // 4 + 4 + 8 + 16 covered out of the 64 swept.
    assert_eq!(total, 64);
    assert_eq!(covered, 32, "v6 fixture did not load as expected");
    assert_eq!(
        disagree, 0,
        "b-tree probe diverged from GiST containment on v6"
    );
}
