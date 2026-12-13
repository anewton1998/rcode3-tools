//! Integration tests for the producer-side delegation-table loader
//! (`task_bin::nro_store`), against a real Postgres via `db::testutil`.
//!
//! These are the table-population tests that used to ride along in the enqueue
//! pipeline; they moved here when `nro-extended-stats` took ownership of the
//! reference tables and `nro-enqueue` kept only the queue. The second half
//! covers the staleness sweep and the guards that make it withhold itself.
//!
//! Note the small `FIXTURE` stream covers only three RIRs, so its sweep is
//! always `Skipped(IncompleteFeed)`; the sweep tests use the `feed` /
//! `feed_only` generators, which cover every registry on purpose.

use std::collections::HashMap;

use db::results::{Registry, all_registries};
use task_bin::nro_store::{
    self, MAX_STALE_DELETION_RATIO, RegistryStats, SkipReason, StoreError, StoreStats, SweepOutcome,
};

/// [`nro_store::store_stats`] called with the production default deletion
/// tolerance, so the many tests that are not about the tolerance itself stay
/// one line. The tolerance-specific tests call `store_stats` directly.
async fn store<R: std::io::BufRead>(
    db: &db::Db,
    reader: R,
    serial: Option<&str>,
    batch_size: usize,
) -> Result<StoreStats, StoreError> {
    nro_store::store_stats(db, reader, serial, batch_size, MAX_STALE_DELETION_RATIO).await
}

/// A stream with one of each skipped record kind plus one IPv4, one IPv6 and
/// one ASN delegation.
const FIXTURE: &str = "2|nro|20261108|775178|19821213|20261108|+0000\n\
nro|*|asn|*|117676|summary\n\
iana|ZZ|asn|0|1|20140311|reserved|ietf|iana\n\
apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|APNIC-ORG|e-stats\n\
ripencc|DE|ipv6|2001:db8::|32|20100101|assigned|RIPE-ORG|e-stats\n\
arin|US|asn|64496|5|20200102|assigned|ARIN-ORG|e-stats\n";

#[tokio::test]
async fn a_missing_snapshot_serial_stores_null_provenance() {
    // GIVEN the same stream but no snapshot serial (an unlabelled artifact)
    let ctx = db::testutil::fresh_db().await;
    // WHEN loaded
    let stats = store(&ctx.db, FIXTURE.as_bytes(), None, 4)
        .await
        .expect("store");
    // THEN the rows still land, with NULL provenance on both tables
    assert_eq!(stats.networks_upserted, 2);
    assert_eq!(stats.asns_upserted, 1);
    let hits = db::nro::networks_containing(&ctx.db, "1.0.0.5/32".parse().expect("cidr"))
        .await
        .expect("containment");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].snapshot_serial, None);
    let asns = db::nro::asns_for_org(&ctx.db, Registry::Arin, "ARIN-ORG")
        .await
        .expect("asns for org");
    assert_eq!(asns.len(), 1);
    assert_eq!(asns[0].snapshot_serial, None);
}

#[tokio::test]
async fn store_populates_the_delegation_tables() {
    // GIVEN a stream with one IPv4, one IPv6 and one ASN record
    let ctx = db::testutil::fresh_db().await;
    // WHEN loaded with a snapshot serial
    let stats = store(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 4)
        .await
        .expect("store");
    // THEN two networks and one ASN range were written, the rest skipped
    let mut expected_by_registry = HashMap::new();
    expected_by_registry.insert(
        Registry::Apnic,
        RegistryStats {
            ip_records: 1,
            ipv4_rows: 1,
            ..Default::default()
        },
    );
    expected_by_registry.insert(
        Registry::Ripencc,
        RegistryStats {
            ip_records: 1,
            ipv6_rows: 1,
            ..Default::default()
        },
    );
    expected_by_registry.insert(
        Registry::Arin,
        RegistryStats {
            asn_records: 1,
            ..Default::default()
        },
    );
    assert_eq!(
        stats,
        StoreStats {
            networks_upserted: 2,
            asns_upserted: 1,
            skipped_serial: 1,
            skipped_summary: 1,
            skipped_iana: 1,
            unparsed: 0,
            // FIXTURE covers three RIRs, so the completeness guard holds the
            // sweep back rather than deleting the other two registries' rows.
            sweep: SweepOutcome::Skipped(SkipReason::IncompleteFeed),
            by_registry: expected_by_registry,
            unknown_unparsed: 0,
            // The FIXTURE's delegations are disjoint, so the audit finds none.
            delegation_overlaps: 0,
        }
    );
    // AND the network is queryable by containment with the org + serial
    let hits = db::nro::networks_containing(&ctx.db, "1.0.0.5/32".parse().expect("cidr"))
        .await
        .expect("containment");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].registry, Registry::Apnic);
    assert_eq!(hits[0].reg_id.as_deref(), Some("APNIC-ORG"));
    assert_eq!(hits[0].snapshot_serial.as_deref(), Some("775178"));
    // AND the ASN range landed under its org
    let asns = db::nro::asns_for_org(&ctx.db, Registry::Arin, "ARIN-ORG")
        .await
        .expect("asns for org");
    assert_eq!(asns.len(), 1);
    assert_eq!((asns[0].asn_start, asns[0].asn_end), (64496, 64500));
    assert_eq!(asns[0].snapshot_serial.as_deref(), Some("775178"));
}

#[tokio::test]
async fn store_decomposes_a_non_cidr_record_into_multiple_network_rows() {
    // GIVEN a non-CIDR IPv4 record (196608 hosts)
    let ctx = db::testutil::fresh_db().await;
    let stream = "ripencc|US|ipv4|13.120.0.0|196608|19860425|assigned|RIPE-ORG|e-stats\n";
    // WHEN loaded
    let stats = store(&ctx.db, stream.as_bytes(), Some("1"), 4)
        .await
        .expect("store");
    // THEN the single record became several canonical network rows
    assert!(
        stats.networks_upserted > 1,
        "expected the non-CIDR record to decompose into >1 row, got {}",
        stats.networks_upserted
    );
    // AND the whole original range is covered by containment
    let hits = db::nro::networks_contained_by(&ctx.db, "13.120.0.0/11".parse().expect("cidr"))
        .await
        .expect("contained");
    assert_eq!(hits.len(), stats.networks_upserted as usize);
}

#[tokio::test]
async fn store_is_idempotent_across_reruns() {
    // GIVEN a snapshot already loaded
    let ctx = db::testutil::fresh_db().await;
    let first = store(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 4)
        .await
        .expect("first store");
    let nets_after_first = db::nro::count_ip_networks(&ctx.db)
        .await
        .expect("count nets");
    let asns_after_first = db::nro::count_asn_allocations(&ctx.db)
        .await
        .expect("count asns");
    // WHEN the same snapshot is loaded again
    let second = store(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 4)
        .await
        .expect("second store");
    // THEN the same rows are UPSERTed in place — no duplicates accumulate
    assert_eq!(second, first);
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db)
            .await
            .expect("count nets"),
        nets_after_first
    );
    assert_eq!(
        db::nro::count_asn_allocations(&ctx.db)
            .await
            .expect("count asns"),
        asns_after_first
    );
}

#[tokio::test]
async fn a_newer_snapshot_refreshes_the_row_in_place() {
    // GIVEN a record loaded from one snapshot
    let ctx = db::testutil::fresh_db().await;
    let old = "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|APNIC-ORG|e-stats\n";
    store(&ctx.db, old.as_bytes(), Some("100"), 4)
        .await
        .expect("first store");
    // WHEN the same network arrives with a changed status, cc and serial
    let new = "apnic|JP|ipv4|1.0.0.0|256|20110811|available|APNIC-ORG|e-stats\n";
    store(&ctx.db, new.as_bytes(), Some("200"), 4)
        .await
        .expect("second store");
    // THEN the latest state wins on the single row (still latest-state UPSERT)
    let hits = db::nro::networks_containing(&ctx.db, "1.0.0.1/32".parse().expect("cidr"))
        .await
        .expect("containment");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].status, "available");
    assert_eq!(hits[0].cc.as_deref(), Some("JP"));
    assert_eq!(hits[0].snapshot_serial.as_deref(), Some("200"));
}

#[tokio::test]
async fn store_counts_unparsed_lines_without_writing_them() {
    // GIVEN a stream of malformed and unknown-registry lines alongside one good
    // record
    let ctx = db::testutil::fresh_db().await;
    let stream = "arin|US|ipv4\n\
badreg|US|ipv4|1.0.0.0|256|20010101|assigned|x|e-stats\n\
apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|APNIC-ORG|e-stats\n";
    // WHEN loaded
    let stats = store(&ctx.db, stream.as_bytes(), Some("1"), 4)
        .await
        .expect("store");
    // THEN the bad lines are counted rather than silently dropped, and only the
    // good record wrote a row
    assert_eq!(stats.unparsed, 2);
    assert_eq!(stats.networks_upserted, 1);
    assert_eq!(db::nro::count_ip_networks(&ctx.db).await.expect("count"), 1);
}

/// Assert the per-registry breakdown reconciles with the flat counters for a
/// well-formed feed: every row counted corresponds to exactly one row
/// written, and every unparsed line is attributed either to a registry or
/// to the unknown bucket.
///
/// The pushed-vs-written divergence `StoreStats::by_registry` documents
/// cannot show up in these fixtures because none carries duplicate conflict
/// keys; `duplicate_lines_in_one_batch_push_more_rows_than_the_tables_hold`
/// pins that case separately.
fn assert_registry_totals_match_flat(stats: &StoreStats) {
    let v4: usize = stats.by_registry.values().map(|s| s.ipv4_rows).sum();
    let v6: usize = stats.by_registry.values().map(|s| s.ipv6_rows).sum();
    let asns: usize = stats.by_registry.values().map(|s| s.asn_records).sum();
    let unparsed: usize = stats.by_registry.values().map(|s| s.unparsed).sum();
    assert_eq!(
        v4 + v6,
        stats.networks_upserted,
        "per-registry network rows must sum to the flat network count"
    );
    assert_eq!(
        asns, stats.asns_upserted,
        "per-registry asn rows must sum to the flat asn count"
    );
    assert_eq!(
        unparsed + stats.unknown_unparsed,
        stats.unparsed,
        "every unparsed line must be attributed to a registry or to unknown"
    );
}

#[tokio::test]
async fn the_per_registry_breakdown_splits_every_rir() {
    // GIVEN a feed covering all five RIRs with two networks and two ASNs each
    let ctx = db::testutil::fresh_db().await;
    // WHEN loaded
    let stats = store(&ctx.db, feed(2, &[]).as_bytes(), Some("1"), 50)
        .await
        .expect("store");
    // THEN every registry reports the same share, split by resource type
    let expected = all_registries()
        .into_iter()
        .map(|registry| {
            (
                registry,
                RegistryStats {
                    ip_records: 2,
                    ipv4_rows: 2,
                    ipv6_rows: 0,
                    asn_records: 2,
                    unparsed: 0,
                },
            )
        })
        .collect::<HashMap<_, _>>();
    assert_eq!(stats.by_registry, expected);
    assert_eq!(stats.unknown_unparsed, 0);
    assert_registry_totals_match_flat(&stats);
}

#[tokio::test]
async fn a_decomposed_record_counts_its_rows_under_its_registry() {
    // GIVEN one non-CIDR IPv4 record from ripe
    let ctx = db::testutil::fresh_db().await;
    let stream = "ripencc|US|ipv4|13.120.0.0|196608|19860425|assigned|RIPE-ORG|e-stats\n";
    // WHEN loaded
    let stats = store(&ctx.db, stream.as_bytes(), Some("1"), 4)
        .await
        .expect("store");
    // THEN the feed said one record and the tables got many rows, all under
    // the one registry that minted it
    let ripe = stats
        .by_registry
        .get(&Registry::Ripencc)
        .copied()
        .expect("ripe counted");
    assert_eq!(ripe.ip_records, 1, "one source record");
    assert!(
        ripe.ipv4_rows > 1,
        "the non-CIDR record should decompose into >1 row, got {}",
        ripe.ipv4_rows
    );
    assert_eq!(ripe.ipv6_rows, 0);
    // AND the rows are exactly what the flat counter wrote
    assert_registry_totals_match_flat(&stats);
}

#[tokio::test]
async fn unparsed_lines_are_attributed_to_the_registry_they_name() {
    // GIVEN a truncated arin line, a record from an unknown registry, and
    // one good apnic record
    let ctx = db::testutil::fresh_db().await;
    let stream = "arin|US|ipv4\n\
badreg|US|ipv4|1.0.0.0|256|20010101|assigned|x|e-stats\n\
apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|APNIC-ORG|e-stats\n";
    // WHEN loaded
    let stats = store(&ctx.db, stream.as_bytes(), Some("1"), 4)
        .await
        .expect("store");
    // THEN the truncated line lands on arin, the unknown-registry line does
    // not land on any registry, and the good record is untouched by either
    let arin = stats
        .by_registry
        .get(&Registry::Arin)
        .copied()
        .expect("arin attributed");
    assert_eq!(arin.unparsed, 1, "the truncated arin line is arin's");
    assert_eq!(arin.ip_records, 0, "arin wrote nothing");
    assert_eq!(
        stats.by_registry.get(&Registry::Apnic).map(|s| s.unparsed),
        Some(0),
        "the good apnic record must not be counted as unparsed"
    );
    // AND the `badreg` line is kept apart rather than diluted into a
    // registry's numbers
    assert_eq!(stats.unknown_unparsed, 1);
    assert_eq!(stats.unparsed, 2);
    assert_registry_totals_match_flat(&stats);
}

#[tokio::test]
async fn duplicate_lines_in_one_batch_push_more_rows_than_the_tables_hold() {
    // GIVEN one batch carrying the same network twice and the same ASN start
    // twice — a feed hiccup, two spellings that collide on the conflict keys
    let ctx = db::testutil::fresh_db().await;
    let stream = "arin|US|ipv4|198.51.100.0|256|20200101|assigned|DUP|e-stats\n\
                 arin|US|ipv4|198.51.100.0|256|20200101|available|DUP|e-stats\n\
                 arin|US|asn|65000|1|20200101|assigned|DUP|e-stats\n\
                 arin|US|asn|65000|9|20200101|assigned|DUP|e-stats\n";
    // WHEN the whole stream goes through as a single batch
    let stats = store(&ctx.db, stream.as_bytes(), Some("1"), 100)
        .await
        .expect("store");
    // THEN the per-registry counts report what the feed *pushed* while the
    // flat counters report what the tables *hold*. This is the divergence
    // `StoreStats::by_registry` documents, pinned so a future "fix" that
    // made the two agree cannot silently invalidate that documentation.
    let arin = stats.by_registry[&Registry::Arin];
    assert_eq!(arin.ipv4_rows, 2, "both network pushes are counted");
    assert_eq!(arin.asn_records, 2, "both asn pushes are counted");
    assert_eq!(
        stats.networks_upserted, 1,
        "the duplicate network collapsed"
    );
    assert_eq!(stats.asns_upserted, 1, "the duplicate asn collapsed");
    // AND the collapse is keep-last, matching the queue's last-write-wins
    let hits = db::nro::networks_containing(&ctx.db, "198.51.100.1/32".parse().expect("cidr"))
        .await
        .expect("containment");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].status, "available", "the later line won the row");
    let asns = db::nro::asns_for_org(&ctx.db, Registry::Arin, "DUP")
        .await
        .expect("asns for org");
    assert_eq!(asns.len(), 1);
    assert_eq!((asns[0].asn_start, asns[0].asn_end), (65000, 65008));
}

#[tokio::test]
async fn the_per_registry_breakdown_is_stable_across_reruns() {
    // GIVEN a mixed v4/v6 feed already loaded
    let ctx = db::testutil::fresh_db().await;
    let stream = feed(
        1,
        &["apnic|DE|ipv6|2001:db8::|32|20100101|assigned|V6-ORG|e-stats"],
    );
    let first = store(&ctx.db, stream.as_bytes(), Some("1"), 50)
        .await
        .expect("first store");
    // THEN the families split where they should: ripe/arin/lacnic/afrinic are
    // v4-only, apnic carries the extra v6 record
    assert_eq!(
        first.by_registry[&Registry::Apnic].ipv6_rows,
        1,
        "apnic owns the v6 record"
    );
    assert_eq!(
        first.by_registry[&Registry::Apnic].ip_records,
        2,
        "apnic saw the v4 and the v6 record"
    );
    for registry in [
        Registry::Arin,
        Registry::Ripencc,
        Registry::Lacnic,
        Registry::Afrinic,
    ] {
        assert_eq!(
            first.by_registry[&registry].ipv6_rows, 0,
            "{registry} should have no v6 rows"
        );
    }
    assert_registry_totals_match_flat(&first);

    // WHEN the same snapshot is loaded again
    let second = store(&ctx.db, stream.as_bytes(), Some("1"), 50)
        .await
        .expect("second store");
    // THEN the breakdown is identical — it counts what the feed carried, not
    // what changed on disk
    assert_eq!(second.by_registry, first.by_registry);
    assert_eq!(second.unknown_unparsed, first.unknown_unparsed);
}

#[tokio::test]
async fn batch_size_does_not_change_the_final_state() {
    // GIVEN the same stream loaded twice into one database with different
    // batch sizes
    let ctx = db::testutil::fresh_db().await;
    let small = store(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 1)
        .await
        .expect("batch 1");
    let nets_small = db::nro::count_ip_networks(&ctx.db)
        .await
        .expect("count nets");
    let asns_small = db::nro::count_asn_allocations(&ctx.db)
        .await
        .expect("count asns");

    let large = store(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 1000)
        .await
        .expect("batch 1000");

    // THEN the counts and the stored rows match — batching is a transaction
    // boundary, not a semantic one
    assert_eq!(large, small);
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db)
            .await
            .expect("count nets"),
        nets_small
    );
    assert_eq!(
        db::nro::count_asn_allocations(&ctx.db)
            .await
            .expect("count asns"),
        asns_small
    );
}

#[tokio::test]
async fn an_empty_stream_writes_nothing() {
    // GIVEN an empty stream
    let ctx = db::testutil::fresh_db().await;
    // WHEN loaded
    let stats = store(&ctx.db, "".as_bytes(), Some("1"), 4)
        .await
        .expect("store");
    // THEN nothing is counted, nothing is written, and the sweep refuses: an
    // empty load touches no registry, so it must never be read as
    // "everything else in the tables is stale"
    assert_eq!(
        stats,
        StoreStats {
            sweep: SweepOutcome::Skipped(SkipReason::IncompleteFeed),
            ..StoreStats::default()
        }
    );
    assert_eq!(db::nro::count_ip_networks(&ctx.db).await.expect("count"), 0);
    assert_eq!(
        db::nro::count_asn_allocations(&ctx.db)
            .await
            .expect("count"),
        0
    );
}

#[tokio::test]
async fn a_zero_batch_size_is_clamped_not_fatal() {
    // GIVEN a zero batch size (the CLI rejects it, but the function is public)
    let ctx = db::testutil::fresh_db().await;
    // WHEN loaded
    let stats = store(&ctx.db, FIXTURE.as_bytes(), Some("1"), 0)
        .await
        .expect("store");
    // THEN it behaves like a batch of one
    let one = store(&ctx.db, FIXTURE.as_bytes(), Some("1"), 1)
        .await
        .expect("store with batch 1");
    assert_eq!(stats, one);
}

#[tokio::test]
async fn a_read_failure_mid_stream_is_a_read_error_and_flushes_nothing() {
    // GIVEN a stream that yields one record then fails on the next read, with
    // a batch size that would not have flushed that record yet
    let ctx = db::testutil::fresh_db().await;
    let good = "apnic|AU|ipv4|1.0.0.0|256|20110811|assigned|APNIC-ORG|e-stats\n";
    let failing = std::io::BufReader::new(FailAfter::new(good, 1));
    // WHEN loaded
    let err = store(&ctx.db, failing, Some("1"), 4)
        .await
        .expect_err("a failing reader must fail the load");
    // THEN the I/O error surfaces as StoreError::Read rather than being
    // swallowed, and the un-flushed buffered row was never written
    assert!(
        matches!(err, StoreError::Read(_)),
        "expected StoreError::Read, got {err:?}"
    );
    assert_eq!(db::nro::count_ip_networks(&ctx.db).await.expect("count"), 0);
}

/// A [`std::io::Read`] that serves `good` for `reads_allowed` reads, then
/// fails every read afterwards — a truncated or dropped stream.
struct FailAfter {
    good: std::io::Cursor<Vec<u8>>,
    reads_allowed: usize,
}

impl FailAfter {
    fn new(good: &str, reads_allowed: usize) -> Self {
        Self {
            good: std::io::Cursor::new(good.as_bytes().to_vec()),
            reads_allowed,
        }
    }
}

impl std::io::Read for FailAfter {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.reads_allowed == 0 {
            return Err(std::io::Error::other("simulated mid-stream failure"));
        }
        self.reads_allowed -= 1;
        std::io::Read::read(&mut self.good, buf)
    }
}

// --- the staleness sweep and its guards ------------------------------------

/// One registry's lines: `nets` IPv4 /24s under `net_prefix` (its **first
/// octet**, so the blocks land as `<prefix>.<rir-index>.<n>.0`) and `asns`
/// single-AS records starting at `asn_base`.
///
/// Blocks and AS numbers are derived from the registry's index in
/// `all_registries()`, so a registry always owns the same resources no
/// matter which subset — or which counts — a given load emits. That is what
/// makes "absent from this feed" a meaningful staleness signal.
fn registry_lines_at(
    registry: Registry,
    nets: usize,
    asns: usize,
    net_prefix: &str,
    asn_base: i64,
) -> String {
    let idx = all_registries()
        .iter()
        .position(|r| *r == registry)
        .expect("a known RIR");
    let reg = registry.as_ref();
    let mut s = String::new();
    for n in 0..nets {
        s.push_str(&format!(
            "{reg}|US|ipv4|{net_prefix}.{idx}.{n}.0|256|20200101|assigned|ORG-{idx}|e-stats\n"
        ));
    }
    for n in 0..asns {
        s.push_str(&format!(
            "{reg}|US|asn|{}|1|20200101|assigned|ORG-{idx}|e-stats\n",
            asn_base + idx as i64 * 100 + n as i64
        ));
    }
    s
}

/// [`registry_lines_at`] in the default `10.x.y.0` / ASNs-from-1000 space.
fn registry_lines(registry: Registry, nets: usize, asns: usize) -> String {
    registry_lines_at(registry, nets, asns, "10", 1_000)
}
/// A feed covering `allowed` registries: `per_registry` IPv4 /24s and
/// `per_registry` single-AS records each, plus `extra` lines appended
/// verbatim (present only in this load).
fn feed_only(allowed: &[Registry], per_registry: usize, extra: &[&str]) -> String {
    let mut s: String = allowed
        .iter()
        .map(|registry| registry_lines(*registry, per_registry, per_registry))
        .collect();
    for line in extra {
        s.push_str(line);
        s.push('\n');
    }
    s
}

/// [`feed_only`] over all five RIRs.
fn feed(per_registry: usize, extra: &[&str]) -> String {
    feed_only(&all_registries(), per_registry, extra)
}

/// All five RIRs with the network and ASN counts chosen independently, so a
/// test can leave one table whole while making the other stale. The volume
/// guard is evaluated per table, and that asymmetry is what proves it is not
/// just reading one table's numbers.
fn feed_mixed(nets: usize, asns: usize) -> String {
    all_registries()
        .into_iter()
        .map(|registry| registry_lines(registry, nets, asns))
        .collect()
}

/// All five RIRs on resources **disjoint** from [`feed`]'s — `172.x.y.0`
/// blocks and ASNs in the 600000s — so a load built from it vouches for
/// none of the rows an earlier [`feed`] wrote. This is what pins the blast
/// radius of a wide tolerance: every stored row becomes a deletion candidate.
fn feed_disjoint(per_registry: usize) -> String {
    all_registries()
        .into_iter()
        .map(|registry| registry_lines_at(registry, per_registry, per_registry, "172", 600_000))
        .collect()
}

#[tokio::test]
async fn sweep_retires_rows_absent_from_the_new_snapshot() {
    // GIVEN a snapshot covering all five RIRs plus one extra arin network
    let ctx = db::testutil::fresh_db().await;
    let first = feed(
        20,
        &["arin|US|ipv4|10.99.0.0|256|20200101|assigned|GHOST|e-stats"],
    );
    store(&ctx.db, first.as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        101
    );

    // WHEN the next snapshot arrives without that network
    let stats = store(&ctx.db, feed(20, &[]).as_bytes(), Some("200"), 50)
        .await
        .expect("second store");

    // THEN the sweep retires exactly the row the snapshot left out
    assert_eq!(
        stats.sweep,
        SweepOutcome::Executed {
            networks: 1,
            asns: 0
        }
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        100
    );
    let ghost = db::nro::networks_containing(&ctx.db, "10.99.0.1/32".parse().expect("cidr"))
        .await
        .expect("containment");
    assert!(ghost.is_empty(), "the de-allocated network should be gone");
}

#[tokio::test]
async fn sweep_retires_an_asn_ghost_left_by_a_registry_transfer() {
    // GIVEN AS 12345 held by arin, in a feed that covers every RIR
    let ctx = db::testutil::fresh_db().await;
    let first = feed(
        20,
        &["arin|US|asn|12345|1|20200101|assigned|TRANSFERRED|e-stats"],
    );
    store(&ctx.db, first.as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    assert_eq!(
        db::nro::count_asn_allocations(&ctx.db)
            .await
            .expect("count"),
        101
    );

    // WHEN a later snapshot holds the same AS under ripe instead
    let second = feed(
        20,
        &["ripencc|US|asn|12345|1|20200101|assigned|NEWHOLDER|e-stats"],
    );
    let stats = store(&ctx.db, second.as_bytes(), Some("200"), 50)
        .await
        .expect("second store");

    // THEN the old registry's row is retired, so the AS has one holder again
    assert_eq!(
        stats.sweep,
        SweepOutcome::Executed {
            networks: 0,
            asns: 1
        }
    );
    let old = db::nro::asns_for_org(&ctx.db, Registry::Arin, "TRANSFERRED")
        .await
        .expect("old holder");
    assert!(old.is_empty(), "arin should no longer claim AS 12345");
    let now = db::nro::asns_for_org(&ctx.db, Registry::Ripencc, "NEWHOLDER")
        .await
        .expect("new holder");
    assert_eq!(now.len(), 1);
}

#[tokio::test]
async fn sweep_is_skipped_when_the_feed_has_no_serial() {
    // GIVEN a table written with a serial
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    let before = db::nro::count_ip_networks(&ctx.db).await.expect("count");

    // WHEN a serial-less load runs
    let stats = store(&ctx.db, feed(20, &[]).as_bytes(), None, 50)
        .await
        .expect("second store");

    // THEN it stands down rather than treating every serial-bearing row as
    // stale (which is what `IS DISTINCT FROM NULL` would mean)
    assert_eq!(stats.sweep, SweepOutcome::Skipped(SkipReason::NoSerial));
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        before
    );
}

#[tokio::test]
async fn sweep_is_skipped_when_the_serial_goes_backwards() {
    // GIVEN a table at serial 200
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("200"), 50)
        .await
        .expect("first store");

    // WHEN an older snapshot arrives carrying a network the newer one lacks
    let replay = feed(
        20,
        &["arin|US|ipv4|10.99.0.0|256|20200101|assigned|OLD|e-stats"],
    );
    let stats = store(&ctx.db, replay.as_bytes(), Some("100"), 50)
        .await
        .expect("replayed store");

    // THEN the sweep refuses: deleting on the old file's silence would remove
    // rows the newer snapshot still vouches for
    assert_eq!(
        stats.sweep,
        SweepOutcome::Skipped(SkipReason::SerialBackwards)
    );
    // AND the replayed row itself was still UPSERTed before the guard ran
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        101
    );
}

#[tokio::test]
async fn sweep_is_skipped_when_a_registry_is_missing() {
    // GIVEN a table covering all five RIRs
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    let before = db::nro::count_ip_networks(&ctx.db).await.expect("count");
    let afrinic_before = db::nro::networks_for_org(&ctx.db, Registry::Afrinic, "ORG-4")
        .await
        .expect("afrinic networks")
        .len();
    assert_eq!(afrinic_before, 20, "afrinic starts populated");

    // WHEN a load with a *newer* serial never mentions afrinic at all
    let four = [
        Registry::Arin,
        Registry::Ripencc,
        Registry::Apnic,
        Registry::Lacnic,
    ];
    let stats = store(
        &ctx.db,
        feed_only(&four, 20, &[]).as_bytes(),
        Some("200"),
        50,
    )
    .await
    .expect("partial store");

    // THEN the missing registry's rows survive the partial feed
    assert_eq!(
        stats.sweep,
        SweepOutcome::Skipped(SkipReason::IncompleteFeed)
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        before
    );
    assert_eq!(
        db::nro::networks_for_org(&ctx.db, Registry::Afrinic, "ORG-4")
            .await
            .expect("afrinic networks")
            .len(),
        afrinic_before
    );
}

#[tokio::test]
async fn sweep_is_skipped_when_the_deletion_volume_is_too_high() {
    // GIVEN a full five-registry snapshot
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    let before = db::nro::count_ip_networks(&ctx.db).await.expect("count");

    // WHEN the next snapshot covers every RIR but almost none of their rows
    // (95% of the table would go)
    let stats = store(&ctx.db, feed(1, &[]).as_bytes(), Some("200"), 50)
        .await
        .expect("small store");

    // THEN the volume guard stands down instead of gutting the table
    assert_eq!(
        stats.sweep,
        SweepOutcome::Skipped(SkipReason::DeletionVolume)
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        before
    );
}

#[tokio::test]
async fn an_empty_stream_with_a_serial_does_not_empty_the_tables() {
    // GIVEN a populated table
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    let before = db::nro::count_ip_networks(&ctx.db).await.expect("count");

    // WHEN an empty stream arrives with a fresh serial
    let stats = store(&ctx.db, "".as_bytes(), Some("200"), 50)
        .await
        .expect("empty store");

    // THEN the completeness guard catches it: nothing was touched
    assert_eq!(
        stats.sweep,
        SweepOutcome::Skipped(SkipReason::IncompleteFeed)
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        before
    );
}

#[tokio::test]
async fn a_repeated_snapshot_sweeps_nothing() {
    // GIVEN a snapshot already loaded
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    let before = db::nro::count_ip_networks(&ctx.db).await.expect("count");

    // WHEN the very same snapshot is loaded again under the same serial
    let stats = store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("second store");

    // THEN the sweep runs and finds nothing to retire — every row carries
    // this serial
    assert_eq!(
        stats.sweep,
        SweepOutcome::Executed {
            networks: 0,
            asns: 0
        }
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        before
    );
}

#[tokio::test]
async fn the_first_ever_load_sweeps_nothing() {
    // GIVEN an empty database
    let ctx = db::testutil::fresh_db().await;

    // WHEN the first snapshot is loaded
    let stats = store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");

    // THEN the sweep runs against an empty candidate set rather than
    // mistaking the empty tables for a reason to stand down
    assert_eq!(
        stats.sweep,
        SweepOutcome::Executed {
            networks: 0,
            asns: 0
        }
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        100
    );
}

#[tokio::test]
async fn a_non_numeric_serial_against_numeric_data_is_backwards() {
    // GIVEN a table carrying a numeric serial
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    let before = db::nro::count_ip_networks(&ctx.db).await.expect("count");

    // WHEN a load arrives whose serial is not a number, so the direction
    // relative to the stored data cannot be established
    let stats = store(&ctx.db, feed(20, &[]).as_bytes(), Some("not-a-serial"), 50)
        .await
        .expect("second store");

    // THEN it refuses rather than guess: an unknowable direction over a
    // destructive delete is unsafe
    assert_eq!(
        stats.sweep,
        SweepOutcome::Skipped(SkipReason::SerialBackwards)
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        before
    );
}

#[tokio::test]
async fn a_serial_bearing_sweep_retires_serial_less_ghosts() {
    // GIVEN a snapshot loaded *without* a serial, plus one extra network
    let ctx = db::testutil::fresh_db().await;
    let first = feed(
        20,
        &["arin|US|ipv4|10.99.0.0|256|20200101|assigned|GHOST|e-stats"],
    );
    store(&ctx.db, first.as_bytes(), None, 50)
        .await
        .expect("serial-less store");
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        101
    );

    // WHEN a serial-bearing snapshot arrives that lacks the ghost
    let stats = store(&ctx.db, feed(20, &[]).as_bytes(), Some("200"), 50)
        .await
        .expect("second store");

    // THEN the NULL-serial ghost is retired too: `IS DISTINCT FROM` counts a
    // row with no serial as "not written by this snapshot", which is exactly
    // the semantics a serial-less load's leftovers need
    assert_eq!(
        stats.sweep,
        SweepOutcome::Executed {
            networks: 1,
            asns: 0
        }
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        100
    );
    let ghost = db::nro::networks_contained_by(&ctx.db, "10.99.0.0/24".parse().expect("cidr"))
        .await
        .expect("containment");
    assert!(ghost.is_empty(), "the serial-less ghost should be gone");
}

#[tokio::test]
async fn the_volume_guard_is_evaluated_per_table() {
    // GIVEN a full snapshot, equal networks and ASNs
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    let nets_before = db::nro::count_ip_networks(&ctx.db).await.expect("nets");
    let asns_before = db::nro::count_asn_allocations(&ctx.db).await.expect("asns");

    // WHEN the next snapshot keeps every network but almost every ASN: the
    // network table has nothing stale, the ASN table is 95% stale
    let stats = store(&ctx.db, feed_mixed(20, 1).as_bytes(), Some("200"), 50)
        .await
        .expect("mixed store");

    // THEN the ASN table's volume trips the guard on its own, and neither
    // table is touched
    assert_eq!(
        stats.sweep,
        SweepOutcome::Skipped(SkipReason::DeletionVolume)
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("nets"),
        nets_before
    );
    assert_eq!(
        db::nro::count_asn_allocations(&ctx.db).await.expect("asns"),
        asns_before
    );
}

#[tokio::test]
async fn a_raised_tolerance_lets_a_bulk_deletion_through() {
    // GIVEN a full snapshot, and the same 95%-stale follow-up that the
    // default 5% tolerance refuses
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        100
    );

    // WHEN the same load runs with the tolerance raised past the 95% share
    let stats = nro_store::store_stats(&ctx.db, feed(1, &[]).as_bytes(), Some("200"), 50, 0.96)
        .await
        .expect("raised-tolerance store");

    // THEN the sweep runs and retires the bulk of both tables, proving the
    // configured value reaches the guard rather than the constant being fixed
    assert_eq!(
        stats.sweep,
        SweepOutcome::Executed {
            networks: 95,
            asns: 95
        }
    );
    assert_eq!(db::nro::count_ip_networks(&ctx.db).await.expect("count"), 5);
    assert_eq!(
        db::nro::count_asn_allocations(&ctx.db)
            .await
            .expect("count"),
        5
    );
}

#[tokio::test]
async fn a_zero_tolerance_retires_nothing() {
    // GIVEN a populated table
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    let before = db::nro::count_ip_networks(&ctx.db).await.expect("count");

    // WHEN a load with a zero tolerance runs — the "disable the sweep"
    // setting, where any stale row at all trips the guard
    let stats = nro_store::store_stats(&ctx.db, feed(19, &[]).as_bytes(), Some("200"), 50, 0.0)
        .await
        .expect("zero-tolerance store");

    // THEN nothing is deleted: the default 0.05 would have let those rows
    // go (0.05 > 0.05 is false), so 0.0 is strictly stricter than the
    // default rather than merely equal to it at this share
    assert_eq!(
        stats.sweep,
        SweepOutcome::Skipped(SkipReason::DeletionVolume)
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        before
    );
}

#[tokio::test]
async fn a_full_tolerance_lets_a_disjoint_snapshot_replace_the_whole_table() {
    // GIVEN a snapshot at serial 100
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        100
    );

    // WHEN a five-registry snapshot sharing *no* resource with it arrives at
    // a newer serial, with the tolerance set to 1.0
    let stats = nro_store::store_stats(&ctx.db, feed_disjoint(20).as_bytes(), Some("200"), 50, 1.0)
        .await
        .expect("disjoint store");

    // THEN every row the new snapshot does not vouch for is retired — the
    // full blast radius a `1.0` tolerance permits, pinned at the level where
    // an operator's flag choice actually bites
    assert_eq!(
        stats.sweep,
        SweepOutcome::Executed {
            networks: 100,
            asns: 100
        }
    );
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        100
    );
    let gone = db::nro::networks_contained_by(&ctx.db, "10.0.0.0/24".parse().expect("cidr"))
        .await
        .expect("containment");
    assert!(gone.is_empty(), "the original block should be retired");
}

#[tokio::test]
async fn the_default_tolerance_refuses_the_same_disjoint_snapshot() {
    // GIVEN the same starting point as the 1.0 blast-radius test
    let ctx = db::testutil::fresh_db().await;
    store(&ctx.db, feed(20, &[]).as_bytes(), Some("100"), 50)
        .await
        .expect("first store");

    // WHEN the identical disjoint load runs at the default tolerance
    let stats = store(&ctx.db, feed_disjoint(20).as_bytes(), Some("200"), 50)
        .await
        .expect("default-tolerance disjoint store");

    // THEN the volume guard refuses — 100 of 200 rows stale is 50%, far
    // over 5%. Same input as the test above, different ratio, opposite
    // outcome: that contrast is what makes the 1.0 result a proof rather
    // than a tautology.
    assert_eq!(
        stats.sweep,
        SweepOutcome::Skipped(SkipReason::DeletionVolume)
    );
    // AND the rows the new snapshot does not vouch for survive: the 100
    // original ones plus the 100 the load itself UPSERTed
    assert_eq!(
        db::nro::count_ip_networks(&ctx.db).await.expect("count"),
        200
    );
    let still_there = db::nro::networks_contained_by(&ctx.db, "10.0.0.0/24".parse().expect("cidr"))
        .await
        .expect("containment");
    assert_eq!(still_there.len(), 1, "the original block should survive");
}
