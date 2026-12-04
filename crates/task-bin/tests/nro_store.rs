//! Integration tests for the producer-side delegation-table loader
//! (`task_bin::nro_store`), against a real Postgres via `db::testutil`.
//!
//! These are the table-population tests that used to ride along in the enqueue
//! pipeline; they moved here when `nro-extended-stats` took ownership of the
//! reference tables and `nro-enqueue` kept only the queue.

use db::results::Registry;
use task_bin::nro_store::{self, StoreError, StoreStats};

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
    let stats = nro_store::store_stats(&ctx.db, FIXTURE.as_bytes(), None, 4)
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
    let stats = nro_store::store_stats(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 4)
        .await
        .expect("store");
    // THEN two networks and one ASN range were written, the rest skipped
    assert_eq!(
        stats,
        StoreStats {
            networks_upserted: 2,
            asns_upserted: 1,
            skipped_serial: 1,
            skipped_summary: 1,
            skipped_iana: 1,
            unparsed: 0,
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
    let stats = nro_store::store_stats(&ctx.db, stream.as_bytes(), Some("1"), 4)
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
    let first = nro_store::store_stats(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 4)
        .await
        .expect("first store");
    let nets_after_first = db::nro::count_ip_networks(&ctx.db)
        .await
        .expect("count nets");
    let asns_after_first = db::nro::count_asn_allocations(&ctx.db)
        .await
        .expect("count asns");
    // WHEN the same snapshot is loaded again
    let second = nro_store::store_stats(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 4)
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
    nro_store::store_stats(&ctx.db, old.as_bytes(), Some("100"), 4)
        .await
        .expect("first store");
    // WHEN the same network arrives with a changed status, cc and serial
    let new = "apnic|JP|ipv4|1.0.0.0|256|20110811|available|APNIC-ORG|e-stats\n";
    nro_store::store_stats(&ctx.db, new.as_bytes(), Some("200"), 4)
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
    let stats = nro_store::store_stats(&ctx.db, stream.as_bytes(), Some("1"), 4)
        .await
        .expect("store");
    // THEN the bad lines are counted rather than silently dropped, and only the
    // good record wrote a row
    assert_eq!(stats.unparsed, 2);
    assert_eq!(stats.networks_upserted, 1);
    assert_eq!(db::nro::count_ip_networks(&ctx.db).await.expect("count"), 1);
}

#[tokio::test]
async fn batch_size_does_not_change_the_final_state() {
    // GIVEN the same stream loaded twice into one database with different
    // batch sizes
    let ctx = db::testutil::fresh_db().await;
    let small = nro_store::store_stats(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 1)
        .await
        .expect("batch 1");
    let nets_small = db::nro::count_ip_networks(&ctx.db)
        .await
        .expect("count nets");
    let asns_small = db::nro::count_asn_allocations(&ctx.db)
        .await
        .expect("count asns");

    let large = nro_store::store_stats(&ctx.db, FIXTURE.as_bytes(), Some("775178"), 1000)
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
    let stats = nro_store::store_stats(&ctx.db, "".as_bytes(), Some("1"), 4)
        .await
        .expect("store");
    // THEN nothing is counted and nothing is written
    assert_eq!(stats, StoreStats::default());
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
    let stats = nro_store::store_stats(&ctx.db, FIXTURE.as_bytes(), Some("1"), 0)
        .await
        .expect("store");
    // THEN it behaves like a batch of one
    let one = nro_store::store_stats(&ctx.db, FIXTURE.as_bytes(), Some("1"), 1)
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
    let err = nro_store::store_stats(&ctx.db, failing, Some("1"), 4)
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
