-- Per-line geofeed entries for the `db` crate.
--
-- Each valid RFC 8805 line of a downloaded geofeed becomes one row, mapped back
-- to the `rdap_results` row whose RDAP response advertised the feed (via the
-- RFC 9877 `geofeed` link). `prefix` is the line's IP network stored as `inet`
-- (a bare address is a /32 or /128 host route), so the containment operator
-- `prefix >>= $q` answers "does this row's network equal or contain the query
-- IP/CIDR".
--
-- The same prefix may appear in many rows — once per rdap_result that advertised
-- a feed containing it (deliberate: each entry keeps its own provenance). The
-- dequeue replaces an address's whole entry set atomically with its result
-- upsert, so re-processing never duplicates within one result.
--
-- `claim` records how the line's `prefix` relates to the IP network of the RDAP
-- query that referenced the feed (the network object's start–end range), so a
-- feed that geolocates networks the querying resource does not own is visible:
--   contained            — prefix lies wholly inside the query network
--   partially_overclaimed — prefix overlaps the query network but spills outside
--   overclaimed          — prefix lies wholly outside the query network
--   not_applicable       — the referencing query is not an ip-network query (or
--                         its network range is absent/undeterminable)
-- The value is computed in Rust at store time (the query range need not be
-- CIDR-aligned, so the inet containment operators cannot express it).
--
-- `sig_claim` records how the line's `prefix` relates to the address range
-- declared by the feed's RFC 9632 RPKI signature (the `# RPKI Signature:`
-- start–end), using the same four-way partition as `claim`. It answers "is this
-- line inside the range the signature actually covers" — a line the signature
-- does not cover is `overclaimed`. When the feed is unsigned (or its signature
-- block is malformed) every line is `not_applicable`.

-- How a geofeed line's prefix relates to the referencing RDAP query network.
CREATE TYPE geofeed_claim AS ENUM (
    'contained',
    'partially_overclaimed',
    'overclaimed',
    'not_applicable'
);

CREATE TABLE geofeed_entries (
    id                  bigserial   PRIMARY KEY,
    rdap_result_address inet        NOT NULL REFERENCES rdap_results(address) ON DELETE CASCADE,
    prefix              inet        NOT NULL,
    claim               geofeed_claim NOT NULL DEFAULT 'not_applicable',
    sig_claim           geofeed_claim NOT NULL DEFAULT 'not_applicable',
    alpha2code          text,
    region              text,
    city                text,
    postal_code         text,
    line_number         bigint      NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

-- Containment queries: prefix >>= $q (also <<, <<=, >>, =). inet_ops GiST is the
-- only index that serves inet containment; a b-tree would cover only `=`.
CREATE INDEX geofeed_entries_prefix_idx ON geofeed_entries USING gist (prefix inet_ops);

-- Backs the per-result replace (DELETE ... WHERE rdap_result_address = $1) and
-- the join back to rdap_results.
CREATE INDEX geofeed_entries_result_idx ON geofeed_entries (rdap_result_address);
