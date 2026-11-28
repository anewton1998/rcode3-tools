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

CREATE TABLE geofeed_entries (
    id                  bigserial   PRIMARY KEY,
    rdap_result_address inet        NOT NULL REFERENCES rdap_results(address) ON DELETE CASCADE,
    prefix              inet        NOT NULL,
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
