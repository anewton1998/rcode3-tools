-- Creates `geofeed_entries`: one row per valid RFC 8805 line of a downloaded
-- geofeed, mapped back to the `rdap_results` row that advertised the feed.
-- Design rationale (the claim axes, the country CHECK, index layout):
-- README.md#geofeed_entries

CREATE TABLE geofeed_entries (
    id                  bigserial   PRIMARY KEY,
    rdap_result_address inet        NOT NULL REFERENCES rdap_results(address) ON DELETE CASCADE,
    prefix              inet        NOT NULL,
    claim               geofeed_claim NOT NULL DEFAULT 'not_applicable',
    sig_claim           geofeed_claim NOT NULL DEFAULT 'not_applicable',
    alpha2code          text CHECK (alpha2code IS NULL OR (alpha2code COLLATE "C") ~ '^[A-Z]{2}$'),  -- exactly two ASCII A-Z; NULL means the line declared no country
    region              text,
    city                text,
    postal_code         text,
    line_number         bigint      NOT NULL,
    -- A line that failed strict RFC 8805 validation but was accepted after a
    -- recoverable repair; the stored geo fields hold the *repaired* values.
    repaired            boolean     NOT NULL DEFAULT false,
    created_at          timestamptz NOT NULL DEFAULT now()
);

-- Containment queries: prefix >>= $q (also <<, <<=, >>, =). inet_ops GiST is the
-- only index that serves inet containment; a b-tree would cover only `=`.
CREATE INDEX geofeed_entries_prefix_idx ON geofeed_entries USING gist (prefix inet_ops);

-- Backs the per-result replace (DELETE ... WHERE rdap_result_address = $1) and
-- the join back to rdap_results.
CREATE INDEX geofeed_entries_result_idx ON geofeed_entries (rdap_result_address);

-- Keyset pagination over the contained set: rows come out already in
-- `ORDER BY prefix, id`, so the listing reads stream off the index with no
-- blocking sort, and the partial predicate keeps the index small.
CREATE INDEX geofeed_entries_contained_prefix_idx
    ON geofeed_entries (prefix, id) WHERE claim = 'contained';

-- Country-scoped listing of the contained set (`alpha2code = $1 [AND prefix >
-- $2] ORDER BY prefix, id`), and an index-only scan for `list_countries`. The
-- `IS NOT NULL` arm keeps un-geolocated lines out of the index entirely.
CREATE INDEX geofeed_entries_country_contained_idx
    ON geofeed_entries (alpha2code, prefix, id)
    WHERE claim = 'contained' AND alpha2code IS NOT NULL;
