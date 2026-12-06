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
--
-- `alpha2code` is stored as exactly two ASCII `A-Z` bytes, or NULL when the line
-- declared no country. RFC 8805 §2.1.1.2 accepts the code case-insensitively,
-- so a feed may write `us` where another writes `US`; folding to one case keeps
-- them the same country rather than two silently distinct ones, and
-- `db::geofeed::replace_entries` applies that fold on every write.
--
-- The CHECK pins the *shape* as well as the case, which is what makes the
-- country index and `list_countries` trustworthy: an uppercase-but-bogus value
-- (`USA`, `D1`, `DÉ`) or the empty string would otherwise index, and
-- `list_countries` would report it as a country. The regex is matched under
-- `COLLATE "C"` so `[A-Z]` means bytes 0x41-0x5A regardless of the database's
-- default collation — a locale-dependent range here would make the constraint
-- mean different things in different databases.
--
-- Note the fold is ASCII-only (`to_ascii_uppercase`), so a non-ASCII value is
-- left as written and then rejected by the CHECK. That fails the whole
-- `UNNEST` batch, not just the offending row: unreachable through the task
-- pipeline, whose validator rejects non-ASCII first, but a caller of the public
-- `replace_entries` should validate before calling.

-- `repaired` marks a line that failed strict RFC 8805 validation but was
-- accepted after a recoverable-error repair by the validator: a `_` used for
-- `-` in the region, a bare two-letter subdivision prefixed with the line's
-- own country, a region duplicating the country dropped, or a whole-line
-- quote stripped. The stored geo fields hold the *repaired* values; the raw
-- feed bytes remain on `rdap_results.geofeed_csv` for audit.

-- The `geofeed_claim` enum this table uses is created in the preceding migration
-- (20261116), which is the first one to need it.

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
    repaired            boolean     NOT NULL DEFAULT false,
    created_at          timestamptz NOT NULL DEFAULT now()
);

-- Containment queries: prefix >>= $q (also <<, <<=, >>, =). inet_ops GiST is the
-- only index that serves inet containment; a b-tree would cover only `=`.
CREATE INDEX geofeed_entries_prefix_idx ON geofeed_entries USING gist (prefix inet_ops);

-- Backs the per-result replace (DELETE ... WHERE rdap_result_address = $1) and
-- the join back to rdap_results.
CREATE INDEX geofeed_entries_result_idx ON geofeed_entries (rdap_result_address);

-- Keyset pagination over the contained set. A b-tree on (prefix, id) restricted
-- to `claim = 'contained'` yields rows already in `ORDER BY prefix, id` order,
-- so the contained-listing reads can stream straight off the index with no
-- blocking sort. The partial predicate keeps the index small (contained rows
-- only) and lets the `prefix > $cursor` seek land on the leading column.
--
-- `id` belongs in the key: `DISTINCT ON (prefix) ... ORDER BY prefix, id` needs
-- both columns to be index-satisfiable. A `(prefix)`-only index supplies prefix
-- order but leaves rows arbitrary within each prefix, so the `id` tiebreak would
-- reintroduce the sort this index exists to avoid.
--
-- Caveat: the registry-filtered listing still walks contained prefixes across all
-- registries, because `registry` lives on `rdap_results` and is not a column of
-- this index. Making that read optimal would need `registry` denormalised here and
-- a `(registry, prefix)` key.
--
-- This stays out of the containment path's way: `prefix >>= $q` is served only by
-- the GiST `inet_ops` index above, since a b-tree answers only `=`/`<`/`>` and
-- ordered scans.
CREATE INDEX geofeed_entries_contained_prefix_idx
    ON geofeed_entries (prefix, id) WHERE claim = 'contained';

-- Country-scoped listing of the contained set: `WHERE claim = 'contained' AND
-- alpha2code = $1 [AND prefix > $2] ORDER BY prefix, id LIMIT $3`.
--
-- Same shape as the index above, with the equality column in front: `alpha2code`
-- leads so the country filter is an index seek, `prefix` follows so the keyset
-- cursor and the ORDER BY are both satisfied by index order, and `id` completes
-- the key so `DISTINCT ON (prefix)`'s tiebreak needs no blocking sort.
--
-- This index also serves `list_countries` as an index-only scan: the distinct
-- `(alpha2code, prefix)` pairs it folds are exactly the index's leading
-- columns, so with the visibility map caught up (autovacuum) the query reads no
-- heap pages at all.
--
-- `alpha2code IS NOT NULL` is part of the partial predicate to keep un-geolocated
-- lines out of the index entirely — they can never satisfy `= $1`, and
-- `list_countries` filters them out anyway. The planner still matches the
-- equality against this index, since `alpha2code = $1` implies `IS NOT NULL`
-- (verified under both custom and forced-generic plans).
CREATE INDEX geofeed_entries_country_contained_idx
    ON geofeed_entries (alpha2code, prefix, id)
    WHERE claim = 'contained' AND alpha2code IS NOT NULL;
