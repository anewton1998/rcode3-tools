-- Creates `geofeed_error_kind`, `geofeed_error_severity` and `geofeed_errors`:
-- one row per problem found while fetching and parsing a geofeed, keyed by the
-- RDAP *query* network the feed was reached under.
-- Design rationale (no FK, the query-network key, the code taxonomy):
-- README.md#geofeed_errors

CREATE TYPE geofeed_error_kind AS ENUM ('fetch', 'parse');

-- The warning/error vocabulary is generic, so `rdap_errors` reuses this enum too.
CREATE TYPE geofeed_error_severity AS ENUM ('warning', 'error');

CREATE TABLE geofeed_errors (
    id                  bigserial   PRIMARY KEY,
    -- The queried address this error was found under (the same value
    -- `rdap_results.address` would carry). Not an FK — see the README.
    rdap_result_address inet        NOT NULL,
    registry            rir_registry NOT NULL,
    job_id              bigint,
    -- The RDAP query network's start/end (the lookup key). Same-family and
    -- ordered, or the queried address on both sides when no network was
    -- determinable.
    query_start         inet        NOT NULL,
    query_end           inet        NOT NULL,
    geofeed_href        text        NOT NULL,
    kind                geofeed_error_kind     NOT NULL,
    severity            geofeed_error_severity NOT NULL,
    code                text        NOT NULL,
    line_number         bigint,
    field               text,
    value               text,
    detail              text        NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);

-- The public lookup: `query_start <= $1 AND query_end >= $1` (containment
-- of the queried IP in the RDAP query network). The b-tree on
-- (query_start, query_end) seeks the `<=` arm and filters the `>=` arm on
-- the index; with the same-family/ordered invariant on the stored pairs the
-- filter never discards a same-family match.
CREATE INDEX geofeed_errors_query_range_idx ON geofeed_errors (query_start, query_end);

-- Backs the per-address replace (DELETE ... WHERE rdap_result_address = $1).
CREATE INDEX geofeed_errors_result_idx ON geofeed_errors (rdap_result_address);

-- Backs the purge's per-registry sweep: the registry arm of the staleness
-- predicate is the leading column, and the containment arm probes
-- nro_ip_networks' own GiST index per candidate row.
CREATE INDEX geofeed_errors_registry_idx ON geofeed_errors (registry);
