-- Creates `rdap_error_kind` and `rdap_errors`: one row per problem found while
-- running the RDAP query that fronts a geofeed (transport / status / parse),
-- keyed by the DELEGATED network the query targeted.
-- Design rationale (why separate from geofeed_errors, the delegated-range key,
-- the code taxonomy): README.md#rdap_errors

CREATE TYPE rdap_error_kind AS ENUM ('transport', 'status', 'parse');

CREATE TABLE rdap_errors (
    id                  bigserial   PRIMARY KEY,
    -- The queried address this error was found under (the same value
    -- `rdap_results.address` would carry). Not an FK — see the README.
    rdap_result_address inet        NOT NULL,
    registry            rir_registry NOT NULL,
    job_id              bigint,
    -- The delegated network's start/end (the lookup key). Same-family and
    -- ordered, or the queried address on both sides when the block size
    -- was unparseable.
    query_start         inet        NOT NULL,
    query_end           inet        NOT NULL,
    kind                rdap_error_kind     NOT NULL,
    -- Reuses the geofeed severity enum: the warning/error vocabulary is generic,
    -- so no `rdap_error_severity` type is minted.
    severity            geofeed_error_severity NOT NULL,
    code                text        NOT NULL,
    detail              text        NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    -- The lookup design depends on every stored (query_start, query_end) pair
    -- being same-family and ordered; `delegated_range` guarantees that through
    -- the task pipeline, but `replace_errors_tx` is a public API, so the CHECK
    -- turns a silent lookup-corruption into a loud insert failure.
    CONSTRAINT rdap_errors_range_ordered CHECK (
        family(query_start) = family(query_end) AND query_start <= query_end
    )
);

-- The public lookup: `query_start <= $1 AND query_end >= $1` (containment
-- of the queried IP in the delegated network). The b-tree on
-- (query_start, query_end) seeks the `<=` arm and filters the `>=` arm on
-- the index; with the same-family/ordered invariant on the stored pairs the
-- filter never discards a same-family match.
CREATE INDEX rdap_errors_query_range_idx ON rdap_errors (query_start, query_end);

-- Backs the per-address replace (DELETE ... WHERE rdap_result_address = $1).
CREATE INDEX rdap_errors_result_idx ON rdap_errors (rdap_result_address);

-- Backs the purge's per-registry sweep: the registry arm of the staleness
-- predicate is the leading column, and the containment arm probes
-- nro_ip_networks' own GiST index per candidate row.
CREATE INDEX rdap_errors_registry_idx ON rdap_errors (registry);
