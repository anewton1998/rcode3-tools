-- RDAP query problem records for the `db` crate.
--
-- One row per problem noticed while running the RDAP query that fronts a
-- geofeed: the query could not be made (transport / bootstrap), it
-- answered a bad status (a 5xx outage, or a 404 for a block the NRO
-- snapshot says is delegated), or the body came back unparseable. The rows
-- exist so a later public lookup can answer "what is wrong with the RDAP
-- behind this IP address" without log scraping, and so the `geofeed-purge`
-- sweep retires them together with the results they were found under.
--
-- This is the RDAP-query sibling of `geofeed_errors` (see
-- 20261207000000_create_geofeed_errors.sql). They are deliberately
-- SEPARATE tables, not one table with a `source` column: a geofeed error
-- always names a geofeed `href` and carries per-line context
-- (`line_number`/`field`/`value`), none of which an RDAP-query failure has
-- — folding them together would force a nullable `href` and a forced
-- `kind` taxonomy across two genuinely different failure vocabularies.
--
-- As with `geofeed_errors`, there is deliberately NO foreign key to
-- `rdap_results`. An RDAP-query failure fails the whole dequeue item, so
-- no result row is stored for it — a cascading FK could not cover exactly
-- the errors that most need recording. Instead the purge mirrors the
-- results' staleness predicate against this table's own
-- `rdap_result_address` + `registry` pair: an error is stale when no
-- `nro_ip_networks` row both contains the queried address and carries the
-- same registry. See `db::rdap_errors::delete_stale_errors_tx`.
--
-- The lookup key is the DELEGATED network, not the RDAP response network.
-- This is the key difference from `geofeed_errors`: a geofeed error hangs
-- under the network the RDAP *response* reported (the query succeeded, so
-- the response names the block). An RDAP-query failure has no response, so
-- there is no response network to hang it under. What we do have is the
-- delegated block the queue record describes: the dequeue queries only the
-- record's start address (field 3), but the record also carries the block
-- size (a count for ipv4, a prefix for ipv6), so the full `[start, end]`
-- is reconstructed and stored here (`query_start`/`query_end`). A lookup
-- for any IP inside that delegated block then finds the error
-- (`query_start <= $1 AND query_end >= $1`), giving the same network-wide
-- containment the geofeed-error lookup has — even though the query itself
-- only touched the one start address. The pair is written same-family and
-- ordered (the delegated block is one family, start <= end), which is what
-- makes the two-sided comparison unable to cross-match v4 rows against a
-- v6 query. When the block size is unparseable, both columns fall back to
-- the queried address itself (a degenerate one-address range).
--
-- `kind` separates where the problem happened:
--   transport — the query could not be made (DNS, refused, timeout, no
--               bootstrap server)
--   status    — the query reached the server but the status is not a
--               storable answer (a retryable 5xx, or a 404)
--   parse     — the body came back but is not a valid RDAP document
-- `severity` separates what to do about it. It reuses the
-- `geofeed_error_severity` enum (warning/error) rather than minting a
-- near-duplicate: the two-level warning/error vocabulary is generic, not
-- geofeed-specific, and sharing the type avoids enum proliferation. Every
-- RDAP-query failure is an `error` today; `warning` is reserved for a
-- future soft RDAP signal.
--
-- `code` is the stable snake_case sub-classification, free text by design
-- so new codes need no schema change. The set produced by the task
-- pipeline:
--   transport             transport: request error (DNS, refused, timeout)
--   bootstrap             transport: no bootstrap server for the address
--   parse                 parse: the RDAP body was not valid JSON
--   serde                 parse: a serde error decoding an RDAP object
--   unknown_response      parse: no recognizable objectClassName (missing/unknown)
--   wrong_json_type       parse: a required RDAP field had the wrong JSON type
--   addr_parse            parse: an IP address field failed to parse
--   cidr_parse            parse: a CIDR/network field failed to parse
--   invalid_network_type  parse: network type was neither 'v4' nor 'v6'
--   http_status           status: a retryable non-2xx (detail names the status)
--   not_found             status: a 404 for a delegated block (detail names it)
--
-- Rows are replaced per queried address on every check (see
-- `db::rdap_errors::replace_errors_tx`), so the table always shows the
-- latest verdict per address: a run whose RDAP query succeeds clears the
-- address's errors, and a later failure replaces them with the new one.
--
-- `detail` is the human-readable message; it is display text, not a
-- stable token — parse `code`, not `detail`.

CREATE TYPE rdap_error_kind AS ENUM ('transport', 'status', 'parse');

CREATE TABLE rdap_errors (
    id                  bigserial   PRIMARY KEY,
    -- The queried address this error was found under (the same value
    -- `rdap_results.address` would carry). Not an FK — see the header.
    rdap_result_address inet        NOT NULL,
    registry            rir_registry NOT NULL,
    job_id              bigint,
    -- The delegated network's start/end (the lookup key). Same-family and
    -- ordered, or the queried address on both sides when the block size
    -- was unparseable.
    query_start         inet        NOT NULL,
    query_end           inet        NOT NULL,
    kind                rdap_error_kind     NOT NULL,
    -- Reuses the geofeed severity enum (see the header): the warning/error
    -- vocabulary is generic, so no `rdap_error_severity` type is minted.
    severity            geofeed_error_severity NOT NULL,
    code                text        NOT NULL,
    detail              text        NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    -- The lookup design depends on every stored (query_start, query_end)
    -- pair being same-family and ordered: that is what makes the two-sided
    -- containment (`query_start <= $1 AND query_end >= $1`) unable to
    -- cross-match a v4 row against a v6 query (all v4 sorts before all v6,
    -- so an inverted or cross-family pair would match every address
    -- between the two, across families). `delegated_range` guarantees this
    -- through the task pipeline, but `replace_errors_tx` is a public API —
    -- the CHECK turns a silent lookup-corruption into a loud insert failure.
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
