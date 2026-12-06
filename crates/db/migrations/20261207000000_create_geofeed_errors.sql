-- Geofeed problem records for the `db` crate.
--
-- One row per problem noticed while fetching and parsing a geofeed: a file
-- that could not be downloaded, a file-level parse failure, a dropped line,
-- or a repaired line. The rows exist so a later public lookup can answer
-- "what is wrong with the geofeed behind this IP address" without log
-- scraping, and so the `geofeed-purge` sweep retires problems together with
-- the results they were found under.
--
-- There is deliberately NO foreign key to `rdap_results`. A geofeed fetch
-- failure fails the whole dequeue item, so no result row is stored for it
-- (the RDAP result and its feed are one atomic unit) — a cascading FK could
-- not cover exactly the errors that most need recording. Instead the purge
-- mirrors the results' staleness predicate against this table's own
-- `rdap_result_address` + `registry` pair: an error is stale when no
-- `nro_ip_networks` row both contains the queried address and carries the
-- same registry. See `db::geofeed_errors::delete_stale_errors_tx`.
--
-- The lookup key is the RDAP query network, not the queried address alone:
-- `query_start`/`query_end` hold the start–end range of the network object
-- the RDAP lookup returned (the same pair `query_network` produces), so a
-- lookup for any IP inside that network finds the errors recorded against
-- it (`query_start <= $1 AND query_end >= $1`). The pair is written
-- same-family and ordered (enforced upstream by `query_network`), which is
-- what makes the two-sided comparison unable to cross-match v4 rows against
-- a v6 query: all v4 addresses sort before all v6 ones. When the response
-- carried no comparable network, both columns fall back to the queried
-- address itself (a degenerate one-address range), so the error stays
-- attributable to at least that address.
--
-- `kind` separates where the problem happened:
--   fetch — the file could not be downloaded (transport, non-2xx, truncated body)
--   parse — the bytes were downloaded but something about them is wrong
-- `severity` separates what to do about it:
--   error   — a dropped line, an unusable file, a failed download
--   warning — an accepted line that needed a repair (the publisher should know)
--
-- `code` is the stable snake_case sub-classification, free text by design so
-- new codes need no schema change. The set produced by the task pipeline:
--   transport                    fetch: request error (DNS, refused, timeout, body)
--   http_status                  fetch: non-2xx answer (detail names the status)
--   not_utf8                     parse: bytes are not valid UTF-8
--   no_valid_entries             parse: no line passed validation (not a geofeed)
--   field_invalid                parse: a line's field failed validation
--                                (`field` names it, `value` carries the sample)
--   failures_truncated           parse: the validator's failure cap was hit
--   line_dequoted                warning: whole-line quote was stripped
--   region_underscore_separator  warning: `US_CA` repaired to `US-CA`
--   region_country_prefixed      warning: bare `CA` under `US` → `US-CA`
--   region_dropped_as_country_duplicate  warning: region `US` under `US` dropped
--   recoveries_truncated         warning: the validator's recovery cap was hit
--
-- Rows are replaced per queried address on every check (see
-- `db::geofeed_errors::replace_errors_tx`), so the table always shows the
-- latest verdict per address: a clean re-run clears the address's errors,
-- and a later fetch failure replaces parse errors with the fetch one.
--
-- `value` carries the offending (or pre-repair) raw value, already
-- truncated by the validator so untrusted feed content cannot balloon a
-- row. `detail` is the human-readable message; it is display text, not a
-- stable token — parse `code`, not `detail`.

CREATE TYPE geofeed_error_kind AS ENUM ('fetch', 'parse');

CREATE TYPE geofeed_error_severity AS ENUM ('warning', 'error');

CREATE TABLE geofeed_errors (
    id                  bigserial   PRIMARY KEY,
    -- The queried address this error was found under (the same value
    -- `rdap_results.address` would carry). Not an FK — see the header.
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
