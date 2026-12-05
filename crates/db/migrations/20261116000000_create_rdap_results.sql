-- RDAP query results for the `db` crate.
--
-- One row per queried IP address (the dequeue UPSERTs, so this is the
-- latest-known state per address). `address` is a proper `inet` column: the
-- dequeue stores single start-addresses as host routes (/32 for v4, /128 for v6),
-- which Postgres normalises so lookups and the primary-key UPSERT stay
-- consistent. The RDAP body is stored as `jsonb` (bound as text with a cast);
-- an advertised RFC 9877 geofeed is stored alongside as raw CSV bytes, and its
-- optional RFC 9632 §5 RPKI authenticator (extracted from the feed's trailing
-- `# RPKI Signature:` / `# End Signature:` comment block) is stored in the
-- `geofeed_sig_*` columns.

-- The five Regional Internet Registries that serve RDAP. Mirrors the Rust
-- `results::Registry` enum (`#[sqlx(rename_all = "lowercase")]`); the values are
-- the canonical RIR handles as they appear in the NRO delegated-stats feed
-- (note `ripencc`, not `ripe`).
CREATE TYPE rir_registry AS ENUM ('arin', 'ripencc', 'apnic', 'lacnic', 'afrinic');

-- How a geofeed line's prefix relates to a reference address range. Shared by
-- `rdap_results.geofeed_sig_query_claim` (below) and the `claim`/`sig_claim`
-- columns on `geofeed_entries`, so it is created here, ahead of the first table
-- that needs it — the migrations apply in filename order, and `geofeed_entries`
-- is created later (20261117).
CREATE TYPE geofeed_claim AS ENUM (
    'contained',
    'partially_overclaimed',
    'overclaimed',
    'not_applicable'
);

CREATE TABLE rdap_results (
    address      inet        PRIMARY KEY,
    registry     rir_registry NOT NULL,
    job_id       bigint,
    request_url  text,
    response     jsonb       NOT NULL,
    geofeed_href text,
    geofeed_csv  bytea,
    -- RFC 9632 §5 optional RPKI authenticator, extracted from the feed's trailing
    -- `# RPKI Signature:` / `# End Signature:` comment block. NULL when the feed
    -- is unsigned or the block is malformed. `geofeed_sig_start`/`_end` are the
    -- signature's declared address range; `geofeed_sig_base64` is the CMS blob
    -- exactly as written (the `# ` prefixes stripped, lines concatenated) — not
    -- decoded, so downstream verifiers can re-decode the original bytes.
    geofeed_sig_start  inet,
    geofeed_sig_end    inet,
    geofeed_sig_base64 text,
    -- How the signature's declared range relates to the RDAP query's own network
    -- (the third axis, alongside `geofeed_entries.claim` and `.sig_claim`). Where
    -- those two are per-line, this is per-signature: it answers "does the feed's
    -- RPKI coverage stay inside the resource we actually queried", which no
    -- per-line column can express -- a signature spanning 192.0.2.0-192.0.3.255
    -- behind a 192.0.2.0/24 query leaves every line `contained` while the
    -- signature itself claims twice the queried resource; that reads
    -- `partially_overclaimed` here (the signed range encloses the query rather
    -- than lying wholly outside it, which would be `overclaimed`).
    --
    -- Computed by `results::upsert_exec` from the signature range and the query
    -- network, so it can never contradict the columns it is derived from.
    --
    -- `not_applicable` is doubly sourced: either the feed is unsigned, or it is
    -- signed but the RDAP response carried no comparable network. The two stay
    -- distinguishable via `geofeed_sig_start IS NULL`.
    geofeed_sig_query_claim geofeed_claim NOT NULL DEFAULT 'not_applicable',
    queried_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX rdap_results_registry_idx ON rdap_results (registry);
