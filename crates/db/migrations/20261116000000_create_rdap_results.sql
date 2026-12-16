-- Creates `rir_registry`, `geofeed_claim` and `rdap_results`: the latest-known
-- RDAP answer per queried IP, with its advertised geofeed bytes and RPKI
-- signature.
-- Design rationale: README.md#rdap_results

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
    -- How the signature's declared range relates to the RDAP query's own network:
    -- the per-signature counterpart of the per-line `geofeed_entries.claim` and
    -- `.sig_claim` (the third overclaim axis). Computed by
    -- `results::upsert_exec` from the signature range and the query network, so
    -- it can never contradict the columns it is derived from.
    geofeed_sig_query_claim geofeed_claim NOT NULL DEFAULT 'not_applicable',
    geofeed_entries_hash bytea CHECK (geofeed_entries_hash IS NULL OR octet_length(geofeed_entries_hash) = 32),
    queried_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX rdap_results_registry_idx ON rdap_results (registry);
