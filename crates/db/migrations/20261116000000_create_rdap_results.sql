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
    queried_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX rdap_results_registry_idx ON rdap_results (registry);
