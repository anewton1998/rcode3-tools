-- NRO extended delegated-stats: per-organization IP networks and ASN allocations.
--
-- The NRO extended report (see `extended-stats-spec.txt`) records every RIR
-- allocation/assignment as `registry|cc|type|start|value|date|status|reg-id`.
-- The `reg-id` field is an in-series identifier that "uniquely identifies a
-- single organisation, an Internet number resource holder": all records sharing a
-- reg-id belong to the same holder. Because it is *in-series* (scoped to the RIR
-- that minted it), the organization identity is the pair `(registry, reg_id)`.
--
-- Two tables, not one. A single table would mix ASN and IP rows with many NULLs
-- and still need a self-join on the org key for every org-scoped query. Splitting
-- by resource type gives each table a natural primary key and a clean `inet` /
-- bigint-range index, while the shared `(registry, reg_id)` columns preserve the
-- relationship between an organization's ASNs and its IP networks.
--
-- IPv4 records may be non-CIDR ranges (the spec allows it: "This count does not
-- have to represent a CIDR range"). A single `inet` column cannot hold a non-CIDR
-- range, so the loader decomposes those records into their canonical CIDR blocks
-- (each block a row, all carrying the original `record_count` for fidelity).
-- This keeps every containment query exact and index-served by the GiST
-- `inet_ops` index, with no special-casing in SQL. IPv6 records carry the prefix
-- length directly and are always a single exact CIDR.
--
-- Latest-state only: rows are UPSERTed per network / per (registry, asn_start),
-- so the tables reflect the most recent snapshot loaded. The `reg-id` is not
-- guaranteed stable across file versions, so a changed/removed record can leave a
-- stale row under incremental UPSERT; a full sync truncates and reloads.
--
-- No `IF NOT EXISTS`: sqlx tracks applied migrations and runs each file once.

-- One row per delegated IP network (CIDR block) and the organization that holds
-- it. `network` is the exact CIDR; the GiST `inet_ops` index serves the
-- containment operators `<<`, `<<=`, `>>`, `>>=`, `&&`.
CREATE TABLE nro_ip_networks (
    id              bigserial    PRIMARY KEY,
    registry        rir_registry NOT NULL,          -- org identity part 1 (the RIR)
    reg_id          text,                          -- org identity part 2 (field 7; NULL when the record has none)
    network         inet         NOT NULL UNIQUE,    -- exact CIDR block (non-CIDR records decomposed)
    family          smallint     NOT NULL CHECK (family IN (4, 6)),  -- address family, for cheap v4/v6 filtering
    cc              text,                          -- ISO 3166 country code (NULL when empty in the file)
    status          text         NOT NULL,          -- assigned | available | reserved | ...
    record_date     date,                          -- allocation/assignment date (NULL for 00000000 / empty)
    record_count    bigint CHECK (record_count IS NULL OR record_count > 0),  -- original IPv4 host count (NULL for v6); ties decomposed rows back to one record
    snapshot_serial text,                          -- NRO serial of the snapshot that last wrote this row
    created_at      timestamptz  NOT NULL DEFAULT now(),
    updated_at      timestamptz  NOT NULL DEFAULT now()
);

-- Containment queries (network << / <<= / >> / >>= / && $q). inet_ops GiST is
-- the only index that serves inet containment; the UNIQUE constraint above is a
-- b-tree and covers only `=`.
CREATE INDEX nro_ip_networks_net_gist ON nro_ip_networks USING gist (network inet_ops);

-- Org-scoped lookups: "all networks for an organization", and the org-resolution
-- sub-joins behind "given an IP/CIDR, the org's ASNs".
CREATE INDEX nro_ip_networks_org_idx ON nro_ip_networks (registry, reg_id);

-- One row per delegated ASN range and the organization that holds it. A record's
-- `value` is the count of ASNs from `asn_start`, so the range is
-- [asn_start, asn_start + count - 1].
CREATE TABLE nro_asn_allocations (
    id              bigserial    PRIMARY KEY,
    registry        rir_registry NOT NULL,          -- org identity part 1 (the RIR)
    reg_id          text,                          -- org identity part 2 (field 7; NULL when the record has none)
    asn_start       bigint       NOT NULL CHECK (asn_start >= 0),  -- first AS number in the range (AS numbers are non-negative)
    asn_end         bigint       NOT NULL CHECK (asn_end >= asn_start),  -- last AS number (start + count - 1)
    cc              text,                          -- ISO 3166 country code (NULL when empty in the file)
    status          text         NOT NULL,          -- assigned | available | reserved | ...
    record_date     date,                          -- allocation/assignment date (NULL for 00000000 / empty)
    snapshot_serial text,                          -- NRO serial of the snapshot that last wrote this row
    created_at      timestamptz  NOT NULL DEFAULT now(),
    updated_at      timestamptz  NOT NULL DEFAULT now(),
    -- A given start AS appears once per registry; the UPSERT keys on it.
    UNIQUE (registry, asn_start)
);

-- Org-scoped lookups: "all ASNs for an organization", and the org-resolution
-- sub-join behind "given an ASN, the org's networks".
CREATE INDEX nro_asn_allocations_org_idx ON nro_asn_allocations (registry, reg_id);

-- "Given an ASN, find its allocation" via `$1 BETWEEN asn_start AND asn_end`.
-- The composite b-tree bounds the scan by the start; the end predicate filters
-- the remainder. (A GiST int8range index would make this O(log n) if the
-- `btree_gist` extension is enabled; the b-tree is ample at ~120k rows.)
CREATE INDEX nro_asn_allocations_range_idx ON nro_asn_allocations (asn_start, asn_end);
