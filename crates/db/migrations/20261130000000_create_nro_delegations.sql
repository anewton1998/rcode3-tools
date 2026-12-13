-- Creates `nro_ip_networks` and `nro_asn_allocations`: the NRO extended
-- delegated-stats report, split by resource type and keyed on the organization
-- identity pair `(registry, reg_id)`.
-- Design rationale (two-tables-not-one, non-CIDR decomposition, sync semantics):
-- README.md#nro_ip_networks--nro_asn_allocations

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
    net_start       bytea        NOT NULL,          -- masked network address, big-endian (4 v4 / 16 v6 bytes)
    net_end         bytea        NOT NULL,          -- broadcast address, same encoding
    created_at      timestamptz  NOT NULL DEFAULT now(),
    updated_at      timestamptz  NOT NULL DEFAULT now(),
    -- Bounds must match the row's family and be ordered. The length arm keeps a
    -- 4-byte v4 bound from ordering against 16-byte v6 bounds (`bytea` is
    -- memcmp); the ordering arm keeps an inverted row out, which the disjointness
    -- audit cannot see because it sorts first with no predecessor.
    CONSTRAINT nro_ip_networks_bounds_consistent CHECK (
        ((family = 4 AND octet_length(net_start) = 4  AND octet_length(net_end) = 4)
         OR
         (family = 6 AND octet_length(net_start) = 16 AND octet_length(net_end) = 16))
        AND net_start <= net_end
    )
);

-- Containment queries (network << / <<= / >> / >>= / && $q). inet_ops GiST is
-- the only index that serves inet containment; the UNIQUE constraint above is a
-- b-tree and covers only `=`.
CREATE INDEX nro_ip_networks_net_gist ON nro_ip_networks USING gist (network inet_ops);

-- Registry-scoped containment (the stale-purge anti-join: registry = $1 AND
-- network >>= addr). btree_gist supplies the GiST opclass for the rir_registry
-- enum so the registry arm resolves inside the index rather than by per-row
-- heap recheck. Rationale: README.md#nro_ip_networks--nro_asn_allocations
CREATE EXTENSION btree_gist;

CREATE INDEX nro_ip_networks_registry_net_gist
    ON nro_ip_networks USING gist (registry, network inet_ops);

-- Org-scoped lookups: "all networks for an organization", and the org-resolution
-- sub-joins behind "given an IP/CIDR, the org's ASNs".
CREATE INDEX nro_ip_networks_org_idx ON nro_ip_networks (registry, reg_id);

-- The stale-purge containment probe. Under within-registry disjointness (audited
-- by `db::nro::count_overlaps_for_registry_tx` in the purge's own snapshot) the
-- network with the largest `net_start <= addr` is the only possible container,
-- so containment is one backward b-tree probe. `net_end` is in the key to keep
-- it index-only. Rationale: README.md#byte-decomposed-bounds
CREATE INDEX nro_ip_networks_registry_family_start_idx
    ON nro_ip_networks (registry, family, net_start, net_end);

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
