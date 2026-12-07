-- Creates `psl_entry_kind` and `psl_entries`: the ICANN Public Suffix List,
-- stored with reversed labels so suffix matching becomes b-tree prefix matching.
-- Design rationale (the reversal trick, punycode canonicalisation, uniqueness):
-- README.md#psl_entries

-- How a PSL line participates in matching. Mirrors the Rust
-- `psl::PslEntryKind` enum (`#[sqlx(rename_all = "lowercase")]`).
--   normal    — a plain suffix (`com`, `co.uk`).
--   wildcard  — a `*.base` line: any single label under `base` is a suffix.
--   exception — a `!name` line: `name` is NOT a suffix (overrides a wildcard).
CREATE TYPE psl_entry_kind AS ENUM ('normal', 'wildcard', 'exception');

CREATE TABLE psl_entries (
    id           bigserial   PRIMARY KEY,
    entry        text        NOT NULL,             -- verbatim line: com | co.uk | *.ck | !www.ck
    kind         psl_entry_kind NOT NULL,
    suffix       text        NOT NULL,             -- markers stripped, A-labels: *.ck -> ck
    reversed     text        NOT NULL UNIQUE,      -- A-label suffix reversed: uk.co, ck.www
    nlabels      integer     NOT NULL CHECK (nlabels >= 1),  -- label count of `suffix`
    tld          text        NOT NULL,            -- top-level A-label (provenance / filtering)
    -- Whether the entry's TLD is covered by the IANA RDAP bootstrap at
    -- extraction time. `true` = RDAP-served; `false` = non-RDAP TLD (e.g. `de`),
    -- retained for completeness rather than dropped. The whole ICANN list is
    -- stored, so this column is the explicit coverage signal in the table.
    has_rdap     boolean     NOT NULL,
    list_version text        NOT NULL,            -- PSL `VERSION` header
    list_commit  text        NOT NULL,            -- PSL `COMMIT` header
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- Provenance / filtering by top-level domain (e.g. "which entries sit under a
-- given TLD"). The match-key lookups are served by the UNIQUE index on
-- `reversed` above.
CREATE INDEX psl_entries_tld_idx ON psl_entries (tld);

-- Coverage filtering: "which public suffixes lack RDAP service" (or have it)
-- is a common query over the retained full list, so index the flag.
CREATE INDEX psl_entries_has_rdap_idx ON psl_entries (has_rdap);
