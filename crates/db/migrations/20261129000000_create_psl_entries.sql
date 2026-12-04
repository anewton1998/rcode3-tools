-- Public Suffix List (ICANN) entries for the `db` crate.
--
-- Each ICANN line of the Public Suffix List becomes one row. The list is a set
-- of *public suffixes* — the registry-controlled tail of a domain name
-- (`com`, `co.uk`, the wildcard `*.ck`, the exception `!www.ck`). The goal is
-- a table from which a single index-friendly query answers "is this domain name
-- within the scope of a public suffix" (and resolves its eTLD / registrable
-- domain).
--
-- Suffix matching cannot use a b-tree, but *prefix* matching can. We store each
-- entry's labels reversed (`co.uk` -> `uk.co`, `www.ck` -> `ck.www`). For a
-- domain `a.b.co.uk` (reversed `uk.co.b.a`) the candidate public suffixes are
-- the dot-prefixes of the reversed string (`uk`, `uk.co`, `uk.co.b`,
-- `uk.co.b.a`); `WHERE reversed = ANY($1)` hits the b-tree on `reversed` and
-- returns every matching suffix in one round-trip. (The `ltree` extension is
-- unusable here: punycode A-labels contain `-`, which is not a valid ltree
-- label.)
--
-- `reversed` is the match key and is UNIQUE. The real ICANN list guarantees a
-- given reversed suffix appears under exactly one `kind` (a wildcard `*.ck` and
-- a normal `ck` are never both present, nor an exception `!www.ck` and a normal
-- `www.ck`), so the uniqueness holds; a malformed list that violates it aborts
-- the whole replace transaction loudly rather than storing an ambiguous suffix.
--
-- Both `suffix` and `reversed` are stored as punycode A-labels (IDNA-normalised)
-- so a Unicode entry like `com.рф` and its `xn--` spelling collapse to one
-- canonical form and match a normalised query domain.
--
-- No `IF NOT EXISTS`: sqlx tracks applied migrations and runs each file once.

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
