# Database migrations

The `db` crate's Postgres schema. `crates/db/src/pool.rs` embeds this directory at
compile time (`sqlx::migrate!("./migrations")`); `Db::connect` applies it on every
connect, and the `db-migrate` binary in `task-bin` is the deploy's schema step.

**Design prose lives in this file, not in the `.sql` files.** Each table has a
section below; each `.sql` file carries only a short stub pointing here.

## How this directory works

### Why the prose is not in the SQL

sqlx hashes every migration's full text — comments included — with SHA-384, and
compares that digest against `_sqlx_migrations.checksum` on every run:

```rust
if migration.checksum != applied_migration.checksum {
    return Err(MigrateError::VersionMismatch(migration.version));
}
```

So editing a *comment* in an already-applied migration is a hard failure. It
fails `db-migrate` (and with it the deploy's `Run sqlx migrations` step), and
because `Db::connect` also migrates, it stops the gateway from starting. Prose in
a `.sql` header is frozen the moment it is applied; prose here is not.

### Applied migrations are immutable

Never edit an applied migration to change behaviour — add a new one. (Nothing was
in production when the prose was moved out of the files below, so those nine files
were rewritten in place. That latitude does not survive a deployed database.)

### Naming rule

`<14-digit-version>_<description>.sql`. The resolver
(`sqlx_core::migrate::resolve_blocking_with_config`, shared by the compile-time
macro and the runtime) silently ignores any directory entry that does not parse as
that shape — which is why this `README.md` is inert: never embedded, never
checksummed, never run, and not even a rebuild dependency (the macro tracks each
`.sql` individually via `include_str!`, not the directory).

The corollary matters: a `.sql` file whose prefix is not an integer is a hard
**compile error** (`expected integer version prefix`), so never leave scratch,
draft, or renamed-`.sql` files in this directory.

### Conventions

- **No `IF NOT EXISTS`.** sqlx tracks applied migrations and runs each file once.
- **`-- no-transaction`** as the very first line opts a migration out of its
  transaction (needed for `CREATE INDEX CONCURRENTLY` and friends).
- **Adding a migration:** one logical change per file, a future-dated version
  (`date -u +%Y%m%d%H%M%S`), and its rationale written as a section here rather
  than as a header comment in the file.
- **Enum labels are wire values.** Every `CREATE TYPE ... AS ENUM` mirrors a Rust
  enum declared with `#[sqlx(rename_all = "lowercase")]` or
  `#[sqlx(rename_all = "snake_case")]` — as each enum individually declares, so
  check that enum rather than assuming one convention. The two diverge exactly
  where it hurts: a `PartiallyOverclaimed` variant maps to `partially_overclaimed`
  under `snake_case` but `partiallyoverclaimed` under `lowercase`, so guessing
  produces a runtime decode mismatch. The SQL labels and the Rust variants must
  stay in step.

## Migration index

| Version | File | Objects created |
|---|---|---|
| 20261115000000 | `create_queue_jobs.sql` | `job_status`, `queue_jobs` |
| 20261116000000 | `create_rdap_results.sql` | `rir_registry`, `geofeed_claim`, `rdap_results` |
| 20261117000000 | `create_geofeed_entries.sql` | `geofeed_entries` |
| 20261128000000 | `create_task_runs.sql` | `task_run_status`, `task_runs` |
| 20261129000000 | `create_psl_entries.sql` | `psl_entry_kind`, `psl_entries` |
| 20261130000000 | `create_nro_delegations.sql` | `nro_ip_networks`, `nro_asn_allocations` |
| 20261206000000 | `create_dequeue_hourly_metrics.sql` | `dequeue_hourly_metrics` |
| 20261207000000 | `create_geofeed_errors.sql` | `geofeed_error_kind`, `geofeed_error_severity`, `geofeed_errors` |
| 20261208000000 | `create_rdap_errors.sql` | `rdap_error_kind`, `rdap_errors` |

## Tables

### queue_jobs

A generic, topic-partitioned durable work queue with at-least-once delivery.

- `topic` — logical queue name (e.g. `nro-delegations`).
- `partition_key` — grouping used for round-robin claiming (e.g. the RIR
  registry), so one consumer interleaves groups instead of stalling on one
  group's long run.
- `dedup_key` — optional idempotency key; the partial unique index makes
  `INSERT .. ON CONFLICT DO NOTHING` a no-op for repeats.
- `status` — `pending | running | done | failed`, mirroring
  [`db::queue::JobStatus`](../src/queue.rs).
- `locked_until` — lease expiry; a crashed worker's `running` row becomes
  claimable again once this passes.
- `attempts` — incremented on each claim; drives retry/backoff.

**Index layout.** `queue_jobs_claim_idx` backs the claim scan (filter by
`topic`/`status`/availability, order by `partition_key, id` for the
round-robin). `queue_jobs_partition_idx` backs the per-partition LATERAL seek
(`topic, partition_key ORDER BY id`) restricted to claimable rows, so the inner
`LIMIT 1` is an index-only seek. `queue_jobs_dedup_idx` enforces idempotent
enqueue, and only when a `dedup_key` is supplied.
`queue_jobs_terminal_age_idx` exists for `queue-purge`: the claim and partition
indexes cover only pending/running rows, so without it every purge batch is a
full sequential scan. It is small (terminal rows only, one column) and turns the
age-range filter — optionally scoped to a single `topic` — into an index scan for
`queue::count_terminal` and `queue::purge_terminal`; the purge's inner
`SELECT ... LIMIT n` carries no `ORDER BY`, so the scan stops as soon as a batch
is full.

Owned by [`db::queue`](../src/queue.rs); produced by `nro-enqueue`, consumed by
`nro-dequeue`, retained by `queue-purge`.

### rdap_results

One row per queried IP address — the dequeue UPSERTs, so this is the
latest-known state per address.

`address` is a proper `inet` column: the dequeue stores single start-addresses
as host routes (`/32` for v4, `/128` for v6), which Postgres normalises so
lookups and the primary-key UPSERT stay consistent. The RDAP body is stored as
`jsonb` (bound as text with a cast); an advertised RFC 9877 geofeed is stored
alongside as raw CSV bytes, and its optional RFC 9632 §5 RPKI authenticator
(extracted from the feed's trailing `# RPKI Signature:` / `# End Signature:`
comment block) lands in the `geofeed_sig_*` columns.

`geofeed_sig_base64` holds the CMS blob exactly as written — the `# ` prefixes
stripped, lines concatenated — and is deliberately **not** decoded, so a
downstream verifier can re-decode the original bytes. Both it and
`geofeed_sig_start`/`_end` are NULL when the feed is unsigned or the block is
malformed.

**`geofeed_sig_query_claim` is the third overclaim axis**, and the only
per-*signature* one. `geofeed_entries.claim` and `.sig_claim` are per-line; this
answers "does the feed's RPKI coverage stay inside the resource we actually
queried", which no per-line column can express. A signature spanning
`192.0.2.0-192.0.3.255` behind a `192.0.2.0/24` query leaves every line
`contained` while the signature itself claims twice the queried resource — that
reads `partially_overclaimed` here (the signed range encloses the query rather
than lying wholly outside it, which would be `overclaimed`). It is computed by
`results::upsert_exec` from the signature range and the query network, so it can
never contradict the columns it is derived from. `not_applicable` is doubly
sourced — either the feed is unsigned, or it is signed but the RDAP response
carried no comparable network — and the two stay distinguishable via
`geofeed_sig_start IS NULL`.

**`geofeed_entries_hash` makes the entry replace conditional.** `geofeed::replace_entries`
hashes the *derived* entry set (SHA-256 over a canonical serialization of the
exact tuples it would write — see `db::geofeed::entries_hash`) and compares it
against this column before touching `geofeed_entries`. Equal means the rows
already stored are byte-identical to what a rewrite would produce, so the
`DELETE` + bulk `INSERT` is skipped — in steady state (feeds rarely change
between re-dequeues) the 25k-row churn, WAL volume and index maintenance
disappear. The hash covers the derived set rather than the raw `geofeed_csv`
bytes because `claim`/`sig_claim` depend on the per-dequeue query network and
signature range: the same bytes can legitimately produce different rows. The
column is owned by the entry-replace path, not the result upsert, so the old
hash is still readable after the upsert runs in the same transaction. NULL
until the first replace after the column exists; that first replace always
writes.

**Shared enum.** `geofeed_claim` (the four-way `contained` /
`partially_overclaimed` / `overclaimed` / `not_applicable` partition) is created
here because this is the first table that needs it, and is reused by
`geofeed_entries.claim` and `.sig_claim`. Migrations apply in filename order,
so a shared type must be created no later than the earliest table that uses it.

Owned by [`db::results`](../src/results.rs); written by `nro-dequeue`, retired
by `geofeed-purge`.

### task_runs

Run history for the `task-bin` binaries: one row per run of a named task
(`nro-enqueue`, `nro-dequeue`, ...).

- `task` — the binary/task name; the dashboard groups by it.
- `status` — `running | idle | completed | failed`. `idle` is a
  *worker-reported* state: a persistent worker (`nro-dequeue` serve mode) flips
  its live row between `running` (claimed work) and `idle` (empty round).
  One-shot tasks go `running` → `completed`/`failed`.
- `heartbeat_at` — bumped on every status transition (and each worker round), so
  a dead worker is distinguishable from an idle one: `idle` + stale heartbeat ==
  crashed.
- `detail` — per-task summary counters as `jsonb` (rows inserted, records
  processed, source file, ...). Bound as text with a `::jsonb` cast by the
  `task_runs` API, so the `db` crate needs no `serde_json` dependency.
- `error` — failure message for terminal `failed` runs.

**Index layout.** `task_runs_task_time_idx` serves "recent runs of this task,
newest first"; the `id DESC` tiebreak matches the
`ORDER BY started_at DESC, id DESC` used by `latest_run` / `recent_runs` /
`latest_run_idle`, so the `LIMIT 1` seek is index-ordered rather than a sort.
`task_runs_live_idx` serves the live-state lookup (latest row for a task in a
given status, backing `latest_run` / `worker_is_idle`) and the retention prune,
which reaches the terminal statuses through this index's `(task, status)` prefix.
The `finished_at` cutoff itself is a heap filter, not an index bound — the
index's third column is `heartbeat_at`, so prune reads the age predicate off the
rows rather than seeking it.

Owned by [`db::task_runs`](../src/task_runs.rs).

### geofeed_entries

Each valid RFC 8805 line of a downloaded geofeed becomes one row, mapped back to
the `rdap_results` row whose RDAP response advertised the feed (via the RFC 9877
`geofeed` link). `prefix` is the line's IP network stored as `inet` (a bare
address is a `/32` or `/128` host route), so the containment operator
`prefix >>= $q` answers "does this row's network equal or contain the query
IP/CIDR".

The same prefix may appear in many rows — once per `rdap_result` that advertised
a feed containing it. That is deliberate: each entry keeps its own provenance. The
dequeue replaces an address's whole entry set atomically with its result upsert,
so re-processing never duplicates within one result.

**One source line may produce several rows.** A `start - end` range prefix that
decomposes into more than one CIDR block stores the first block on the line's own
row and each further block as a sibling row sharing the same `line_number`, geo
fields, and `repaired = true` (see `task-bin`'s `ip_range_to_cidr` repair). The
shared `line_number` ties them back to the single source line.

**The two per-line overclaim axes.** `claim` records how the line's `prefix`
relates to the IP network of the RDAP query that referenced the feed (the
network object's start–end range), so a feed that geolocates networks the
querying resource does not own is visible:

| value | meaning |
|---|---|
| `contained` | prefix lies wholly inside the query network |
| `partially_overclaimed` | prefix overlaps the query network but spills outside |
| `overclaimed` | prefix lies wholly outside the query network |
| `not_applicable` | the referencing query is not an ip-network query (or its network range is absent/undeterminable) |

The value is computed in Rust at store time: the query range need not be
CIDR-aligned, so the `inet` containment operators cannot express it. `sig_claim`
uses the same four-way partition against the address range declared by the feed's
RFC 9632 RPKI signature (the `# RPKI Signature:` start–end), answering "is
this line inside the range the signature actually covers" — a line the signature
does not cover is `overclaimed`. When the feed is unsigned, or its signature
block is malformed, every line is `not_applicable`. The third axis,
per-signature rather than per-line, lives on
[`rdap_results.geofeed_sig_query_claim`](#rdap_results).

**The country column is folded, and the CHECK pins its shape.** `alpha2code` is
stored as exactly two ASCII `A-Z` bytes, or NULL when the line declared no
country. RFC 8805 §2.1.1.2 accepts the code case-insensitively, so a feed may
write `us` where another writes `US`; folding to one case keeps them the same
country rather than two silently distinct ones, and `db::geofeed::replace_entries`
applies that fold on every write. The CHECK pins the *shape* as well as the case,
which is what makes the country index and `list_countries` trustworthy: an
uppercase-but-bogus value (`USA`, `D1`, `DÉ`) or the empty string would
otherwise index, and `list_countries` would report it as a country. The regex is
matched under `COLLATE "C"` so `[A-Z]` means bytes `0x41`–`0x5A` regardless of
the database's default collation — a locale-dependent range here would make the
constraint mean different things in different databases.

The fold is ASCII-only (`to_ascii_uppercase`), so a non-ASCII value is left as
written and then rejected by the CHECK. That fails the whole `UNNEST` batch, not
just the offending row: unreachable through the task pipeline, whose validator
rejects non-ASCII first, but a caller of the public `replace_entries` should
validate before calling.

**`repaired`** marks a line that failed strict RFC 8805 validation but was
accepted after a recoverable-error repair by the validator: a `_` used for `-` in
the region, a bare two-letter subdivision prefixed with the line's own country, a
region duplicating the country dropped, or a whole-line quote stripped. The
stored geo fields hold the *repaired* values; the raw feed bytes remain on
`rdap_results.geofeed_csv` for audit.

**Index layout.** `geofeed_entries_prefix_idx` is a GiST `inet_ops` index — the
only index kind that serves `inet` containment (`>>=`, `<<`, `<<=`, `>>`, `=`); a
b-tree would cover only `=`. `geofeed_entries_result_idx` backs the per-result
replace (`DELETE ... WHERE rdap_result_address = $1`) and the join back to
`rdap_results`. `geofeed_entries_contained_prefix_idx` is keyset pagination over
the contained set: a b-tree on `(prefix, id)` restricted to `claim = 'contained'`
yields rows already in `ORDER BY prefix, id` order, so the contained-listing
reads stream straight off the index with no blocking sort, and the partial
predicate keeps the index small. `id` belongs in the key because
`DISTINCT ON (prefix) ... ORDER BY prefix, id` needs both columns to be
index-satisfiable — a `(prefix)`-only index supplies prefix order but leaves rows
arbitrary within each prefix, so the `id` tiebreak would reintroduce the sort
this index exists to avoid. It stays out of the containment path's way:
`prefix >>= $q` is served only by the GiST index, since a b-tree answers only
`=`/`<`/`>` and ordered scans.
`geofeed_entries_country_contained_idx` is the same shape with the equality column
in front: `alpha2code` leads so the country filter is an index seek, `prefix`
follows so the keyset cursor and the `ORDER BY` are both satisfied by index
order, and `id` completes the key. It also serves `list_countries` as an
index-only scan — the distinct `(alpha2code, prefix)` pairs it folds are exactly
the index's leading columns, so with the visibility map caught up (autovacuum) the
query reads no heap pages at all. `alpha2code IS NOT NULL` is part of the partial
predicate to keep un-geolocated lines out of the index entirely: they can never
satisfy `= $1`, and `list_countries` filters them out anyway. The planner still
matches the equality against this index, since `alpha2code = $1` implies
`IS NOT NULL` (verified under both custom and forced-generic plans).

One known gap: the registry-filtered listing still walks contained prefixes across
all registries, because `registry` lives on `rdap_results` and is not a column of
this index. Making that read optimal would need `registry` denormalised here and a
`(registry, prefix)` key.

Owned by [`db::geofeed`](../src/geofeed.rs); written by `nro-dequeue`, retired
by `geofeed-purge`.

### psl_entries

Each ICANN line of the Public Suffix List becomes one row. The list is a set of
*public suffixes* — the registry-controlled tail of a domain name (`com`,
`co.uk`, the wildcard `*.ck`, the exception `!www.ck`). The goal is a table
from which a single index-friendly query answers "is this domain name within the
scope of a public suffix" (and resolves its eTLD / registrable domain).

**Reversed labels turn suffix matching into prefix matching.** Suffix matching
cannot use a b-tree, but *prefix* matching can. Each entry's labels are stored
reversed (`co.uk` → `uk.co`, `www.ck` → `ck.www`). For a domain `a.b.co.uk`
(reversed `uk.co.b.a`) the candidate public suffixes are the dot-prefixes of the
reversed string (`uk`, `uk.co`, `uk.co.b`, `uk.co.b.a`);
`WHERE reversed = ANY($1)` hits the b-tree on `reversed` and returns every
matching suffix in one round-trip. The `ltree` extension is unusable here:
punycode A-labels contain `-`, which is not a valid ltree label.

`reversed` is the match key and is UNIQUE. The real ICANN list guarantees a given
reversed suffix appears under exactly one `kind` (a wildcard `*.ck` and a normal
`ck` are never both present, nor an exception `!www.ck` and a normal `www.ck`),
so the uniqueness holds; a malformed list that violates it aborts the whole
replace transaction loudly rather than storing an ambiguous suffix.

Both `suffix` and `reversed` are stored as punycode A-labels (IDNA-normalised) so
a Unicode entry like `com.рф` and its `xn--` spelling collapse to one canonical
form and match a normalised query domain.

**Entry kinds** (`psl_entry_kind`, mirroring
[`db::psl::PslEntryKind`](../src/psl.rs)): `normal` is a plain suffix (`com`,
`co.uk`); `wildcard` is a `*.base` line, so any single label under `base` is a
suffix; `exception` is a `!name` line, so `name` is NOT a suffix and overrides a
wildcard.

`has_rdap` records whether the entry's TLD was covered by the IANA RDAP
bootstrap at extraction time: `true` = RDAP-served, `false` = non-RDAP TLD (e.g.
`de`), retained for completeness rather than dropped. The whole ICANN list is
stored, so this column is the explicit coverage signal in the table.

**Index layout.** The match-key lookups are served by the UNIQUE index on
`reversed`. `psl_entries_tld_idx` is provenance/filtering by top-level domain
("which entries sit under a given TLD"); `psl_entries_has_rdap_idx` backs the
"which public suffixes lack RDAP service" (or have it) filter over the retained
full list.

Owned by [`db::psl`](../src/psl.rs); written by `psl-extract`.

### nro_ip_networks / nro_asn_allocations

The NRO extended delegated-stats report (see `extended-stats-spec.txt`) records
every RIR allocation/assignment as
`registry|cc|type|start|value|date|status|reg-id`. The `reg-id` field is an
in-series identifier that "uniquely identifies a single organisation, an Internet
number resource holder": all records sharing a reg-id belong to the same holder.
Because it is *in-series* (scoped to the RIR that minted it), the organization
identity is the pair `(registry, reg_id)`.

**Two tables, not one.** A single table would mix ASN and IP rows with many NULLs
and still need a self-join on the org key for every org-scoped query. Splitting by
resource type gives each table a natural primary key and a clean `inet` /
bigint-range index, while the shared `(registry, reg_id)` columns preserve the
relationship between an organization's ASNs and its IP networks.

**Non-CIDR IPv4 ranges are decomposed.** IPv4 records may be non-CIDR ranges (the
spec allows it: "This count does not have to represent a CIDR range"). A single
`inet` column cannot hold a non-CIDR range, so the loader decomposes those
records into their canonical CIDR blocks — each block a row, all carrying the
original `record_count` for fidelity. That keeps every containment query exact
and index-served by the GiST `inet_ops` index, with no special-casing in SQL.
IPv6 records carry the prefix length directly and are always a single exact CIDR.

**Latest-state only.** Rows are UPSERTed per network / per `(registry, asn_start)`,
so the tables reflect the most recent snapshot loaded. The `reg-id` is not
guaranteed stable across file versions, so a changed or removed record can leave a
stale row under incremental UPSERT; a full sync truncates and reloads.

**Index layout.** `nro_ip_networks_net_gist` serves the containment operators
`<<`, `<<=`, `>>`, `>>=`, `&&` — the UNIQUE constraint on `network` is a b-tree
and covers only `=`. `nro_ip_networks_registry_net_gist` is a composite GiST on
`(registry, network inet_ops)` that serves the stale-purge anti-join
(`registry = $1 AND network >>= addr`): with `registry` as the leading key, the
registry arm resolves inside the index instead of rechecking every containing
block from all five RIRs against the heap, which is what made the registry-free
GiST expensive for that query. It needs `btree_gist` for the `rir_registry` enum
(`gist_enum_ops`); the `network` column keeps the built-in `inet_ops`, never
`btree_gist`'s deprecated `gist_inet_ops` (its approximations can miss rows).
The two GiST indexes coexist: the composite cannot answer the explorer's
registry-free containment (`network <<= $1` / `network >>= $1`), because a GiST
multi-column index cannot drop its leading dimension. The `*_org_idx` indexes
serve "all networks (or ASNs) for an organization" and the org-resolution
sub-joins behind "given an IP/CIDR (or ASN), the org's other resource type".
`nro_asn_allocations_range_idx` serves "given an ASN, find its allocation" via
`$1 BETWEEN asn_start AND asn_end`: the composite b-tree bounds the scan by the
start and the end predicate filters the remainder. A GiST `int8range` index would
make that O(log n) now that `btree_gist` is enabled; the b-tree is ample at
~120k rows.

Owned by [`db::nro`](../src/nro.rs); written by `nro-extended-stats`.

### dequeue_hourly_metrics

Hourly dequeue-rate measurements, one row per UTC hour per RIR.

`task_runs` only carries a per-run total, written when the run ends — so a
multi-day drain collapses to a single number at the end. This table is the
time-resolved counterpart: the dequeue worker closes one row per hour and upserts
its counters into it, which makes the *effective* drain rate observable while the
drain is still running.

- `bucket` — start of the UTC hour (`date_trunc('hour', now())`). Rows are
  **upsert-additive** on `(bucket, registry)`, so two worker generations inside
  one hour sum correctly.
- `registry` — the RIR the row measures (the same `rir_registry` enum the result
  and delegation tables use).
- counter columns — deltas for the hour, mirroring the `DequeueStats` fields that
  matter for throughput and for telling "throttled" from "idle":
  `rdap_status_failed` is the 429/refused evidence, `not_found` the permanent
  absences, the `*_failed` four the per-stage split.
- `geofeeds_new` — geofeed entry sets first stored for an RDAP result address
  during the hour. This means the address had no previous derived-entry hash and
  the new derived set was non-empty.
- `geofeeds_changed` — existing non-empty geofeed entry sets replaced by a
  different non-empty derived set. The difference is detected by comparing the
  newly computed `entries_hash` with the previous `rdap_results.geofeed_entries_hash`.
- `geofeeds_cleared` — existing non-empty geofeed entry sets replaced by an
  empty derived set. This represents a previously stored geofeed entry set being
  removed or invalidated.
- `geofeeds_unchanged` — geofeed checks whose newly computed derived-entry hash
  matched the stored hash, so the `DELETE` + bulk `INSERT` was skipped.
- `busy_secs` — seconds of the window the worker spent in productive rounds.
  This is the denominator that matters: `processed / busy_secs * 60` is the true
  registry-limited rate, undiluted by idle time.
- `idle_secs` — seconds spent parked in the idle poll. Kept beside `busy_secs` so
  `busy + idle == window` is checkable from the row alone.
- `requests_per_min`, `burst` — the rate the worker had **configured** for that
  hour. Stored per row rather than read from config at query time, so a later rate
  change stays visible in history and the gap against the actual rate is a
  two-column read.

Total geofeed change events for the hour are:

```sql
geofeeds_new + geofeeds_changed + geofeeds_cleared
```

`geofeeds_unchanged` is the denominator companion: it shows how many stored
geofeed checks produced no change.

These counters follow the `rdap_results.geofeed_entries_hash` semantics: they
track changes to the derived entry set, not raw geofeed bytes. Changes to
`claim`, `sig_claim`, repaired lines, line order, city, region, postal code, or
prefix count as changes. They are per RDAP result address counts rolled up per
registry and hour, not per geofeed URL counts.

The first empty-set store is not counted as a geofeed change. It records the
empty-set hash but does not represent a geofeed appearing. An empty-set hash
followed by another empty-set hash is unchanged.

These counters start at zero with the schema: the design overwrites
`rdap_results.geofeed_entries_hash` on every change and keeps no prior hashes, so
change history before the columns existed cannot be reconstructed.

A row with `processed = 0` and a full `idle_secs` means the worker was alive with
nothing to do; **no** row for an hour means no worker heartbeat ran in that hour.
Those are different operational facts, so idle hours are written rather than
skipped.

One caveat when reading `busy_secs`: it is non-idle wall clock, not pure query
time — the drain-edge stale sweep and the DB round-trips count as busy while
producing no records. A low rate alongside a near-empty queue means "nothing to
do", not "turned away"; check queue depth before reading it as throttling.

**Retention is the worker's own:** each time it closes an hour it deletes its
registry's rows older than the configured window (default 7 days — 168 rows per
RIR, 840 total). No cron job is needed for this table.

**Index layout.** `dequeue_hourly_metrics_registry_time_idx` serves both
time-ordered reads: the operator's "last week of this RIR, newest first", and the
worker's retention sweep (`WHERE registry = $1 AND bucket < cutoff`). The PK
`(bucket, registry)` covers the upsert's exact-row target but can only range-scan
the sweep on `bucket` and filter registry, so without this index every prune reads
all five registries. It is the only additional index the table needs.

Owned by [`db::metrics`](../src/metrics.rs); written by `nro-dequeue`.

### geofeed_errors

One row per problem noticed while fetching and parsing a geofeed: a file that
could not be downloaded, a file-level parse failure, a dropped line, or a
repaired line. The rows exist so a later public lookup can answer "what is wrong
with the geofeed behind this IP address" without log scraping, and so the
`geofeed-purge` sweep retires problems together with the results they were found
under.

**No foreign key to `rdap_results`, deliberately.** A geofeed fetch failure
fails the whole dequeue item, so no result row is stored for it (the RDAP result
and its feed are one atomic unit) — a cascading FK could not cover exactly the
errors that most need recording. Instead the purge mirrors the results' staleness
predicate against this table's own `rdap_result_address` + `registry` pair: an
error is stale when no `nro_ip_networks` row both contains the queried address
and carries the same registry. See `db::geofeed_errors::delete_stale_errors_tx`.

**The lookup key is the RDAP query network**, not the queried address alone:
`query_start`/`query_end` hold the start–end range of the network object the RDAP
lookup *returned* (the same pair `query_network` produces), so a lookup for any
IP inside that network finds the errors recorded against it
(`query_start <= $1 AND query_end >= $1`). The pair is written same-family and
ordered (enforced upstream by `query_network`), which is what makes the
two-sided comparison unable to cross-match v4 rows against a v6 query: all v4
addresses sort before all v6 ones. When the response carried no comparable
network, both columns fall back to the queried address itself (a degenerate
one-address range), so the error stays attributable to at least that address.
Contrast this with [`rdap_errors`](#rdap_errors), where there is no response to
take a network from.

**`kind` separates where the problem happened:** `fetch` — the file could not be
downloaded (transport, non-2xx, truncated body); `parse` — the bytes were
downloaded but something about them is wrong. **`severity` separates what to do
about it:** `error` — a dropped line, an unusable file, a failed download;
`warning` — an accepted line that needed a repair (the publisher should know).

**`code` is the stable snake_case sub-classification**, free text by design so new
codes need no schema change. The set the task pipeline produces:

| code | kind | meaning |
|---|---|---|
| `transport` | fetch | request error (DNS, refused, timeout, body) |
| `http_status` | fetch | non-2xx answer (`detail` names the status) |
| `not_utf8` | parse | bytes are not valid UTF-8 |
| `no_valid_entries` | parse | no line passed validation (not a geofeed) |
| `field_invalid` | parse | a line's field failed validation (`field` names it, `value` carries the sample) |
| `failures_truncated` | parse | the validator's failure cap was hit |
| `line_dequoted` | warning | whole-line quote was stripped |
| `region_underscore_separator` | warning | `US_CA` repaired to `US-CA` |
| `region_whitespace_separator` | warning | `US CA` repaired to `US-CA` |
| `region_country_prefixed` | warning | bare `CA` under `US` → `US-CA` |
| `region_dropped_as_country_duplicate` | warning | region `US` under `US` dropped |
| `region_unknown_subdivision` | warning | unfixable region under a valid country replaced with `<CC>-ZZ` |
| `ip_range_to_cidr` | warning | `start - end` prefix decomposed to CIDRs; extra blocks stored as sibling rows |
| `recoveries_truncated` | warning | the validator's recovery cap was hit |

**Rows are replaced per queried address on every check** (see
`db::geofeed_errors::replace_errors_tx`), so the table always shows the latest
verdict per address: a clean re-run clears the address's errors, and a later
fetch failure replaces parse errors with the fetch one.

`value` carries the offending (or pre-repair) raw value, already truncated by the
validator so untrusted feed content cannot balloon a row. `detail` is the
human-readable message; it is display text, not a stable token — parse `code`,
not `detail`.

**Index layout.** `geofeed_errors_query_range_idx` serves the public lookup
`query_start <= $1 AND query_end >= $1`: the b-tree seeks the `<=` arm and
filters the `>=` arm on the index, and with the same-family/ordered invariant on
the stored pairs the filter never discards a same-family match.
`geofeed_errors_result_idx` backs the per-address replace
(`DELETE ... WHERE rdap_result_address = $1`). `geofeed_errors_registry_idx`
backs the purge's per-registry sweep: registry is the leading column of the
staleness predicate, and the containment arm probes `nro_ip_networks`' own GiST
index per candidate row.

Owned by [`db::geofeed_errors`](../src/geofeed_errors.rs); written by
`nro-dequeue`, retired by `geofeed-purge`.

### rdap_errors

One row per problem noticed while running the RDAP query that fronts a geofeed:
the query could not be made (transport / bootstrap), it answered a bad status (a
5xx outage, or a 404 for a block the NRO snapshot says is delegated), or the
body came back unparseable. The rows exist so a later public lookup can answer
"what is wrong with the RDAP behind this IP address" without log scraping, and so
the `geofeed-purge` sweep retires them together with the results they were found
under.

**A separate table from [`geofeed_errors`](#geofeed_errors), not one table with a
`source` column.** A geofeed error always names a geofeed `href` and carries
per-line context (`line_number`/`field`/`value`), none of which an RDAP-query
failure has — folding them together would force a nullable `href` and a forced
`kind` taxonomy across two genuinely different failure vocabularies.

As with `geofeed_errors`, there is deliberately **no foreign key to
`rdap_results`**. An RDAP-query failure fails the whole dequeue item, so no
result row is stored for it — a cascading FK could not cover exactly the errors
that most need recording. Instead the purge mirrors the results' staleness
predicate against this table's own `rdap_result_address` + `registry` pair: an
error is stale when no `nro_ip_networks` row both contains the queried address
and carries the same registry. See `db::rdap_errors::delete_stale_errors_tx`.

**The lookup key is the DELEGATED network, not the RDAP response network.** This
is the key difference from `geofeed_errors`: a geofeed error hangs under the
network the RDAP *response* reported (the query succeeded, so the response names
the block). An RDAP-query failure has no response, so there is no response
network to hang it under. What we do have is the delegated block the queue record
describes: the dequeue queries only the record's start address (field 3), but
the record also carries the block size (a count for ipv4, a prefix for ipv6), so
the full `[start, end]` is reconstructed and stored here
(`query_start`/`query_end`). A lookup for any IP inside that delegated block
then finds the error (`query_start <= $1 AND query_end >= $1`), giving the same
network-wide containment the geofeed-error lookup has — even though the query
itself only touched the one start address. The pair is written same-family and
ordered (the delegated block is one family, start <= end), which is what makes
the two-sided comparison unable to cross-match v4 rows against a v6 query. When
the block size is unparseable, both columns fall back to the queried address
itself (a degenerate one-address range).

**`kind` separates where the problem happened:** `transport` — the query could
not be made (DNS, refused, timeout, no bootstrap server); `status` — the query
reached the server but the status is not a storable answer (a retryable 5xx, or
a 404); `parse` — the body came back but is not a valid RDAP document.

**`severity` reuses the `geofeed_error_severity` enum** (warning/error) rather
than minting a near-duplicate: the two-level warning/error vocabulary is generic,
not geofeed-specific, and sharing the type avoids enum proliferation. Every
RDAP-query failure is an `error` today; `warning` is reserved for a future soft
RDAP signal.

**`code` is the stable snake_case sub-classification**, free text by design so new
codes need no schema change. The set the task pipeline produces:

| code | kind | meaning |
|---|---|---|
| `transport` | transport | request error (DNS, refused, timeout) |
| `bootstrap` | transport | no bootstrap server for the address |
| `parse` | parse | the RDAP body was not valid JSON |
| `serde` | parse | a serde error decoding an RDAP object |
| `unknown_response` | parse | no recognizable `objectClassName` (missing/unknown) |
| `wrong_json_type` | parse | a required RDAP field had the wrong JSON type |
| `addr_parse` | parse | an IP address field failed to parse |
| `cidr_parse` | parse | a CIDR/network field failed to parse |
| `invalid_network_type` | parse | network type was neither `v4` nor `v6` |
| `http_status` | status | a retryable non-2xx (`detail` names the status) |
| `not_found` | status | a 404 for a delegated block (`detail` names it) |

**Rows are replaced per queried address on every check** (see
`db::rdap_errors::replace_errors_tx`), so the table always shows the latest
verdict per address: a run whose RDAP query succeeds clears the address's
errors, and a later failure replaces them with the new one.

`detail` is the human-readable message; it is display text, not a stable token —
parse `code`, not `detail`.

**The `rdap_errors_range_ordered` CHECK is load-bearing, not decoration.** The
lookup design depends on every stored `(query_start, query_end)` pair being
same-family and ordered: that is what makes the two-sided containment
(`query_start <= $1 AND query_end >= $1`) unable to cross-match a v4 row against
a v6 query (all v4 sorts before all v6, so an inverted or cross-family pair
would match every address between the two, across families). `delegated_range`
guarantees this through the task pipeline, but `replace_errors_tx` is a public
API — the CHECK turns a silent lookup-corruption into a loud insert failure.

**Index layout.** `rdap_errors_query_range_idx` serves the public containment
lookup: the b-tree seeks the `<=` arm and filters the `>=` arm on the index, and
with the same-family/ordered invariant the filter never discards a same-family
match. `rdap_errors_result_idx` backs the per-address replace
(`DELETE ... WHERE rdap_result_address = $1`). `rdap_errors_registry_idx` backs
the purge's per-registry sweep: registry is the leading column of the staleness
predicate, and the containment arm probes `nro_ip_networks`' own GiST index per
candidate row.

Owned by [`db::rdap_errors`](../src/rdap_errors.rs); written by `nro-dequeue`,
retired by `geofeed-purge`.
