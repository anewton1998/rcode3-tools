# `db` — Rust API commentary

The code in this directory. Schema rationale (columns, indexes, `CHECK`s, enum
labels) lives in [`../migrations/README.md`](../migrations/README.md); this file
covers the Rust surface — query shapes, transaction discipline, and the
invariants callers must uphold. The source keeps only field-level and short
"what it does" comments; the reasoning lives here.

## Conventions

- **Errors.** Every fallible function returns `Result<T>` (`error::Result`) =
  `std::result::Result<T, DbError>`. Unless a function's own doc says
  otherwise, the only failure is `DbError::Sql`; config and batch-size
  validation raise `DbError::Config`.
- **`inet` mapping.** `inet` columns bind/decode through `ipnet::IpNet`; public
  read shapes narrow host routes back to `std::net::IpAddr` (bare address =
  `/32` v4, `/128` v6). Private `FromRow` structs narrow in `into_row`.
- **`jsonb` mapping.** JSON columns bind as text with `::jsonb` and read back
  via `col::text`, so `serde_json` stays out of the public API.

## pool, config, error

`Db` wraps a cloneable `PgPool` (cheap to share via axum `State`); construction
always runs migrations, so a fresh connection is at the current schema version.
`migrate!` embeds the SQL at build time — nothing needs `DATABASE_URL` at
compile time. `migrate()` logs at `debug` (not `info`) because it fires on every
connect even with no pending work. `latest_migration_version()` reads sqlx's
`_sqlx_migrations` so a caller (the `db-migrate` binary) can report the schema
version without depending on sqlx.

`DbConfig` deliberately does **not** read the environment: callers build one
themselves (`task-bin` assembles it from clap flags + env) and pass it to
`Db::connect`, giving a single explicit source of truth and keeping the crate
free of `dotenvy`. `DbError` is a `thiserror` enum wrapping sqlx failures with
context; `#[non_exhaustive]` lets new variants land without a semver break.
Migration failures surface as `DbError::Migrate` (bad SQL, checksum mismatch,
lock timeout), **not** `DbError::Sql` — the one exception to the blanket
convention above, relevant to `connect` and `migrate`.

## queue

At-least-once, topic-partitioned durable queue. `claim_one_per_partition` leases
rows (sets `locked_until`, bumps `attempts`); a crashed worker's lease lapses
and the row becomes claimable again, with `FOR UPDATE SKIP LOCKED` making
concurrent workers safe.

- **Claimable state.** `pending` with no unexpired retry-backoff lease, **or**
  `running` with an expired lease — so a dead worker's in-flight work is
  reclaimed.
- **Partition rotation.** `start_after` serves partitions strictly greater than
  it first, so when `limit` < busy-partitions the cut-off advances each round
  instead of starving the alphabetically-last ones. Pass the last
  `partition_key` served.
- **`claim_many`** makes no attempt to interleave partitions — it drains the
  oldest claimable rows of one topic. Use it when the topic is the unit of
  fairness (a per-registry queue whose consumer rate-limits the work).
- **Terminal age.** `count_terminal`/`purge_terminal` measure "reached terminal"
  by `updated_at` (set by `mark_done`/`mark_failed`), so a job counts once it
  has *been* terminal for the whole window, not merely been enqueued that long.
  `pending`/`running` rows are active work and never touched (a lapsed-lease
  `running` row is still reclaimable).
- **Purge batching.** `purge_terminal` loops `batch_size`-bounded `DELETE`s so a
  backlog can't pin a long transaction; the inner `SELECT` has no `ORDER BY` so
  the partial index `queue_jobs_terminal_age_idx` stops as soon as a batch is
  full. `batch_size == 0` is rejected up front (`LIMIT 0` would delete nothing
  yet return `Ok(0)`, misreadable as "nothing to purge"). Workers never modify
  a terminal row, so the delete never contends with the claim path, and
  concurrent purges are idempotent: a row one pass deletes is gone for the
  next (a concurrent delete racing for the same row blocks briefly on the row
  lock, then re-evaluates and finds nothing).
- **Lease renewal.** Call `renew_lease` before a long unit of work so held time
  never exceeds one item's work — otherwise a slow batch outlives the claim-time
  lease and a peer re-claims a row still being processed.
- **Release.** `release` returns claimed-but-unprocessed rows to `pending` and
  undoes the `attempts` bump (no retry budget burned on a row never really
  processed). Only `running` rows are touched, so it never clobbers a
  `done`/`failed` job.

## results

One row per queried IP address (latest-known state). The per-signature claim
axis (`geofeed_sig_query_claim`) is derived inside the upsert from the signature
range and the caller's `query_network`, never supplied — so a stored claim can
never contradict the `geofeed_sig_*` columns beside it. `None` on either side
(unsigned feed, or no comparable query network) yields `NotApplicable`;
`geofeed_sig_start.is_none()` tells those apart.

**Ordering assumption.** `upsert_rdap_result`'s `signature` and `query_network`
are assumed ordered and same-family (`start <= end`, v4 with v4). Guaranteed
upstream through the task pipeline (the RFC 9632 validator and `query_network`
reject inverted/mixed-family ranges), but this is a public API: a caller that
supplies a bad `signature` gets a silently misleading claim rather than
`NotApplicable`, because `classify_range` does not re-check ordering.

### Stale purge

A result row is **stale** when the delegation table no longer vouches for it: no
`nro_ip_networks` row both *contains* the result's address and carries the
*same* registry. The registry arm catches a network re-delegated to a different
RIR (address-only containment would let the old row survive under its new
owner's block). `STALE_CLAUSE` is shared verbatim by every count/delete. Results
for a registry with *no* delegations are all stale; callers guard against a
partial delegation load before deleting (`task_bin::stale::sweep_registries`).

Containment is probed against the byte-decomposed bounds rather than with
`network >>= addr` — see
[#byte-decomposed-bounds](#byte-decomposed-bounds) for the encoding and the
disjointness invariant it rests on.

`begin_stale_purge_tx` bundles the two things a purge must get right:

- **`REPEATABLE READ`** pins one snapshot so the guard counts and the doomed
  sets the deletes select are computed against the *same* state. Under the
  default `READ COMMITTED` each statement takes a fresh snapshot, and a
  delegation-table commit landing between guard and deletes (the `nro-enqueue`
  sweep holds a *different* advisory key and does not block it) could let the
  deletes remove far more than the volume guard approved.
- **The advisory lock** (`STALE_PURGE_ADVISORY_KEY`) serializes purge-vs-purge
  (the `nro-dequeue` drain-edge sweep and a `geofeed-purge` run). Deliberately
  the *try* form, not blocking `pg_advisory_xact_lock`: a contended purge has
  nothing to wait for (the holder is deleting the same doomed set), so standing
  down is correct and keeps the drain-edge sweep from parking an uninterruptible
  SQL wait a SIGTERM could not break.

Callers should not open the purge transaction themselves — use
`begin_stale_purge_tx`, which pairs the lock with the isolation level the
guards require.

`delete_stale_results_tx` is one statement: doomed addresses selected (bounded
by `batch`), their dependent `geofeed_entries` counted against the same
snapshot, then the results deleted (cascade removing those entries). All CTEs
share the snapshot, so the cascade count is taken *before* the delete's effects
are visible — exactly the entry rows about to be removed. Loop until `(0, 0)`.

## geofeed

Each valid RFC 8805 line is a row mapped back to the `rdap_results` row that
advertised the feed. `find_containing` answers "which rows' networks equal or
contain this IP/CIDR" via `prefix >>= $1` (GiST `inet_ops`).

**Claim axes.** Each row carries two `GeofeedClaim`s: `claim` against the IP
network of the RDAP query that referenced the feed, and `sig_claim` against the
feed's RFC 9632 RPKI signature range. `classify_prefix` computes both from a
prefix and an optional reference range (missing/malformed signature range →
`NotApplicable`); the dequeue assigns them before persisting. The third,
per-*signature* axis lives on `RdapResult::geofeed_sig_query_claim` and is
computed by `classify_range`, since neither side need be CIDR-aligned.

**Ordering assumption.** `classify_prefix`/`classify_range` assume ordered
(`qs <= qe`), same-family inputs; callers enforce this upstream. An inverted
range is not re-checked and classifies as overclaimed/partially-overclaimed
rather than `NotApplicable`. Cross-family pairs are disjoint → `Overclaimed`
(`IpAddr` ordering: all v4 precede all v6).

**Fan-out and the contained listings.** The same prefix may legitimately appear
under several `rdap_result_address` values (different feeds advertising the same
network) — intended provenance, not a bug. The contained-listing reads
(`list_contained`, `list_contained_for_registry`, `list_contained_for_country`)
collapse that with `DISTINCT ON (prefix)` → **one row per distinct prefix**,
carrying the owning `Registry` (on `rdap_results`, joined via
`rdap_result_address`).

- **Registry well-definedness.** `contained` attributes a prefix to at most one
  registry (NRO delegations are disjoint), so the collapsed row's `registry` is
  well-defined regardless of which duplicate won. That disjointness is a domain
  invariant, not a DB constraint: a prefix `contained` under two registries
  would be silently attributed to the lowest `id`, with no ambiguity signal.
- **Representative provenance.** A listing row's `rdap_result_address` /
  `line_number` identify the *winning* row (lowest `id`, oldest insert) and are
  representative, not authoritative — use `find_containing` for per-feed
  provenance.
- **Country is representative, not authoritative.** A prefix two feeds
  geolocate differently (one `DE`, one `FR`) surfaces once in *each* country's
  listing — conflicting feeds stay visible per-country rather than being merged.
  The unfiltered `list_contained` can report `alpha2code = NULL` (the winning
  row declared no country).

**Country case-folding.** Matched case-insensitively at the API, canonical
uppercase in storage: `replace_entries` folds every code with
`to_ascii_uppercase` before binding; the schema `CHECK` rejects anything that
bypasses it. The fold lives on the one write path so the index-keyed invariant
is kept centrally. Asymmetry: the caller's own `NewGeofeedEntry` keeps the case
it was handed — compare against rows read back, not the value passed in. One
`UNNEST` means **one** bad code fails the **whole** batch for that address; the
fold is ASCII-only, so a non-ASCII code reaches the `CHECK` unchanged and is
rejected (unreachable via the task pipeline's RFC 8805 validator, but a direct
caller should validate).

**Conditional replace.** `replace_entries` first hashes the derived set
(`entries_hash`: SHA-256 over a canonical `v1` serialization of the exact
tuples it would write, with the same `alpha2code` fold) and compares it against
`rdap_results.geofeed_entries_hash`. Equal → `ReplaceOutcome::Unchanged`, and
the `DELETE` + bulk `INSERT` is skipped: the stored rows are byte-identical to
what a rewrite would produce, so a re-dequeue of an unchanged feed costs one
column read instead of tens of thousands of index writes. Different → the
replace runs and the new hash is stored in the same transaction. The hash
covers the *derived* set, not the raw feed bytes, because `claim`/`sig_claim`
depend on the per-dequeue query network and signature range. The hash column
is owned by this path, not by the result upsert, so the old hash survives the
upsert that precedes the replace. `Unchanged` reports zero rows written —
callers that count stored rows should count the `Replaced` arm only.

**Pagination.** Keyset-paginated by prefix: `after = None` for the first page,
then the last row's `prefix`. The cursor is exclusive; a page shorter than
`limit` means the end. Order is Postgres `inet`: all v4 before all v6, then by
address, then mask length **ascending** (`/8` before `/16` before `/24`).
`limit < 0` is rejected by Postgres (`LIMIT must not be negative`); `limit == 0`
is accepted but returns an empty page indistinguishable from end-of-set — pass
a positive page size. An empty/unknown country code is **not** an error (every stored code is exactly two ASCII `A-Z`
bytes, so a non-matching code never matches); "no such country" and "country
with no stored prefixes" are left for the caller to distinguish.

**Why four SQL texts instead of `OR` guards.** The tempting single query writes
optional predicates as `($1::rir_registry IS NULL OR r.registry = $1)` and
`($2::inet IS NULL OR e.prefix > $2)`. That traps the cursor: under a *generic*
plan Postgres can't fold the guard, so the cursor degrades from an index seek to
a post-filter over the whole partial index. Measured on a 10k-row contained set,
cursor near the end:

```text
OR-guard: Filter: (($1 IS NULL) OR (prefix > $1))  Rows Removed by Filter: 9961   0.549 ms
clean:    Index Cond: (prefix > $1)                                              0.023 ms
```

`plan_cache_mode = auto` hides this by preferring custom plans, but sqlx caches
prepared statements per connection and Postgres may promote to the generic plan
— the degradation is a matter of when, not if. A SQL text per
`(registry?, cursor?)` combination keeps `e.prefix > $n` a clean `Index Cond`
under both flavours. `claim = 'contained'` stays a **literal** in every variant
for the same reason (a bind parameter there breaks the partial index's predicate
matching under a generic plan). `list_contained_for_country` follows the same
rule with two texts; there the country predicate lands on the leading column of
`geofeed_entries_country_contained_idx`, so the whole read is a seek.

**`list_countries` SQL shape.** The distinct-prefix count folds through a nested
`SELECT DISTINCT` (not `COUNT(DISTINCT prefix)`): the inner projection asks for
exactly the leading columns of `geofeed_entries_country_contained_idx` in that
order, so the planner satisfies `DISTINCT` off the index order (a `Unique` over
an index-only scan, no `Sort`) and the outer `GROUP BY` folds an ordered stream
into a `GroupAggregate` — ~4× faster than the `COUNT(DISTINCT)` shape on a 12k
table. The index-only half needs the visibility map caught up (autovacuum keeps
it there); a freshly bulk-loaded never-vacuumed table falls back to a
heap-reading `HashAggregate` (still faster, no longer index-only). Result is
bounded at 26×26 = 676 rows by the column `CHECK`, so it is deliberately
unpaginated. Lines with no declared country are excluded — an undeclared country
is not a country — as are the overclaimed classes.

## nro

Two tables (`nro_ip_networks`, `nro_asn_allocations`), each row tied to its
holding organization by `(registry, reg_id)`. Splitting IP networks and ASN
ranges into two tables — each carrying the org key — preserves the relationship
between an org's ASNs and its IP networks while giving each a natural index.
Reads: containment (`networks_contained_by` `<<=`, `networks_containing` `>>=`,
both GiST; `asns_containing` for the ASN-range direction), by-organization
(`networks_for_org`/`asns_for_org`), and cross-resource by organization
(`asns_for_ip` resolves an IP to its org's ASNs; `networks_for_asn` the
reverse). Rows with no `reg-id` cannot resolve an org and are skipped.

**Intra-batch dedup.** `INSERT .. ON CONFLICT DO UPDATE` cannot affect the same
row twice in one statement (Postgres raises `21000`), so a batch with two rows
sharing the conflict key (a repeated line, or two spellings canonicalising to
the same `network` / `(registry, asn_start)`) must be deduplicated before the
`UNNEST`. `keep_last_by_key` keeps the **last** occurrence and preserves input
order — mirroring the queue's last-write-wins intent.

### Byte-decomposed bounds

`nro_ip_networks` carries `net_start` / `net_end` — the same range as `network`,
decomposed to big-endian bytes (4 for v4, 16 for v6) and indexed
`(registry, family, net_start, net_end)` — so the stale purge's containment test
is a b-tree probe instead of a GiST range walk.

Big-endian is load-bearing: b-tree `bytea` ordering is an unsigned `memcmp`, which
makes it *exactly* numeric address order including for 128-bit IPv6, where a
signed `bigint` would sort every top-bit-set address below every one without it.
`byte_bounds(IpNet)` derives both values and `upsert_ip_networks_tx` computes
them rather than accepting them, so no writer can drift from the `network` column
it mirrors.

**The probe is sound only under disjointness.** While `nro_ip_networks` is
pairwise disjoint within each registry, the network with the largest
`net_start <= addr` is the only possible container, so one backward index scan
settles it. Break that and the answer stops being "slow" and becomes "wrong": with
`10.0.0.0/24` and `10.0.0.3/31` both present, `10.0.0.5` is covered but the
probe picks the larger-start `/31` and says it is not — and this predicate drives
`DELETE`s.

`count_overlaps_for_registry_tx` therefore audits it inside the purge's own
`REPEATABLE READ` snapshot, before any count that uses the probe; a non-zero count
stands the sweep down (`task_bin::stale::SweepSkipReason::OverlappingDelegations`).
It compares each row's `net_end` with the next row's `net_start` in index order —
adjacency suffices, since `end_k < start_{k+1}` for every `k` implies
`end_i < start_j` for any `i < j`. Per-registry, because that is exactly what the
probe filters on. The loader also reports a whole-table count after each load
(`StoreStats::delegation_overlaps`) so a bad feed surfaces early. The audit is
an index-only scan with no sort: 117 ms for arin's 176k networks, 407 ms for
the whole table, zero heap fetches.

The GiST indexes stay: `networks_containing` / `asns_for_ip` still serve
`network >>= $1` for interactive lookups. Only the purge moved off them.

**Measured on the live table** (665,105 delegations, 88,966 arin results,
128 MB `shared_buffers`):

| | stale count, arin | buffers/probe | index size |
|---|---|---|---|
| GiST `network >>= addr` | 24.9 s (2 workers) | 229 | 287 MB |
| b-tree probe | 1.24 s (1 worker) | 3.2 | 35 MB |

20x on wall clock despite losing the GiST plan's parallelism — the probe is a
`SubPlan`, which Postgres cannot parallelise, so the single-threaded plan is not
a regression. The GiST is larger than `shared_buffers`; the b-tree is not.

Correctness was checked the strong way, not by comparing counts: over all 303,977
distinct `(address, registry)` pairs in `rdap_results`, the probe and the GiST
named the *same covering network row* in every one. Zero disagreements.

The probe needs no `ANALYZE` to be chosen. Against a copy with zero `pg_stats`
rows for `net_start`, the planner still picks the backward index-only scan — the
`ORDER BY … LIMIT 1` wins on avoiding a sort regardless of selectivity guesses.

**Benchmarking trap.** `EXPLAIN` run inside the transaction that built the index
will *not* use it: it falls back to a seq/bitmap scan marked `Disabled: true`
and looks catastrophic enough to trip a `statement_timeout`. Commit the DDL and
plan from a fresh transaction. A "without X it is 1000x slower" comparison is
worthless if both arms were measured inside that transaction — that is how a
since-removed `ANALYZE` line acquired a confidently wrong justification.

**Serial guard.** `snapshot_serial` is text. `max_snapshot_serial` casts only
well-formed integers via a regex admitting only digits and capping width at 18,
so the `::bigint` cast cannot overflow (without the bound a long digit string
would pass `^[0-9]+$` and *abort the query* rather than being ignored). Callers
use the max to refuse a `delete_stale_tx` that would run *backwards* over newer
data. A sweep must re-read the max *after* taking `lock_sweep_tx`: the value
read before the load is stale by whatever another producer committed meanwhile,
and the delete re-evaluates its `WHERE` at execution time, so the guard must be
re-checked under the same lock that serialises the delete.

**Sweep lock.** `lock_sweep_tx` takes a transaction-scoped
`pg_advisory_xact_lock` deliberately: a session-level `pg_advisory_lock` would
*stay held* when its connection returned to the pool. The blocking wait is
bounded by the other producer's delete — one statement over the delegation
tables. (The stale-results purge uses a *different* key,
`results::STALE_PURGE_ADVISORY_KEY`, so the two purges never serialize against
each other.)

**Destructive op.** `delete_stale_tx` is the pipeline's only destructive
operation. Every guard (serial present, feed complete, not running backwards,
volume within tolerance) lives with the caller (`task_bin::nro_store::sweep`),
because a sweep against a partial feed would delete a whole registry.
`count_stale`/`delete_stale_tx` use `IS DISTINCT FROM` so `NULL`-serial rows
count as stale (a serial-less load's row is not this snapshot's row); callers
must still refuse to sweep when *their own* serial is `None`, where the same
operator would match every serial-bearing row.

## psl

Each ICANN PSL line is a row stored with its labels *reversed* (`co.uk` ->
`uk.co`), turning suffix matching into a b-tree prefix equality:
`WHERE reversed = ANY($1)` over the dot-prefixes of the reversed query domain
returns every candidate in one round-trip. `resolve` returns the eTLD, the
registrable eTLD+1 (if any) and the matched entry; longest match wins, and an
exception overrides the wildcard it sits under.

**Normalisation.** Both stored `suffix`/`reversed` and the query domain are
normalised to punycode A-labels via `idna`, so a Unicode entry (`com.рф`) and
its `xn--` spelling collapse to one form. `NewPslEntry::from_entry` owns the
write-side normalisation and `resolve` mirrors it on the read side, so the two
agree. The `*.` / `!` markers are stripped before normalisation, and any
residual `*` (e.g. malformed `*bar.foo`) is rejected — `idna` does not reject
`*`, so the guard keeps marker debris out of the match key.

**RDAP coverage.** Each row carries a `has_rdap` flag (whether its TLD was
covered by the IANA RDAP bootstrap at extraction time; `db` only persists it,
`psl-extract` computes it). `resolve`/`is_in_scope` take an `RdapScope` so the
caller chooses which TLDs participate. The flag is **TLD-level** — every row
under a TLD carries the same value — so a scope filter removes whole TLDs
consistently and never splits a wildcard base (`*.ck`) from its exception
(`!www.ck`); longest-match / exception-override semantics stay intact. The
scope predicate is a compile-time constant appended to the SQL (no user input
reaches the string), so the UNIQUE index on `reversed` still drives the lookup.

**Resolution rules** (`resolve_matches`, pure over the candidate list and matched
rows; `c[i]` = first `i` reversed labels joined, iterated longest→shortest):

- exception at `c[i]` (needs `i >= 2`) → eTLD = `c[i-1]` (exception minus its
  leftmost label), registrable = the exception name itself;
- normal at `c[i]` → eTLD = `c[i]`;
- wildcard at `c[i-1]` (needs `i >= 2`) → eTLD = `c[i]` (base + one label).

**Replace is a snapshot.** `replace_all` deletes every row then bulk-inserts the
supplied list in one transaction — the PSL is a snapshot, not an append-only
log. A duplicate `reversed` key (malformed list) aborts the whole replace rather
than storing an ambiguous suffix.

## task_runs

One row per run of a named support task, so binaries publish a machine-readable
summary and one task can observe another's live state. Two run shapes share the
table:

- **One-shot tasks** (enqueue, download, extract): `running → completed | failed`.
- **Persistent workers** (`nro-dequeue` serve mode): a single live row flipping
  between `running` (claimed work this round) and `idle` (empty round), bumping
  `heartbeat_at` every round. A crashed worker stops heartbeating, so `idle` +
  a stale heartbeat is distinguishable from a genuinely idle one — exactly what
  `worker_is_idle` checks.

`heartbeat`'s update is guarded by `finished_at IS NULL`: a late or retried
heartbeat can never resurrect a terminal run. `latest_run_idle` returns the
latest run *and* the idle verdict in one atomic read — the flag is computed by
Postgres (status `idle` **and** heartbeat within `max_stale`), so row and
verdict can never disagree, unlike calling `latest_run` and `worker_is_idle`
separately (which can straddle a concurrent new run). `prune_terminal` never
touches live (`running`/`idle`) rows, so pruning can't erase the state an
observer is waiting on.

## metrics

Hourly dequeue-rate store: one additive row per UTC hour per RIR, so the drain
rate is observable mid-drain rather than only at the end. Writes are
**upsert-additive** on `(bucket, registry)`: a caller hands in the *delta* since
its last flush and the row accumulates — crash-tolerant, because a worker
restarting mid-hour adds its post-restart deltas to the same row instead of
clobbering the pre-restart ones, with no baseline read back first. The rate
columns (`requests_per_min`, `burst`) are *replaced*, not added: they describe
the configuration in force, so the most recent writer wins.

Alongside the throughput counters the row carries the geofeed change-classification
counters (`geofeeds_new`, `geofeeds_changed`, `geofeeds_cleared`,
`geofeeds_unchanged`), also additive. Their semantics live in
`crates/db/migrations/README.md#dequeue_hourly_metrics`.

**Reading the rate.** Wall-clock throughput is diluted by idle time, so the row
carries `busy_secs` — seconds the worker was *not* parked in the idle poll.
`processed / busy_secs * 60` is throughput per non-idle second: never an
overstatement of what the registry gave, but not a pure query rate either. Read
it against the stored `requests_per_min` (what the worker had *configured* that
hour) to spot throttling — but confirm against queue depth that a low number
means "turned away" not "nothing to do". `busy_secs` is "non-idle wall clock",
not "time making RDAP requests": the drain-edge stale sweep, shutdown release
loop and heartbeat/claim round-trips all land in it while contributing nothing
to `processed`, so an hour with a long sweep under-reports the query rate.
`busy_secs + idle_secs == window` is checkable from the row alone. A row with
`processed = 0` and full `idle_secs` is written deliberately — it distinguishes
"worker alive with nothing to do" from "no worker heartbeat ran this hour" (no
row at all).

**Bucket truncation.** `hour_bucket` truncates a UTC instant to the exact hour
start so every row for an hour is byte-identical and merges into one upsert
target. Sub-second precision is dropped on purpose: `timestamptz` keeps only
microseconds, so a nanosecond-carrying bucket would not compare equal to the
value read back. The epoch remainder is used rather than field setters to avoid
fallible-component unwrapping; `rem_euclid` keeps it correct for pre-epoch
timestamps.

**Retention.** `prune` is scoped to one registry on purpose: every worker runs
it when it closes an hour, so an unscoped delete would have each worker sweep
the same rows over and over. `recent` takes `hours: i32` (not `i64`) because the
SQL needs `make_interval(hours => ...::int)` — the wide type would mean a silent
truncating cast in a public signature (the usable window is ~245,000 years).
`recent` is the operator-facing read; not dead code just because no binary calls
it yet.

## Error stores

`geofeed_errors` (fetch/parse problems) and `rdap_errors` (RDAP-query problems)
are sibling tables, kept **separate** because the failure vocabularies and column
sets genuinely differ (a geofeed error names an `href` and carries per-line
context; an RDAP-query failure has neither). Both let a later public lookup
answer "what is wrong with the X behind this IP" without log scraping, and both
are retired by the same stale-purge sweep as the results.

**No foreign key.** Neither table has an FK to `rdap_results`. A fetch/query
failure fails the whole dequeue item, so no result row is stored for it — a
cascading FK could not cover exactly the errors that most need recording.
Instead the purge mirrors the results' staleness predicate against each table's
own `rdap_result_address` + `registry` pair (`delete_stale_errors_tx`),
deliberately independent of `rdap_results`: a failure has no result row beside
it, but its address can still be undelegated, and the purge must retire it all
the same.

**Lookup key.** Both use a two-sided range `query_start <= $1 AND query_end >=
$1` rather than the `inet` containment operator, because the key is a bare
start/end pair, not a CIDR. They differ in *which* range:

- `geofeed_errors` hangs under the RDAP **query network** (the network object
  the RDAP lookup returned).
- `rdap_errors` hangs under the **delegated network** — the key difference from
  its sibling, whose errors hang under a response network that a failed query
  never produced; the block size is reconstructed from the record.

Stored pairs must be same-family and ordered. For `rdap_errors` the schema's
`rdap_errors_range_ordered` `CHECK` enforces it, because `replace_errors_tx` is
a public API and an inverted or cross-family pair would silently match every
address between the two ends. When no range is determinable, both columns fall
back to the queried address itself (the degenerate `(addr, addr)` range
trivially contains it). Because stored pairs are same-family and ordered, a v4
query can never match a v6 row and vice versa: all v4 sort before all v6, so
the two-sided comparison fails for every cross-family pair.

**Latest verdict per address.** `replace_errors*` delete an address's existing
errors and insert the new set, so the table always shows the latest verdict: a
clean re-run clears the address's errors, and a later failure replaces them. The
fetch/query-failure paths record through the pool variant (`replace_errors`)
because their item never reaches the result-store transaction.

**`code` / `detail`.** `code` is a stable snake_case sub-classification (free
text by design, so new codes need no schema change); `detail` is display text
and must not be parsed by callers. The full code taxonomy lives in the
migrations README.

**Volume guard.** `count_for_registry_tx` is the denominator for the purge's
volume-tolerance guard: the guard must weigh the error table against the results
table so a truncated delegation load cannot wipe a registry's whole error set
while the results-only ratio stays blind to it (failure errors live in blocks
that store no result row).

## testutil

`fresh_db()` spins up a throwaway Postgres container and returns a connected,
migrated handle plus the URL (so a test can open a second connection without
re-deriving it). Exposed only with the `testutil` feature so downstream crates
(`task-bin`) reuse the same setup instead of duplicating testcontainers
boilerplate. `TestDb`'s fields drop in declaration order: the pool is dropped
**before** the container, so the pool's background reaper shuts down before the
database it points at disappears. The image is pinned to a modern Postgres
because the schemas use core `gen_random_uuid()` (Postgres 13+).
