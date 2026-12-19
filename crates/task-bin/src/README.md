# `task-bin` — Rust API commentary

The library half of the task binaries. The pure, offline-testable logic and
shared CLI plumbing live here; `src/bin/*.rs` are thin CLIs over it. Schema
rationale lives in [`../../db/migrations/README.md`](../../db/migrations/README.md)
and the `db` crate's API commentary in
[`../../db/src/README.md`](../../db/src/README.md); this file covers the
pipeline design — what each stage guarantees and the invariants callers and
operators must know. The sources keep only field-level and short "what it
does" comments; the reasoning lives here.

## Conventions

- **Errors.** Each module has a domain `thiserror` enum for failures that
  abort a run; per-item failures are logged, counted and retried instead of
  aborting. Unless an item's own doc says otherwise, the only failure is the
  module's DB/IO variant.
- **Config resolution.** Every flag is env-readable: CLI flag → real env →
  `.env` file → built-in default (clap `env` + `dotenvy`, loaded before
  clap reads the environment). A blank value is a startup error, never a
  silent fallback.
- **Retention is per-task.** Every binary prunes its own old terminal
  `task_runs` rows at startup; live `running`/`idle` rows are never touched.
- **Recording never changes exit status.** A failed terminal write is logged,
  not surfaced, so it cannot mask the error the caller is about to return.

## binaries

Each file in `src/bin/` is auto-discovered by Cargo as its own binary —
adding a task tool means dropping a new `src/bin/<name>.rs` that leans on
the library modules, no `Cargo.toml` churn.

- **`db-migrate`** — the deploy's schema entry point (rcode3-pyinfra runs
  it before the task/cron workloads). Forward-only: there are no
  down-migrations, so it never reverts; re-running against an up-to-date
  database is a no-op. Requires a database — the connection string arrives
  via a `--env-file`, so the password never appears on a command line.
- **`queue-purge`** — deletes only terminal (`done`/`failed`) jobs,
  measured by `updated_at` at the terminal transition. `pending`/`running`
  rows are active work — a `running` row whose lease lapsed is still
  reclaimable — and are never touched. Batched so a backlog never pins a
  long transaction. Topic-restrictable, dry-run capable.
- **`geofeed-purge`** — the standalone, cron-schedulable form of
  `nro-dequeue`'s drain-edge sweep: deletes stale results, cascades their
  `geofeed_entries`, and sweeps `geofeed_errors`/`rdap_errors` on their
  own staleness predicates (no FK to cascade from). The guards in
  [`#stale`](#stale) stand the sweep down — reporting the reason, never silently
  deleting nothing — on an empty delegation table, a registry with no
  delegations, or a stale share over tolerance.
- **`geofeed-export`** — writes every distinct `contained` geofeed entry
  to a dated RFC 8805 CSV (`geofeed-YYYY-MM-DD.csv`) in
  `GEOFEED_EXPORT_DIR` for the Geofeeds app to serve, then prunes dated
  exports past the retention window. Atomic: the body streams to a
  per-process `.part-<pid>` file, is flushed and fsynced, then renamed
  into place — the rename is the commit point, so a reader never sees a
  half-written day. An empty contained set writes nothing (an empty file is
  not a geofeed). Runs daily after `geofeed-purge` so the export reflects
  the day's reconciled data. See [`#geofeed-export`](#geofeed-export).
- **`geofeed-query`** — one-shot: takes one or more IP prefixes, queries
  RDAP (IANA-bootstrapped), and when the response advertises an RFC 9877
  geofeed, fetches, validates and stores it through the exact same
  per-item core `nro-dequeue` uses ([`process_ip`](nro_dequeue.rs)),
  bypassing the durable queue — the stored rows carry no `job_id`. The
  registry is inferred from the bootstrap-resolved RDAP host (override
  with `--registry`). Prints a per-prefix report (stored / 404 / failed,
  geofeed href, entry rows, signature) and exits non-zero if any prefix
  failed. No heartbeats, no stale sweep, no hourly metrics: it is a
  single lookup, not a drain episode.
- **`nro-dequeue`** — one process, one worker per RIR (all five by
  default, or the `--registry` subset). Each worker drains its own
  registry-scoped topic with its own per-host token bucket and heartbeats
  its own `task_runs` row (`nro-dequeue/<registry>`) — the per-RIR
  signal `nro-enqueue` gates on. Persistent: an empty queue sleeps
  `--idle-poll-secs` and re-checks rather than exiting; `--once` drains
  and exits. A single SIGTERM (or Ctrl-C) shuts all workers down
  gracefully — each stops claiming, releases claimed-but-unstarted rows to
  `pending`, and lets its one in-flight item finish. The effective
  `--claim-batch` is capped to the rate × lease window (see the cap site).
- **`nro-enqueue`** — enqueues each per-RIR IP delegation of the latest
  snapshot, gated on each registry's dequeue worker being `idle` (skip
  busy ones, refuse only if none is idle; `--force` enqueues everywhere).
  AS-number records are never queued — they are not IP resources, so the
  dequeue has no RDAP query for them; the producer still persists them to
  `nro_asn_allocations`. `--dequeue-idle-max-secs` must exceed the
  dequeue's `--idle-poll-secs`. The gate is check-then-insert (single
  enqueuer).
- **`nro-extended-stats`** — atomic publish: the body streams to a
  per-process `.part` file, is validated and loaded, then renamed into
  place. The rename is the commit point, so `nro-enqueue` never globs a
  snapshot whose reference tables were not written. Producer-owned tables:
  the delegation tables advance with every snapshot even while every
  dequeue worker is still draining and the enqueue refuses. Loading also
  deletes — the file is a complete snapshot, so rows it left out are
  retired (the only destructive step; guards in
  [`#nro-store`](#nro-store)). A database is required: the table write *is* the run's
  output, so a missing `DATABASE_URL` fails *before* spending the ~57 MB
  download rather than degrading to a silent no-op.
- **`psl-extract`** — emits three committed artifacts for `include_str!`
  by a consuming crate: the RDAP-gated `>= --min-labels` suffix list
  (`psl_2plus.txt`), the full ICANN public suffix list (`icann_psl.txt`,
  authoritative for eTLD+1), and the RDAP-covered TLD set
  (`rdap_tlds.txt`).

## cli

Shared plumbing so the binaries stay thin: a blocking HTTP client builder,
a one-shot text fetcher that maps non-success statuses to errors, a
streaming download, a capped first-line reader, and an exit-code wrapper
that prints `<name>: <error>` so failures are attributed to the binary
that produced them.

- `download_to_file` exists for large payloads (the NRO extended-stats
  file is ~57 MB) where buffering the whole body as a `String` would be
  wasteful; the body is copied straight to disk, so peak memory stays
  flat regardless of file size.
- `read_first_line` is capped at 4 KiB and decoded lossily, so a
  pathological payload with no newline (or invalid UTF-8) can neither
  allocate the whole file nor fail — the caller's guard simply sees a
  non-matching first line. An empty file reads as `""`, letting callers
  distinguish "nothing there" from "a first line that is present but
  wrong".
- The value parsers trim surrounding whitespace and reject a blank value
  as an explicit startup error, never a silent fallback to a default — a
  forgotten `NRO_ENQUEUE_BATCH_SIZE=` must surface as the configuration
  mistake it is.
- **`parse_bounded` is integer-only.** `NaN` compares false against both
  `<` and `>`, so a float instantiation would silently *accept* `NaN`.
  Float flags use `parse_ratio`, hand-written with an explicit finiteness
  check — do not "deduplicate" it into `parse_bounded`.
- `DbArgs` replaces the `db` crate's former `from_env`: the CLI owns
  reading `DATABASE_URL` and the `DB_*` pool knobs through clap's `env`
  feature. `to_db_config()` returns `None` only when genuinely unset (a
  blank was rejected at parse time) — queue workers that require a
  database treat `None` as fatal; best-effort binaries run offline
  without recording.

## nro

Pure, offline-testable pieces shared by the NRO binaries: the canonical
source URL, the timestamped-filename builder, the payload sanity guard,
the per-line record classifiers, and the latest-file picker. All network,
filesystem and queue work lives in `cli` and `nro_queue`, so this module
is testable without touching network, disk or a queue.

- The NRO **extended statistics** file is the five RIR registries'
  delegated-resource records merged into one pipe-delimited stream.
  Unlike the plain delegated-stats format it carries per-record integrity
  hashes and an `e-stats` marker, and opens with an NRO serial record
  `2|nro|<date>|<serial>|<start-asn>|<date>|+0000`.
- The download timestamp uses a compact, filesystem-safe RFC 3339 basic
  form (`%Y%m%dT%H%M%SZ`). Full RFC 3339 with `:` colons is legal on
  Linux but breaks on Windows and trips a few tools, so the colon-free
  spelling is used for the on-disk name while staying unambiguously UTC.
- The sanity guard checks only the *first* line (the NRO serial record)
  rather than parsing the whole ~57 MB stream — mirroring the PSL
  module's "refuse a malformed payload" philosophy at O(1) cost.
- Classifiers key off the pipe fields: the serial record starts with
  `2|nro|`, aggregate summary records end with the `summary` marker,
  IANA reserved records lead with the `iana` registry, and AS-number
  records carry `asn`/`autnum` in the type field.
- A parsed `DelegationRecord::Ip` carries one or more **exact CIDR
  blocks**: a CIDR-aligned IPv4 record yields one, a non-CIDR IPv4 record
  is decomposed into its canonical blocks (all sharing the original
  `record_count`), and an IPv6 record yields one block from its prefix
  length. An `Asn` record carries an inclusive `[start, end]` range.
- The IPv4 decomposition is greedy: at each cursor take the largest
  power-of-two block that is both address-aligned and fits the remaining
  span; a range spilling past the end of the IPv4 space is rejected as
  malformed.

## nro-store

The producer-side loader for the delegation tables — the half of the old
`nro-enqueue` pipeline that populates the reference tables, split out so
the **producer** binary owns it: every snapshot is UPSERTed in the same
run whether or not a dequeue worker is idle. `nro-enqueue` keeps only
the queue.

- **Latest-state UPSERT.** Rows key on `network` / `(registry,
  asn_start)`, so a load is idempotent and a failed run can be re-run
  against the same artifact. `snapshot_serial` records which snapshot
  last wrote each row.
- **Per-batch atomicity only.** Records are buffered and flushed every
  `batch_size` in one transaction — short transactions keep write locks
  off the gateway's readers — so a full feed is ~800 independent commits
  and a mid-load reader sees a mix of snapshot *N* and *N-1*. Each row
  is whole; there is no whole-load atomicity, and retiring is a separate
  step.
- **Nothing is silently dropped.** Unparseable lines are counted in
  `StoreStats::unparsed`, and every write and rejection is kept per RIR
  in `by_registry`, so one registry's format break shows as its own
  count rather than diluting the global one.
- **No idle gate.** The reference tables are cheap latest-state data,
  not the rate-limited resource, so they always advance to the newest
  snapshot.
- **Line routing is pure.** A line's classification (`classify` →
  `LineKind`) is a pure function, so routing is testable without a
  database and `store_stats` stays a thin accumulate-and-flush loop.
- **Staleness sweep, with guards.** The file is a *complete* snapshot,
  so rows this load did not touch have left the delegation set and the
  sweep retires them — what stops a de-allocated network, or an ASN that
  moved between RIRs, lingering under its old holder. Being the only
  destructive step, it withholds on any doubt: no serial, a RIR missing
  from the feed, a serial older than what is stored, or a deletion over
  tolerance (`MAX_STALE_DELETION_RATIO`, settable via
  `--max-stale-deletion-ratio`). The outcome is reported either way.
- **A wrong sweep is survivable.** The tables are a pure projection of
  the feed, so an over-eager sweep is corrected by the next successful
  load — the net under residual cases the guards cannot see, such as a
  file truncated *after* its serial record.
- **One producer at a time.** The sweep takes a transaction-scoped
  advisory lock; the load as a whole assumes exclusive write access.

### Sweep guards

The premise is that the NRO file is a complete snapshot: a row whose
`snapshot_serial` is not `serial` was not described by this feed, so the
delegation is gone. Each guard exists because that premise fails in a way
that would delete good data. Guards run cheapest-first, and direction
comes before volume because a backwards replay would trip the volume
guard too — reporting the cause beats reporting the symptom. A complete
daily snapshot only drops rows that genuinely left the delegation set —
a few tenths of a percent a day — so a larger share means a truncated
or partial feed, and the sweep stands down instead.

- The pre-transaction guards are advisory — a second producer may commit
  between a probe and the delete — so the direction check is repeated
  *inside* the delete transaction, after `nro::lock_sweep_tx` has
  excluded every other sweep. That re-check is what makes the guard set
  actually hold: the delete re-evaluates `IS DISTINCT FROM $1` at
  execution time, with the other producer's rows in scope. The volume
  guard deliberately stays outside the lock — its job is telling a
  truncated feed from a day of churn, not arbitrating between producers.
- A sweep failure aborts the whole pass: the upserts are already
  committed and will be re-converged by the next run, but a database
  that cannot answer the guards is not one to run a destructive
  statement against.
- `IncompleteFeed` is *registry* completeness, not per-table
  completeness: a feed that mentions every RIR but whose IPv4 lines all
  failed to parse for one of them passes this guard and would sweep that
  registry's network rows. The volume guard is the backstop there, since
  a whole registry's worth of networks is far more than a day of churn.
- `by_registry` counts are rows **pushed**, not rows held: they can
  exceed the flat counters when a batch carries duplicate conflict keys
  that the DB collapses before the `UNNEST`. The flat counters stay
  authoritative.
- After the sweep, `store_stats` reports within-registry overlaps
  (`StoreStats::delegation_overlaps`) in the run detail and as a stdout
  warning. A report, not a failure: an overlap can be transient. What
  matters is that the next stale purge refuses to run while it persists.

## nro-queue

Pushes every per-RIR **IP** delegation entry into the durable queue, one
registry-scoped topic at a time (`nro-delegations/<registry>`, each
drained and rate-limited by its own worker). Serial, aggregate-summary
and IANA-reserved records are skipped via the pure classifiers in
[`#nro`](#nro), as are AS-number records. This pipeline only queues — the
producer `nro-extended-stats` populates the reference tables.

- **Transactional batches.** Each flush is one `INSERT .. ON CONFLICT DO
  NOTHING` transaction per topic, so a mid-batch failure leaves nothing
  half inserted.
- **Content-addressed dedup.** By default a row's `dedup_key` is the
  record line itself (which carries a per-record hash), so a
  byte-identical delegation is enqueued once ever; a changed record
  re-enqueues.
- **Refresh mode.** `dedup_salt = Some(salt)` (the NRO serial) prefixes
  the key, re-queueing every IP delegation line of the snapshot; the
  same salt twice is a no-op. Skipped record kinds never re-queue — they
  never queue at all.
- **AS numbers are never queued.** An `asn`/`autnum` record is not an
  IP resource, so the dequeue worker has nothing to query for it and
  discards it on arrival — ~118k rows per snapshot of pure churn.
  Skipping them at the source keeps the queue clean; nothing is lost, the
  producer already stores every ASN in `nro_asn_allocations`.
- **Status gate.** Only `assigned` (and `allocated`) IP delegations are
  queued; `available` / `reserved` blocks are skipped (`skipped_status`)
  and never RDAP-queried. The gate runs after the ASN skip and before the
  idle gate, so it applies only to the IP records that would otherwise
  reach the queue. (`allocated` is a forward-looking no-op — the current
  NRO extended-stats file carries only `assigned`/`available`/`reserved`.)
- **Idle gate.** The caller passes an `allowed` set of idle registries;
  records outside it are skipped (`skipped_busy`) so a draining RIR
  never gets a second snapshot piled on.

## nro-dequeue

Drains the durable queue produced by `nro-enqueue` and, for every IP
delegation record, issues an RDAP query through `icann-rdap-client`
(resolved via the IANA bootstrap), UPSERTs the JSON response into
`db::results`, and — when the response advertises an RFC 9877 *geofeed*
link — downloads that geofeed and stores it alongside.

The per-item processing lives in `nro_dequeue::process_ip`, which is
queue-agnostic: it takes the address, registry, delegated range and a
`job_id: Option<i64>`. `nro-dequeue` passes the claimed job's id and the
delegated range parsed from the NRO record; one-shot callers
(`geofeed-query`) pass `None` and the range of the prefix they were
given, so the stored rows carry no queue provenance and the error rows
are keyed to the queried prefix rather than the registry's delegation
record. Entry claim classification is unaffected either way (it uses the
query network from the RDAP response), and the query, geofeed
validation, signature capture and error recording stay one shared code
path.

- **DB-backed, at-least-once.** Work is claimed with
  `queue::claim_one_per_partition`, which takes a lease and uses
  `FOR UPDATE SKIP LOCKED`. A crashed worker's in-flight rows become
  reclaimable once their lease lapses, and multiple consumers can run
  safely.
- **AS-number records are a defensive backstop, not a normal path.**
  `nro-enqueue` filters them at the source, so a queued AS number should
  not exist; the pipeline still drops any it meets (counted as
  `discarded_asn`) rather than stalling — rows queued by an older binary
  or replayed by hand still land here. Only `ipv4`/`ipv6` records are
  queried.
- **Geofeed claims are classified against the query network.** Each
  stored line records a `GeofeedClaim` for its prefix vs. the IP network
  of the RDAP query that referenced the feed (via `query_network`), and
  each *signed* feed records the same four-way claim for the RFC 9632
  signature's declared range (`geofeed_sig_query_claim`, tallied as the
  `sig_query_*` counters). The signature axis catches what per-line
  claims cannot: a signature broader than the queried resource leaves
  every line `contained` while the authenticator itself overclaims.
- **Unchanged feeds skip the entry rewrite.** `db::geofeed::replace_entries`
  hashes the derived entry set and compares it against the hash on the
  `rdap_results` row before writing; when they match the whole
  `DELETE` + bulk `INSERT` is skipped (counted as `geofeed_unchanged`,
  once per feed). In steady state — feeds rarely change between
  re-dequeues — the large per-address entry churn disappears, and the
  slow-statement warning only fires when a feed genuinely changed.
  When the rewrite does run, the outcome classifies the transition against
  the previous hash: `geofeeds_new` (first non-empty set for the address),
  `geofeeds_changed` (non-empty set replaced by a different non-empty
  set), and `geofeeds_cleared` (non-empty set replaced by an empty one).
  The first empty-set store is not counted as a change. These are
  per-address counts; see `crates/db/migrations/README.md#dequeue_hourly_metrics`
  for the hourly rollup.
- **Geofeed problems are recorded, not just logged.** Every fetch
  failure and every validation report (dropped lines as errors, repairs
  as warnings) is persisted to `db::geofeed_errors`, keyed by the RDAP
  query network so a later lookup can answer "what is wrong with the
  geofeed behind this IP" by containment. The write is
  replace-per-address: the table always shows the latest verdict per
  address, and a clean re-run clears it. Fetch failures record on their
  own transaction (the item never reaches the result store); parse-level
  problems ride the result transaction. A feed rejected as invalid (no
  parseable lines, or non-UTF-8 bytes) fails the job permanently — the
  RDAP result is stored, the rejection is recorded, and the ladder is
  not consumed. Note the accepted risk: a feed host mid-deploy serving
  an empty file permanently fails those items rather than riding the
  ladder out; they are replayable from `last_error`. The drain-edge
  sweep retires them with the results.
- **Per-registry queue + rate limiting.** Each worker drains one
  registry-scoped topic with `queue::claim_many`, and its in-memory
  `HostRateLimiter` applies a per-host token bucket
  (`requests_per_min` sustained rate, `burst` capacity) keyed on the
  host — the registry name maps 1:1 to the RDAP host in practice (the
  geofeed host is tracked under its own key).
- **Dry-run restores the queue.** It claims (to exercise scheduling),
  counts, and then releases every claimed row back to `pending` with its
  `attempts` restored — no network, no stores.
- **Errors are per-item and name the URL.** A failed query/store is
  logged with the RDAP query URL and persisted to `queue_jobs.last_error`,
  counted as `failed`, and the row is retried with backoff until
  `max_attempts`; the run continues so a long drain is not aborted by
  one bad record. A failure raised before any request was issued (a
  bootstrap error) has no URL to name and logs `url=unknown` beside the
  address.
- **Permanent failures skip the retry ladder.** A failure whose outcome
  cannot change between attempts — an RDAP body that will not parse as
  RDAP, a permanent HTTP status on either fetch path (404, 401, 403,
  405, 406, 410), or an advertised geofeed with no parseable lines (or
  non-UTF-8 bytes) — ends the job immediately: terminal `failed` with
  `last_error` recorded, no retries consumed, logged at error level as
  "not retryable". An invalid feed still stores the RDAP result (with
  the CSV dropped and the rejection recorded in `geofeed_errors`); only
  the job's outcome changes. Transient failures (transport glitches,
  429/5xx, store errors) still retry with backoff as before. The
  permanent subset is counted in `failed_permanent` (a subset of
  `failed`, still tallied under its stage). The permanent status set is
  shared between the RDAP query and the geofeed fetch
  (`classify_status` is the single source of truth): a refusal the
  server will repeat is not worth a ladder on either host.
- **Failures are attributed to a stage.** Each failure records which
  stage raised it — `rdap` (the request itself), `rdap_status` (an
  answer that is not a storable status), `geofeed` (an advertised feed
  that could not be downloaded) or `store` (serializing or persisting
  the result) — tallied in its own counter and emitted as a `stage`
  field on the log line. `failed` remains the total of the four, so "did
  anything fail" still reads from one field while "what is failing"
  needs no log scraping. The stage is a log and stats field only;
  `last_error` keeps its URL-leading format.
- **Non-2xx RDAP responses are not successes.** `icann-rdap-client`
  hands back any status as an ordinary `Ok` response, so the status is
  classified here: a 404 means the object is permanently absent,
  finishing the job with nothing stored (counted as `not_found`, never
  retried); a 401/403/405/406/410 is a permanent refusal that fails the
  job without consuming retries (see the permanent-failure note above);
  any other non-2xx is a retryable per-item failure. The
  classification reads the status of a response the client accepted as
  RDAP; a 404 whose body is *not* valid RDAP JSON (a captive portal, a
  broken proxy) surfaces instead as a parse failure and is likewise not
  retried — deliberately, since such a body is not a trustworthy "this
  object is absent" signal but is equally not one the server will fix on
  the next attempt. Note the operational consequence: a transient
  middlebox hijacking RDAP during a drain now fails those rows
  permanently rather than letting the retry ladder ride the outage out;
  they are replayable from `last_error` once the middlebox is gone.
  A 404 deletes nothing: a row an earlier successful
  query left for the same address stays in `rdap_results`, because
  retiring stored results is out of this pipeline's scope.
- **Serve mode + idle reporting.** With `idle_poll` set, an empty round
  sleeps and re-checks instead of exiting, so the worker stays resident,
  and each round heartbeats the `task_runs` row named by `config.run_id`
  `idle`/`running` so `nro-enqueue` can gate on the drain; heartbeat
  failures are logged, never fatal. On `Shutdown`, the loop stops
  claiming at safe points, releases claimed-but-unstarted rows to
  `pending`, and lets the one in-flight item finish.
- **Drain-edge stale sweep.** When a productive round is followed by an
  empty one — the moment the queue has drained — the worker sweeps its
  own registry's stale `rdap_results` before parking idle, via
  [`#stale`](#stale); `geofeed_entries` follow by cascade. The sweep runs
  *before* the idle heartbeat so `nro-enqueue` never starts the next
  cycle against a not-yet-swept table. It fires once per drain episode
  (not per idle poll), is suppressed by `dry_run` and by a triggered
  shutdown, and its counts land in the `stale_*` stats fields. A sweep
  failure is logged and counted as a skip — it never aborts the drain.
- **Hourly rate measurement.** With `config.metrics` set, the worker
  closes one `db::metrics` row per UTC hour for its registry — at the
  loop top, at its existing heartbeat points, and on exit — carrying the
  hour's counter deltas, the seconds it spent busy versus parked idle,
  and the rate it had *configured*. That makes the drain rate observable
  while a multi-day drain is still running, and the gap between non-idle
  throughput and the configured rate is what shows a registry throttling
  below the limit. `busy_secs` is non-idle wall clock rather than pure
  query time, so the figure is diluted by drain-edge sweeps. Suppressed
  by `dry_run`; write failures are logged, never fatal.

### Hourly rollup attribution

The whole window is booked to the *closing* bucket, so work done in the
first moments of a new hour lands in the hour it started from. The error
is bounded by one heartbeat interval (≤69 s at 14/min, ≤160 s at the
6/min default) and keeps every count integral — no fractional splitting
and no per-item hour lookup.

### Signed-feed sum invariant

Exactly one `geofeeds_signed` increment is paired with exactly one
`sig_query_*` tally, so the four `sig_query_*` counters always sum to
`geofeeds_signed`. `tally_signed_feed` is the single place both writes
happen — which is what makes the invariant testable without network
access: the test drives this function rather than a hand-simulated copy
of it. The counters record feeds (and lines) that were *classified*, not
*committed*.

## geofeed

RFC 8805 byte validation. The validation follows the reference validator
in RFC 8805 Appendix A but is deliberately **lenient** (no full ISO 3166
lookup, private space not rejected, a non-canonical CIDR accepted). The
per-field rule list lives in the source at the field checks. A line is a
*valid entry* only when every validated field passes; the file is a
geofeed iff it has at least one valid entry (`is_geofeed`) — recovered
lines count, so a feed whose every line carries only repairable typos is
still a geofeed.

- A leading UTF-8 BOM is stripped so it cannot poison the first entry.
  A line is a comment only when its first non-whitespace char is `#`; a
  `#` inside a field (e.g. a quoted city) is data, not a comment.
- Comment lines are additionally scanned for the RFC 9632 §5 RPKI
  authenticator block. A block is captured only when well-formed: the
  opening range parses to a same-family, ordered pair and at least one
  Base64 chunk was seen before the closing marker. A second opening
  marker, a malformed range, an empty blob, or an unclosed block all
  poison the state so nothing is reported. The captured blob is **not
  validated as Base64** — a feed with stray non-Base64 comment lines
  inside the block yields a blob that cannot be decoded; it is bounded
  by the feed size (which is itself stored).

### Recoverable errors

Many feeds fail the strict rules on typos whose intent is unambiguous. A
line that fails strict validation gets one **repair pass**
(`recover_fields`); if the repaired line then passes the *same* strict
rules, it is accepted as a **recovered** entry — counted in
`recovered_entries` (a subset of `valid_entries`) and recorded in
`recoveries` rather than in `failures`. The repaired values are what get
stored; the raw feed bytes stay on the result row for audit. The repairs,
in pipeline order:

- **Whole-line dequote**: the row was wrapped in quotes as one CSV field
  (a spreadsheet-export artifact); the unescaped row string is re-parsed
  as CSV, recovering the individual fields. This relies on the first CSV
  pass having already unescaped the wrapped field's `""` into literal
  quotes, so `fields[0]` *is* the original row string.
- **Region `_` for `-`**: `US_CA` → `US-CA`.
- **Region whitespace for `-`**: `US CA` → `US-CA`. Both separator
  normalisations collapse any run of `_`, whitespace, or `-` to a single
  `-` and drop edge separator runs, so a sloppy value never lands as
  `US--CA` or `US-CA-`.
- **Bare subdivision region**: a two-letter region with a present, valid
  country is prefixed with it: `CA` under `US` → `US-CA`.
- **Region duplicates the country**: `US` under `US` is dropped (empty
  region) rather than fabricating the nonexistent `US-US` subdivision.
- **Unknown subdivision (last resort)**: a region no other rule can fix,
  with a present, valid country, becomes `<CC>-ZZ` — the country with an
  unknown subdivision — so the line's country information survives instead
  of the whole line being dropped.
- **Prefix range**: a prefix written as `start - end` (any spacing:
  `10.0.0.0 - 10.0.0.255`, `10.0.0.0-10.0.0.255`, space-separated) is
  decomposed into the CIDR blocks it covers. The line's own entry takes
  the first block; any further blocks are persisted as additional
  `geofeed_entries` rows sharing the line's fields, line number, and
  `repaired` flag — counted in `geofeed_entries_synthesized`. A range
  decomposing past `MAX_CIDRS_PER_RANGE` (32) is refused.

Repairs compose (a dequoted line can also get its region fixed), but a
partial repair is never reported: if any unrecoverable failure remains
(e.g. a bad prefix), the line is dropped with its **original** failures,
exactly as if no repair had been tried.

### Trimming

The trim lives in `parse_csv_line` rather than at each field's own
validation site, so the value a rule is checked against is the value
that gets stored. Without it, `US-CA ` passes the region rule (its
pre-dash segment is still a clean `US`) yet lands in the database as a
value distinct from `US-CA`, and a leading space turns an otherwise
valid `US-CA` into a three-byte prefix that fails. Trimming at the
field boundary removes both failure modes at once, and makes a
whitespace-only optional field read as absent — which is what a
publisher who types a space instead of leaving the field blank means.
"Whitespace" is Unicode `str::trim`, not ASCII-only: a non-breaking or
ideographic space reads as whitespace too; csv's narrower ASCII-only
`ByteRecord::trim` would be the inconsistent alternative here. The trim
runs *after* CSV unquoting, so a publisher cannot preserve edge whitespace
by quoting — `"  City  "` still lands as `City`.

### Purity and bounding

The module never logs. It returns `FieldFailure` records so the caller
decides how loudly to complain, keeping this offline-testable. Offending
values are truncated (`VALUE_SAMPLE_LIMIT`) so untrusted feed content
cannot balloon a log line, and the retained failure/recovery lists are
capped (`MAX_TRACKED_FAILURES` / `MAX_TRACKED_RECOVERIES`) so an
adversarial feed with millions of bad lines cannot drive unbounded heap
growth — the truncation flags tell the caller more were dropped. Valid
lines are also parsed into `entries` so the caller can persist each one
as a queryable row without re-parsing the feed.

## geofeed_export

The daily contained-set dump: the whole `claim = 'contained'` set read from
`db::geofeed::list_contained` and written as one RFC 8805 file per day,
which the Geofeeds app serves verbatim under `/geofeeds/files/`. The
query already `DISTINCT ON (prefix)` and orders by `inet`, so the export
is deduped and stable without a sort in this process.

- **The rename is the commit point.** Bytes go to
  `geofeed-<date>.csv.part-<pid>`, are flushed and `fsync`ed, then
  renamed. A crash before the rename leaves only a `.part` file no reader
  looks at; a reader that sees the final name sees the whole file. The
  `.part` suffix carries the pid so two overlapping runs cannot collide.
  A `TempGuard` deletes the temp file on every early-exit path and is
  disarmed by the rename, so a failed run leaks nothing.
- **The manifest is the publication record.** Each committed CSV gets a
  `geofeed-<date>.meta.json` — `{file, day, rows, bytes, generated_at}` —
  staged and renamed the same atomic way. The Geofeeds app reads it to
  decide which day to link in its How-to-use panel and how to label it,
  so a CSV without a readable manifest is *not published* and gets no
  link. The row count lives here because recovering it means reading the
  whole file, which the app must not do per page view. The suffix is
  deliberately not `.csv`, so the app's export validator can never serve
  the manifest itself; field names are a contract with that reader, which
  ignores unknown fields so the format can grow. A manifest write that
  fails is collected in `sidecar_error` and logged at `warn` — the CSV is
  already committed, so the run succeeds — but under this rule the day
  stays unlinked until a `--force` rerun repairs it. A later unforced run
  that finds the day committed and its manifest gone re-reports the same
  `sidecar_error`, so a broken publication cannot go quiet after one log
  line. `bytes` is recorded as `null` when the size could not be read
  after the commit, rather than a false zero.
- **A committed day is not rewritten.** If today's file already exists the
  run stops and reports `already_present` — without even reading the
  contained set — because the app serves these URLs `immutable` and a
  silently rewritten file would leave caches stale for a day. `--force`
  (`GEOFEED_EXPORT_FORCE`) is the operator's explicit override.
- **Empty means nothing, not an empty file.** With no contained rows the
  run reports `skipped_empty` and publishes nothing, leaving the previous
  day's file as the newest artifact. An empty CSV would be a valid file
  shape and a wrong answer.
- **Retention reads the filename, not the mtime.** Only names that parse
  as `geofeed-YYYY-MM-DD.csv` or `geofeed-YYYY-MM-DD.meta.json` are
  candidates, so a foreign file in the export directory is never touched,
  and a re-run or a clock change cannot make mtime churn decide what dies.
  The width is part of the identity: chrono's `%Y-%m-%d` would happily
  parse `geofeed-2026-1-2.csv`, but that is not one of ours and the app
  would never link it, so unpadded look-alikes survive. Both halves of a
  day age together, and an orphaned manifest whose CSV was deleted by hand
  is still ours, so it cannot linger past the window either.
  `keep_days` counts calendar days back from the export date, is clamped
  to at least 1 so the newest file always survives, and is applied with
  checked date arithmetic — an absurd value expires nothing rather than
  wrapping into a cutoff that deletes the newest file.
- **Retention never fails the run.** Past the commit point the artifact is
  published, so a file that cannot be removed is collected in
  `prune_errors` and reported, not propagated: housekeeping is not a
  failed export. A run that published nothing (`skipped_empty`) does not
  prune at all, so a data outage cannot age the last known-good files out
  of existence.
- **Keyset paging keeps memory flat.** The read pages by prefix
  (`WHERE prefix > $cursor LIMIT n`); rows are streamed into the CSV and
  only the last prefix of a page is retained. A short page ends the scan,
  and the page size is clamped to at least 1 so a zero cannot turn the
  loop into an endless `LIMIT 0`.
- **`dry_run` still reads the database.** It counts rows and lists what
  would be pruned, and creates nothing at all — not even the export
  directory. The counts are the point, so the run is not free, it is
  side-effect-free.

## psl

Reads the raw PSL `.dat` payload, isolates the **ICANN** section
(private domains excluded by construction), and reduces it to a sorted,
de-duplicated list of suffixes with at least `min_labels` labels. The
ICANN section is delimited by the literal markers
`// ===BEGIN ICANN DOMAINS===` / `// ===END ICANN DOMAINS===`; entries
are stored as UTF-8 exactly as in the source (no punycode conversion),
so IDN suffixes round-trip unchanged.

- Provenance lives in the top-of-file header, so the `VERSION`/`COMMIT`
  scan runs regardless of whether the reader is inside the ICANN window
  yet; first occurrence wins, so a stray duplicate later in the file
  cannot overwrite the real header.
- If `BEGIN` was seen but `END` never closed the window, the payload is
  truncated or malformed and continuing would have collected the private
  section — refuse rather than emit a wrong list.
- The IANA RDAP bootstrap file maps base URLs to the TLDs they serve
  (`services[i][0]` is the TLD list for `services[i][1]`); the covered
  set is the union of every TLD list, normalized to punycode A-labels so
  Unicode and `xn--` spellings collapse to one canonical form. A label
  that fails IDNA validation falls back to a lowercased raw copy — it
  never matches a valid bootstrap entry, which is the safe outcome.

## shutdown

A `Shutdown` is a cheap, shareable flag that a worker loop observes at
safe points. The owning binary registers SIGTERM and Ctrl-C once and
triggers it; the loop then stops claiming new work, releases anything it
claimed but has not started, and returns so the process can exit cleanly.

- Built on a `tokio::sync::watch` channel so a worker parked in
  `Shutdown::wait` (during an idle poll or a rate-limit wait) wakes the
  instant shutdown is requested, rather than only at the next poll tick.
- `Clone` is intentionally *not* implemented: the sender must stay
  unique. Share an `Arc<Shutdown>` across tasks instead — the worker loop
  borrows `&Shutdown` while a signal-handler task holds a clone of the
  `Arc` and calls `trigger`.
- `wait_for_termination` listens for both SIGTERM (container / systemd
  stop) and SIGINT (Ctrl-C) on Unix, Ctrl-C only elsewhere. A Ctrl-C
  registration failure propagates as an error rather than being mistaken
  for a termination signal.

## stale

The guarded stale-result sweep shared by `nro-dequeue`'s drain-edge purge
and the `geofeed-purge` binary. A stored `rdap_results` row is **stale**
when the NRO delegation table no longer vouches for it: no
`nro_ip_networks` row both *contains* the result's address and carries
the *same* registry (see `db::results::count_stale_results` for the
predicate). The registry arm is what catches a network re-delegated to a
different RIR — under address-only containment the old row would survive
underneath its new owner's block.

- `geofeed_entries` are never selected directly: they hang off their
  `rdap_results` row via `ON DELETE CASCADE`, so a deleted result takes
  its advertised feed's lines with it. Deliberately *not* swept on their
  own `prefix` — the overclaimed lines are the interesting data the
  `claim` / `sig_claim` columns exist to surface, not staleness.
- `geofeed_errors` and `rdap_errors` rows are swept in the same pass but
  on their *own* staleness predicate — the same "no same-registry
  delegation contains the address" rule, evaluated against the error's
  `rdap_result_address` instead of a result row (they have no FK to
  cascade from: a fetch or RDAP-query failure records an error without
  ever storing a result). The error sweeps run even when the registry's
  result set holds nothing stale, so orphaned failure errors are retired
  too.
- Like `nro_store`'s sweep, this sweep is modelled as an *outcome*
  rather than a bare count, so "deleted nothing" and "refused to delete"
  never look alike. Five guards stand between a bad delegation-table
  state and a mass delete: `LockHeld` (another purge already holds the
  advisory lock and is deleting the same doomed set — stand down instead
  of waiting), `NoDelegations` (`nro_ip_networks` is empty entirely, so
  every stored result would read as stale), `RegistryNotDelegated` (a
  partial load would delete that registry's whole result set),
  `VolumeTolerance` (the stale share exceeds the configured tolerance —
  a truncated feed, not a day of churn), and `OverlappingDelegations`
  (the delegation table is not pairwise disjoint within a registry, so
  the containment probe is unsound — see below).
- `OverlappingDelegations` runs inside each sweep's `REPEATABLE READ`
  snapshot, right after the purge lock and before any count that uses the
  probe — the same snapshot the deletes read, so no concurrent commit can
  slip an overlap in between the check and the destruction. Per-registry,
  because an overlap in arin cannot make lacnic's answers wrong. It fires
  for a dry run too: a count from an unsound predicate would misreport
  what a real run would do.
- The probe tests containment against `nro_ip_networks`' byte-decomposed
  bounds rather than `network >>= addr`. The guard above is what makes
  that trade safe: the GiST degraded to *slow* under an overlap, the
  b-tree degrades to *wrong*. Measured live, the probe is 20x faster
  than the GiST on the same count (1.24 s vs 24.9 s for arin) and
  agrees with it on all 304k stored address/registry pairs. Details in
  `db/src/README.md#byte-decomposed-bounds`.
- The whole per-registry sequence (guards + deletes) runs inside one
  `REPEATABLE READ` transaction holding
  `db::results::try_lock_stale_purge_tx` (opened by
  `db::results::begin_stale_purge_tx`). Both halves matter, for
  different races: the advisory lock serializes *purge-vs-purge* (a
  drain-edge sweep and a `geofeed-purge` run) so two never interleave
  deletes against a shared guard read; `REPEATABLE READ` pins *one
  snapshot* for every statement, so the volume guard's stale/total
  counts and the doomed set the deletes actually remove are computed
  against the *same* state. Under the default `READ COMMITTED` each
  statement takes a fresh snapshot, and a delegation-table commit
  landing between the guard and the deletes (the `nro-enqueue` sweep
  holds a *different* advisory key and does not block us) could let the
  deletes remove far more than the guard approved — bypassing the very
  mass-retirement case the guard exists to police.
- The purge only *reads* the delegation tables, so `REPEATABLE READ`
  cannot hit a write-write conflict there; a concurrent update to an
  `rdap_results` row we are about to delete raises a serialization
  failure, which surfaces as a sweep error and is counted as a skip
  rather than corrupting anything.
- The volume guard folds both error tables into `rdap_results` (stale
  results + stale geofeed errors + stale rdap errors over the matching
  totals), because a fetch-failure or RDAP-query-failure error lives in
  a block that stores no result row and so is invisible to a
  results-only ratio — exactly the rows a truncated load could otherwise
  wipe with no signal. The protection is *proportional*, not per-table:
  a small error table that is entirely stale can be diluted by a large
  fresh-results denominator and still be swept. That is deliberate — a
  per-table share check was considered and rejected: these error tables
  are small and high-variance (only failures land there), so 2 stale of
  10 would read as 20% and block the whole sweep on ordinary churn. The
  combined ratio is the stable shape.

## taskrun

Run-history recording over `db::task_runs`, keeping the binaries free of
prune/serialize boilerplate, in three shapes matching the binary styles:

- **Async binaries** (`nro-enqueue`, `nro-dequeue`) already hold a `Db`
  and run on a tokio runtime; they call the free `start` / `finish`
  functions.
- **Synchronous binaries that may run offline** (`psl-extract`) have no
  runtime and treat the database as optional. They use `SyncRecorder`,
  which owns a small current-thread runtime and degrades to a no-op when
  no database is configured or it is unreachable.
- **Synchronous binaries that require one** (`nro-extended-stats`) use
  `RequiredRecorder`: the same runtime shape, but a setup failure is
  returned instead of degraded, and the accessors are infallible by type
  — a binary whose real work *is* the database must not report success
  after silently writing nothing.

Every binary prunes its own old terminal runs on start, so retention is
per-task and never touches a live `running`/`idle` row.

- `SETUP_TIMEOUT` exists because `Db::connect` bounds pool *checkout*
  but not the initial connect or the migration advisory-lock wait;
  without it, a black-holed host or a database being migrated by another
  process could block a sync binary indefinitely.
- The idle gate (`worker_state`) combines the verdict (`idle` status
  **and** a fresh heartbeat) with a human-readable description, so a
  caller can both gate on the worker and explain the gate's outcome. A
  task that has never run reads as not idle. The verdict is computed by
  Postgres in one atomic read (`latest_run_idle`), so row and verdict can
  never straddle a concurrent new run.
- The reason a `SyncRecorder` disabled itself is logged via `tracing`;
  the sync binaries don't install a subscriber by default, so add
  `RUST_LOG` (and a subscriber) to see it.
