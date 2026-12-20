# rcode3-tools

A server-rendered web toolkit built in Rust. The workspace ships a small family of
**axum** explorer apps plus a **gateway** that composes them into one service, a
shared **design system**, two **WebAssembly** client modules, a **Postgres**
access layer, and a set of **task binaries** that feed an RDAP / geofeed / PSL /
NRO data pipeline.

The explorers combine three client-side strategies behind a single page:

- **HTMX** for server round-trips (HTML fragment swapping)
- **Alpine.js** for lightweight local interactivity
- **WebAssembly** (Rust compiled to wasm) for in-browser RDAP and DNS lookups, so
  queries run entirely client-side against the upstream infrastructure — RDAP via
  a bootstrap redirector to the registry servers, DNS via DNS-over-HTTPS.

The whole project builds with **pure cargo** — no npm or node toolchain. JavaScript
libraries and fonts are vendored into git; the wasm modules are built by
`wasm-pack` (a Rust binary) and wired into the normal build via build scripts.

## Workspace layout

```
rcode3-tools/
├── apps/
│   ├── rcode3-gateway/     # the default runnable service: merges the apps
│   ├── rcode3-tools/       # combined home / landing app (mounted at /)
│   ├── rdap-explorer/      # RDAP explorer app
│   ├── dns-explorer/       # DNS (DNS-over-HTTPS) explorer app
│   ├── psl-explorer/       # PSL Extractor app (server-side, Postgres-backed)
│   └── asn-ip-mapper/      # ASN-IP Mapper app (server-side, Postgres-backed)
├── crates/
│   ├── ui-components/      # design system: askama components + global CSS + themes
│   │   ├── css/            # fonts.css, rcode3.css, app.css
│   │   ├── src/components/ # button, text_input, select, text_area, status_text,
│   │   │                   # progress_bar, link_nav, …
│   │   └── src/theme.rs    # the 15-theme enum
│   ├── rdap-wasm/          # wasm-bindgen crate wrapping icann-rdap-* crates
│   ├── dns-wasm/           # wasm-bindgen crate wrapping hickory-proto (DoH)
│   ├── db/                 # sqlx/Postgres layer (queue, results, geofeed, psl, nro, task_runs)
│   └── task-bin/           # CLI/task binaries (nro-*, psl-extract, db-migrate)
├── docker/crontab          # default crontab for the cron container
├── scripts/build-wasm.sh   # convenience alias for the wasm build path
├── justfile                # dev tasks: run / build / test / clippy / fmt / release / docker-build
└── .env                    # gitignored (see .env.example)
```

## Architecture

The **gateway** (`apps/rcode3-gateway`) is the default service. It builds each
explorer's `Router` and merges them under a single listener:

```
                         browser
  ┌──────────────────────────────────────────────────────────────────┐
  │  layout.html (theme class on <html>)                              │
  │  ├── /base.css          one global stylesheet                     │
  │  ├── htmx.min.js        server round-trips                        │
  │  ├── alpine.min.js      local interactivity                       │
  │  ├── rdap_wasm.js       window.RdapClient  → RDAP registries      │
  │  └── dns_wasm.js        window.DnsClient   → DoH servers          │
  └───────┬──────────────────────────┬───────────────────┬───────────┘
          │ htmx: POST …/api/settings │ direct: rdap.<tld> │ direct: DoH
          ▼                          ▼                   ▼
   rcode3-gateway (axum)        public RDAP          DNS-over-HTTPS
   ├── /                rcode3-tools (home)   endpoints     servers
   ├── /rdap-explorer   rdap-explorer
   ├── /dns-explorer    dns-explorer
   ├── /psl-explorer    psl-explorer ──(server-side)──▶ Postgres psl_entries
   └── /asn-ip-mapper   asn-ip-mapper ─(server-side)──▶ Postgres nro_* tables
```

Each explorer is also a standalone binary (`cargo run -p <app>`) exposing the same
routes under its own `BASE_PATH`; the gateway simply nests them. The gateway
awaits the rdap-explorer IANA warm-up before binding, so the first request is
answered with a populated server list. Because the gateway mounts the DB-backed
apps, it refuses to start unless `DATABASE_URL` is set and reachable — a
misconfigured deploy never serves a half-configured site. The rdap-explorer
shares the same database handle for its eTLD+1 suggestion endpoint; standalone,
it still works without a database and simply offers no suggestion.

Conventions: full pages live at `/…`, HTMX fragment responses under `/api/…`.
Requests are logged with `tower-http`'s `TraceLayer`; all logging goes through
`tracing` and is filtered by `RUST_LOG` (default `info`).

### apps/rcode3-gateway

The composed service. `main.rs` builds `rcode3_tools::router("/")`,
`rdap_explorer::router("/rdap-explorer")`, `dns_explorer::router("/dns-explorer")`,
`psl_explorer::router("/psl-explorer", …)` and `asn_ip_mapper::router("/asn-ip-mapper", …)`,
merges them, and serves on `HOST`/`PORT` (default `127.0.0.1:8080`). This is what
`just run` and the Docker image's default `CMD` launch.

### apps/rcode3-tools

The combined home / landing page (mounted at `/` by the gateway). Routes:

| Route | Purpose |
|---|---|
| `GET /` | Home page (askama `home.html`: theme picker + app selector) |
| `GET /base.css` | The concatenated global stylesheet, embedded at compile time |
| `GET /static/*` | Static assets via `ServeDir` |

### apps/rdap-explorer

The RDAP explorer. Routes:

| Route | Purpose |
|---|---|
| `GET /` | Explorer page (askama `explorer.html`) |
| `GET /api/etld1?name=…` | JSON eTLD+1 suggestion for a 404'd domain query (see below) |
| `POST /api/settings` | HTMX fragment endpoint (`status.html`, no layout) |
| `GET /base.css` | The global stylesheet |
| `GET /static/*` | Static assets (vendor JS, fonts, wasm) |

The base-URL dropdown offers a fixed set of bootstrap redirectors plus an
**"IANA Registered"** group fetched at startup (bounded by
`IANA_STARTUP_TIMEOUT_SECS`, default 10s) and kept fresh in the background; if
IANA is unreachable the server still starts with the static options.

**eTLD+1 suggestion.** When a domain-name query (plain or punycode A-label)
returns **404**, the Results panel offers a one-click re-query of the
registrable domain (eTLD+1) — but only when that name's public suffix is
RDAP-covered. The lookup itself runs in the browser (wasm), so on a 404 the
client calls `GET /api/etld1?name=…`, which resolves the name against the
RDAP-covered `psl_entries` (`db::psl::resolve` with `RdapScope::RdapOnly`)
and returns `{query, etld, registrable, suggest}`. `suggest` is set only when
a registrable domain exists and differs from the queried name (querying the
registrable domain itself is a no-op). The endpoint always answers 200 — a
`null` `suggest` means "show nothing", so a missing database, an out-of-scope
name, or a resolve failure never surfaces as an error. This is the only part
of the explorer that needs Postgres; without a usable `DATABASE_URL` the
explorer works unchanged and simply offers no suggestion.

### apps/dns-explorer

The DNS explorer. Same route shape as rdap-explorer (`GET /`,
`POST /api/settings`, `GET /base.css`, `GET /static/*`). Lookups run client-side
over **DNS-over-HTTPS**: the DoH-server dropdown lists a fixed set of providers
(Cloudflare, ControlD, CleanBrowsing, DNS.SB, joindns4.eu, Google) plus a
**Custom** free-text endpoint. Responses carry CORS headers configurable via
`CORS_*`. Standalone default port is `3000`.

### apps/psl-explorer

The PSL Extractor. Same route shape as the other explorers (`GET /`,
`GET /api/extract?name=…`, `POST /api/settings`, `GET /base.css`,
`GET /static/*`), but resolution runs **server-side**: the app calls
`db::psl::resolve` against the `psl_entries` table (populated daily by the
`psl-extract` task) and swaps an HTMX result fragment into the Results
panel — the public suffix (eTLD), the registrable domain (eTLD+1), the
verbatim matched rule, its type (plain / wildcard / exception), a
plain-language explanation, and the list's version/commit provenance. The
Summary history panel stays client-side (Alpine + localStorage), as in the
other explorers. Requires `DATABASE_URL`: the standalone binary refuses to
start without it, and the gateway refuses to start unless the database is
reachable. (The router itself still renders a "not configured" page when
built without a database handle.) See
[`apps/psl-explorer/README.md`](apps/psl-explorer/README.md).

### apps/asn-ip-mapper

The ASN-IP Mapper. Same route shape as the other explorers (`GET /`,
`GET /api/map?query=…`, `POST /api/settings`, `GET /base.css`,
`GET /static/*`), but resolution runs **server-side**: given an IP address,
CIDR block, or ASN, the app finds the NRO delegation(s) that contain it,
resolves the owning organization `(registry, reg_id)`, and returns that org's
*full* set of IP networks and AS-number allocations — each row carrying a
`( RDAP )` link that auto-runs the matching query in the RDAP Explorer
(`ip_v4_cidr` / `ip_v6_cidr` / `as_number`), and every network row also a
`GEO` link into the Geofeeds app. The link runs both ways: every
IP address, CIDR, and ASN in the RDAP Explorer's results carries an `AIM`
link back into the mapper. It queries the
`nro_ip_networks` / `nro_asn_allocations` tables (populated daily by the
`nro-extended-stats` task) via `db::nro`. Because one query can resolve to a
large set, the answer is capped (≤ 8 orgs, ≤ 1000 rows per category, with a
truncation note). The Summary history panel stays client-side (Alpine +
localStorage), as in the other explorers. Requires `DATABASE_URL`: the
standalone binary refuses to start without it, and the gateway refuses to
start unless the database is reachable. (The router itself still renders a
"not configured" page when built without a database handle.) See
[`apps/asn-ip-mapper/README.md`](apps/asn-ip-mapper/README.md).

### crates/ui-components

The design system. Two parts:

**Global CSS** — `global_css()` concatenates three files with `include_str!`:

1. `fonts.css` — `@font-face` rules for the vendored woff2 files
2. `rcode3.css` — the rcode3 design system (originally derived from the dialtone
   project and rebranded): 15 themes as CSS custom-property sets plus component
   classes with the `rcode3_` prefix
3. `app.css` — thin app-level layer (button padding, `.htmx-request` dimming)

The CSS is deliberately **global** rather than per-component scoped: themes set
variables on `<html>` and components reference them across selectors, so it is
served as one stylesheet at `/base.css`.

**Components** — askama template + struct pairs that emit markup using the design
system classes (builder-style APIs):

| Component | Class(es) |
|---|---|
| `Button` (`hx_post()`, `hx_target()`) | `rcode3_button` |
| `TextInput` (`value()`, `placeholder()`, `x_model()`) | `rcode3_input_text` |
| `Select` (`option()`, `group()`, `selected()`) | `rcode3_select` |
| `TextArea` (`value()`, `rows()`) | `rcode3_textarea` |
| `StatusText::info/warning/error()` (`.loading()`) | `info_text` / `warning_text` / `error_text` (+ `loading_text`) |
| `ProgressBar` | `rcode3_progress` + cylon-bar animation |
| `LinkNav` (`.item(label, url)`) | `link_nav` |

Layout composites (`basic_form`, `asymmetrical_split_page`, header tables,
`clickable_div`, …) are used directly as CSS classes in page templates rather
than being wrapped as components.

**Themes** — `Theme` (in `src/theme.rs`) covers all 15 themes; `Theme::from_env()`
reads the `THEME` variable and falls back to `green_on_black` for unknown values.
The chosen class is placed on `<html>` by `layout.html`.

### crates/rdap-wasm

A `cdylib` that runs in the browser via wasm-bindgen. It wraps
[`icann-rdap-client`](https://crates.io/crates/icann-rdap-client) and
`icann-rdap-common`, issuing RDAP queries over reqwest (browser fetch on wasm).

**Bootstrapping**: lookups go through a single configurable *bootstrap URL* —
a redirector that 302s each query to the correct registry server — instead of
fetching IANA bootstrap JSON. The default is `https://bootstrap.rcode3.com/rdap`.
It can be changed at runtime with `RdapClient.setBootstrapUrl(url)` (trailing
slashes are trimmed), or page-wide by setting `window.RDAP_BOOTSTRAP_URL` before
the module script runs; `RdapClient.getBootstrapUrl()` returns the current value.

Exports (on `RdapClient` unless noted):

- `rdap_explorer(query, queryType?) → Promise<object>` — full parsed RDAP response
- `rdap_explorer_html(query, …) → Promise<string>` — HTML fragment produced by the
  client-side rendering logic
- `rdapExplorerWithTree(query, …)` — the response plus a parsed tree for display;
  the result also carries the HTTP `status` and an `is_domain` flag (the query
  resolved to a domain / A-label lookup), which the page uses to drive the
  eTLD+1 suggestion on a 404
- `setBootstrapUrl(url)` / `getBootstrapUrl()`
- `setExtsList(spec)` / `getExtsList()` — the RDAP `exts_list` media-type parameter
- `queryTypeGroups()` — the query-type dropdown groups

The page loads it as an ES module (`layout.html`), awaits `init()`, and exposes
`window.RdapClient` to htmx/Alpine code.

**Cross-app links**: the custom renderers (`src/custom/`) decorate result values
with links into the sibling apps — `A` / `AAAA` / `PTR` into the DNS Explorer,
`AIM` into the ASN-IP Mapper on every IP address, CIDR, and ASN, and `GEO`
into the Geofeeds app on every IP address and CIDR. All use
relative `../<app>` hrefs, so they follow the gateway's sibling-mount topology
with no configuration.

Two wasm-specific notes baked into this crate:

- `chrono = { features = ["wasmbind"] }` under `cfg(target_arch = "wasm32")` —
  `icann-rdap-common` calls `Utc::now()` on every response, and chrono without
  `wasmbind` panics on wasm ("time not implemented on this platform").
- `console_error_panic_hook` so Rust panics surface as readable JS errors instead
  of silent wasm traps.

The crate also builds natively (it is an `rlib` too) and carries tokio-based
integration tests that exercise the same lookup code path on the host.

### crates/dns-wasm

A `cdylib` mirroring the rdap-wasm pattern for DNS. The page calls into it and the
query travels directly from the browser to the configured DoH server — the axum
server never sees the lookup. `hickory-proto` provides the DNS wire format; the
HTTPS transport is the browser's `fetch` (reqwest's wasm backend). Because
`hickory-resolver`'s DoH transport is tokio-native and cannot run under
`wasm32-unknown-unknown`, the explorer drives `hickory-proto` messages over a
plain HTTP fetch instead.

Exports (on `DnsClient`):

- `dnsExplorer(name, recordType) → Promise<object>`
- `setDohUrl(url)` / `getDohUrl()`
- `recordTypeGroups()` — the record-type dropdown groups
- `ipToReverseDns(input) → string | null` — reverse-DNS name for an address

Like rdap-wasm it builds natively as an `rlib` with tokio tests.

### crates/db

A generic Postgres access layer built on sqlx with **runtime queries** (no
compile-time `DATABASE_URL` requirement) and rustls TLS. The `Db` handle wraps a
cloneable `PgPool` (cheap to share via axum `State`) and always applies its
embedded migrations on connect. The schema itself, and the design rationale for
every table and index, lives in
[`crates/db/migrations/README.md`](crates/db/migrations/README.md) — not in the
migration `.sql` files, which sqlx freezes once applied. The Rust API's design
commentary (query shapes, transaction discipline, caller invariants) lives in
[`crates/db/src/README.md`](crates/db/src/README.md); the sources keep only
field-level and short "what it does" comments. Modules:

- `queue` — a generic, topic-partitioned durable job queue (at-least-once,
  `FOR UPDATE SKIP LOCKED`, leases + retry)
- `results` — the RDAP result store (latest-per-address `inet` upsert), including
  the feed's RFC 9632 RPKI signature and `geofeed_sig_query_claim`: how the
  signed range relates to the RDAP query's own network. That is the
  per-*signature* overclaim axis — a signature spanning more than the resource
  that was queried reads `overclaimed`/`partially_overclaimed` here even when
  every per-line claim says `contained`
- `geofeed` — per-line geofeed store (each valid RFC 8805 line mapped back to its
  `rdap_results` row, queryable by `inet` containment, by registry, and by
  country — `alpha2code` is stored canonical-uppercase so `us` and `US` are one
  country, and `list_countries` summarises the set). Each line carries two
  per-line claims (`claim` vs. the query network, `sig_claim` vs. the signature
  range); the third, per-signature axis lives on `results`
- `psl` — Public Suffix List store (rows keyed by reversed labels; `psl::resolve`
  answers whether a domain is within a public suffix's scope, and its eTLD / eTLD+1)
- `nro` — NRO extended delegated-stats store (IP networks and ASN ranges by
  organization, queryable by `inet` containment)
- `task_runs` — run-history / dashboard store: one row per run of a named task
  with live status + heartbeat so tasks can observe each other
- `metrics` — hourly dequeue-rate store: one additive row per UTC hour per RIR
  (counters + busy/idle seconds + the rate configured at the time), so the
  drain rate is observable mid-drain rather than only at the end
- `testutil` — testcontainers-backed `fresh_db()` (only with the `testutil` feature)

### crates/task-bin

The CLI / task binaries that drive the data pipeline. All of them resolve config
the same way — CLI flag → real env → `.env` file → built-in default (clap's
`env` feature + `dotenvy`) — and a blank value is a startup error: unset the
variable to use the default.

- `nro-enqueue` — enqueue NRO delegation-stats RDAP jobs (queue only; IP
  delegations only — AS numbers are never queued)
- `nro-dequeue` — persistent per-registry dequeue worker (see Docker)
- `nro-extended-stats` — producer: download the NRO extended stats file and
  load it into the delegation tables (`nro_ip_networks` / `nro_asn_allocations`)
- `psl-extract` — download and extract the PSL / IANA RDAP TLD sets
- `queue-purge` — delete terminal (`done`/`failed`) queue jobs older than a
  retention window (active `pending`/`running` jobs are never touched)
- `geofeed-purge` — delete stored RDAP results (and their cascaded geofeed
  entries) that no same-registry NRO delegation covers any more (see *Stale
  result purge*)
- `db-migrate` — apply pending sqlx migrations and exit (the deploy's schema step)

The pipeline design notes and operational invariants (claim/lease model, staleness
guards, rate limiting, run recording) live in
[`crates/task-bin/src/README.md`](crates/task-bin/src/README.md); the sources
keep only field-level and short "what it does" comments.

## Building and running

Prerequisites: a Rust toolchain with the `wasm32-unknown-unknown` target
(`rustup target add wasm32-unknown-unknown`) and `wasm-pack`
(`cargo install wasm-pack`). No node/npm. The repo uses **just** for common tasks
(`cargo install just`); run `just` or `just --list` to see them.

```sh
cp .env.example .env   # or create .env; all values have defaults
just run               # the gateway (home + rdap-explorer + dns-explorer)
# → http://127.0.0.1:8080
```

Individual apps and other tasks:

| Recipe | What it does |
|---|---|
| `just run` | Gateway (the default service) |
| `just run-rdap` / `just run-dns` / `just run-psl` / `just run-mapper` / `just run-tools` | A single explorer app, standalone |
| `just build` | `cargo build --workspace` |
| `just test` | `cargo test --workspace --features db/testutil` (matches the CI gate) |
| `just clippy` / `just fmt` / `just fmt-check` | Lint / format |
| `just check` | `fmt-check` + `clippy` + `test` in one shot |
| `just docker-build` | Build the local `rcode3-tools:latest` image |
| `just release <kind>` | cargo-release: bump, tag `v<version>`, push (fires the release workflow) |

The first build (or any change under a `*-wasm` crate) automatically runs the wasm
build as part of `cargo build` (via each app's `build.rs`, using a separate
`CARGO_TARGET_DIR` to avoid deadlocking on the outer cargo lock). A steady-state
`cargo build` therefore costs nothing extra. To force the wasm build standalone,
use `scripts/build-wasm.sh`.

### Configuration (`.env`, gitignored)

| Variable | Default | Purpose |
|---|---|---|
| `HOST` | `127.0.0.1` | Listen address |
| `PORT` | `8080` (gateway / rcode3-tools) · `3000` (rdap / dns standalone) | Listen port (must be a valid u16) |
| `BASE_PATH` | `/` | Mount path, so an app can run under a sub-path |
| `HOME_URL` | `/` | Where the page's "home" link points |
| `THEME` | `green_on_black` | Any of the 15 theme names, with or without the `theme_` prefix |
| `RUST_LOG` | `info` | tracing filter, e.g. `info,rdap_explorer=debug` |
| `BOOTSTRAP_URL` | `https://bootstrap.rcode3.com/rdap` | RDAP bootstrap redirector for client-side lookups |
| `EXTS_LIST` | *(empty)* | RDAP `exts_list` media-type parameter: unset/empty uses the library's default extension-id set, `__none` omits the parameter entirely, `default` sets it explicitly, or a comma/space-separated list of IANA ids (e.g. `cidr0 jscontact`) |
| `DOH_URL` | `https://cloudflare-dns.com/dns-query` | DoH server for dns-explorer lookups; a value not among the built-in providers is prepended to the dropdown so it stays selectable |
| `CORS_ORIGIN` / `CORS_METHODS` / `CORS_HEADERS` | `*` | CORS response headers (dns-explorer) |
| `DATABASE_URL` | *(unset)* | Postgres for the psl-explorer, the asn-ip-mapper, the geofeeds app, and the rdap-explorer's eTLD+1 suggestion. The gateway refuses to start if it is missing, blank, or unreachable; the standalone psl-explorer / asn-ip-mapper / geofeeds binaries refuse to start if it is missing or blank (and fail if unreachable); the standalone rdap-explorer treats it as optional (no suggestions without it) |
| `RDAP_EXPLORER_BASE` | `/rdap-explorer` | Same-origin mount base the psl-explorer's and asn-ip-mapper's inline `( RDAP )` links point at (not a full URL); the gateway passes the same base it mounts the RDAP Explorer at so they can't drift |
| `GEOFEEDS_BASE` | `/geofeeds` | Same-origin mount base the asn-ip-mapper's inline `GEO` links point at (not a full URL); the gateway passes the same base it mounts the Geofeeds app at so they can't drift |

The task binaries and `db-migrate` read their own `DATABASE_URL` + `DB_*` pool
knobs and `NRO_*` / `PSL_EXTRACT_*` variables — see the Docker section below and
`.env.example` for the full list.

## Docker

Released as a multi-arch (`linux/amd64`, `linux/arm64`) image at
`ghcr.io/<owner>/rcode3-tools`. The same image serves three container roles:

**Gateway** (default command):

```sh
docker run -d --env-file .env -p 8080:8080 ghcr.io/<owner>/rcode3-tools:latest
```

**Cron** — the image ships [supercronic](https://github.com/aptible/supercronic)
and the `task-bin` job binaries (`/app/bin/{nro-enqueue,psl-extract,nro-extended-stats,queue-purge,geofeed-purge}`;
`nro-dequeue` and `db-migrate` also live in `/app/bin`). Launch a second container
from the same tag with supercronic as the command:

```sh
docker run -d --env-file .env \
  ghcr.io/<owner>/rcode3-tools:latest \
  /usr/local/bin/supercronic /app/crontab
```

The default crontab (`docker/crontab`, baked in at `/app/crontab`) runs the
five jobs daily: the NRO producer at 01:00 UTC, the enqueue at 02:00, the
PSL extract at 03:00, the queue purge at 04:00 and the stale-result purge at
05:00 — the producer runs first so the delegation tables and the queue both
carry the newest snapshot by the time the enqueue reads it, the queue purge
runs to reclaim the terminal rows the day's cycle just produced, and the
stale purge runs last so it reconciles the result store against that same
newest snapshot.
Jobs inherit the container
environment (`DATABASE_URL`, `RUST_LOG`, ...) and their output goes to the
container's stdout. Override the schedule without rebuilding by bind-mounting
your own file:

```sh
  -v ./my-crontab:/app/crontab:ro
```

supercronic forwards SIGTERM to the running job and exits, so `docker stop`
shuts the cron container down cleanly.

**Dequeue worker** — `nro-dequeue` runs as a persistent set of per-registry
workers: one per RIR (or the `--registry` subset), each draining its own queue
topic (`nro-delegations/<registry>`) with its own per-host rate limit, so one
slow RIR never throttles the others.

```sh
docker run -d --restart=unless-stopped --env-file .env \
  ghcr.io/<owner>/rcode3-tools:latest \
  /app/bin/nro-dequeue
```

- An empty queue makes a worker idle `--idle-poll-secs` (default 30) and
  re-check, so new work is picked up without a restart.
- One `SIGTERM` (or Ctrl-C) shuts all workers down gracefully: claimed-but-
  unstarted rows go back to `pending` and the one in-flight item finishes, so
  `docker stop` never strands a row in `running`.
- `--once` drains and exits (one-shot / cron-style runs).
- Several dequeue containers can run concurrently: claims are leased, and each
  worker caps its `--claim-batch` to the rate × lease window so a batch always
  drains within one lease.
- An AS-number row that reaches a worker is discarded (`discarded_asn`), but
  only as a backstop — `nro-enqueue` filters them at the source, so that
  counter is expected to stay `0` unless rows were queued by an older binary
  or replayed by hand.
- When a worker's queue drains (a productive round followed by an empty one)
  it sweeps its own registry's stale `rdap_results` before parking idle —
  see *Stale result purge*. Disable with `NRO_STALE_SWEEP=false`.

Rate limiting: a global `--requests-per-min`/`--burst` (default 6/min, burst 1)
applies to every RIR; override per registry with
`--rate-limit REG=RPM[/BURST]` / `NRO_RATE_LIMITS=arin=12/2,apnic=4`.

**Hourly rate metrics.** Each worker records one additive row per UTC hour per
registry in `dequeue_hourly_metrics`: the hour's counters, the seconds it spent
*busy* versus parked idle, and the rate it had **configured** at the time.
`task_runs` only carries a per-run total written when the run ends, so a
multi-day drain collapses to one number at the end; this is the time-resolved
counterpart.

The `busy_secs` column is what makes the counters readable. Throughput over a
wall-clock hour is diluted by however long the worker sat idle, so
`processed / busy_secs * 60` is the throughput per **non-idle** second — never
an overstatement of what the registry gave, and reading it against the stored
`requests_per_min` is the quickest way to spot a RIR throttling below the
configured limit. One caveat: `busy_secs` is non-idle wall clock, not pure
query time — the drain-edge stale sweep and the DB round-trips count as busy
while producing no records. So a low figure alongside a near-empty queue means
"nothing to do", not "turned away"; check queue depth before reading it as
throttling:

```sql
SELECT bucket,
       registry,
       processed,
       round(processed / nullif(busy_secs, 0) * 60, 1) AS actual_rpm,
       requests_per_min                                AS configured_rpm,
       rdap_status_failed,
       not_found
FROM   dequeue_hourly_metrics
WHERE  bucket >= date_trunc('hour', now()) - interval '7 days'
ORDER  BY bucket DESC, registry;
```

The row also carries the geofeed change-classification counters, so you can see
how often stored geofeed entry sets actually changed (full semantics in
`crates/db/migrations/README.md#dequeue_hourly_metrics`):

```sql
SELECT bucket,
       registry,
       geofeeds_new + geofeeds_changed + geofeeds_cleared AS geofeed_changes,
       geofeeds_unchanged
FROM   dequeue_hourly_metrics
WHERE  bucket >= date_trunc('hour', now()) - interval '7 days'
ORDER  BY bucket DESC, registry;
```

- Rows are **upsert-additive** on `(bucket, registry)`, so a worker restarting
  mid-hour adds its post-restart deltas to the same row instead of clobbering
  it, and two workers never fight over one row.
- An hour with `processed = 0` and a full `idle_secs` is written rather than
  skipped: it means *worker alive, nothing to do*, as distinct from **no row
  at all**, which means no worker heartbeat ran in that hour.
- Hours are closed at the loop top, at the points the worker already
  heartbeats, and on process exit. The whole accumulated window is booked to
  the **closing** hour, so attribution is off by at most one heartbeat
  interval (≤69 s at 14/min) and every count stays integral. The open hour is
  force-closed at exit, so the final partial hour is recorded too. A backward
  clock step across a boundary (an NTP correction) does not close a bucket
  early — the rollup keeps accumulating until the clock comes back.
- Retention is the worker's own: as each hour closes it deletes its registry's
  rows older than `NRO_METRICS_KEEP_DAYS` (default 7 — 168 rows per RIR, 840
  total). No cron job is needed for this table.
- Disabled with `NRO_METRICS_ENABLED=false`. A dry run never writes metrics,
  and a failed metrics write is logged and swallowed exactly like a failed
  heartbeat — losing a measurement never aborts a drain.

**Failure observability.** Every per-item failure names the RDAP query URL: it
is logged as a structured `url` field and written to the queue row's
`last_error`, so a dead job can be replayed by hand. A failure raised before
any request was issued (an IANA bootstrap error) has no URL to name and logs
`url=unknown` beside the address — as does a body that parsed as JSON but is
not a valid RDAP document, whose client error carries no HTTP data. Non-2xx
answers are no longer stored as if they were good: a `404` means the object is
permanently absent, so the job finishes with nothing stored and is counted as
`not_found`, while any other non-2xx (a `429` or a `5xx`) is a retryable
failure counted in `failed`. A `404` whose body is not valid RDAP JSON (a
captive portal, a broken proxy) is treated as the parse failure it is —
retried, not marked absent — because such a body cannot be trusted as an
"object does not exist" answer. A `404` deletes nothing: a result row an
earlier successful query left for the same address is left in place.

Each failure is also attributed to the pipeline stage that raised it, logged as
a `stage` field and counted separately, so "the RIR is down" and "one geofeed
host is down" are distinguishable without scraping logs:

| `stage` | Counter | Covers |
| --- | --- | --- |
| `rdap` | `rdap_failed` | the RDAP request itself — bootstrap, transport, unparseable body, or a body that is not a valid RDAP document |
| `rdap_status` | `rdap_status_failed` | the request completed but answered a non-storable status (non-2xx other than `404`) |
| `geofeed` | `geofeed_failed` | an advertised geofeed that could not be downloaded (transport, non-2xx, truncated body) |
| `store` | `store_failed` | serializing the response or persisting the result row and its geofeed entries |

`failed` remains the total of the four, so a consumer that only asks "did
anything fail" still reads one field. The stage is a log and stats field only —
`last_error` keeps its URL-leading format. Note that a `geofeed` failure holds
back the whole item: the RDAP response and its geofeed are stored as one
atomic unit, so a geofeed outage delays storing RDAP data that arrived fine.

**Enqueue filtering.** `nro-enqueue` queues only per-RIR **IP** delegations.
The NRO serial, aggregate-summary and IANA-reserved lines are skipped, and so
are AS-number (`asn`/`autnum`) records: they are not IP resources, so the
dequeue worker has no RDAP query to make for them, and ~118k rows per
snapshot were being claimed only to be thrown away. Nothing is lost — the
producer already stores every AS number in `nro_asn_allocations`. Surviving IP
records are then gated on `status`: only `assigned` (and `allocated`) blocks
are queued, so `available` / `reserved` blocks are never RDAP-queried. (The
current NRO extended-stats file carries only `assigned`/`available`/`reserved`,
so `allocated` is a forward-looking no-op.) The run detail reports the split as
`skipped_serial` / `skipped_summary` / `skipped_iana` / `skipped_asn` /
`skipped_status` / `skipped_busy`.

**Enqueue gating.** `nro-enqueue` enqueues only to registries whose dequeue
worker is idle, skipping still-draining ones; it refuses (exits non-zero) only
when none is idle. `--force` enqueues to every registry regardless.

**Enqueue configuration.** Enqueue-specific vars:
`NRO_ENQUEUE_STATS_FILE`, `NRO_ENQUEUE_REFRESH`, `NRO_ENQUEUE_BATCH_SIZE`
(1..=1000000), `NRO_ENQUEUE_FORCE`, and `NRO_ENQUEUE_DEQUEUE_IDLE_MAX_SECS`
(1..=86400, keep larger than the dequeue `--idle-poll-secs`); plus the shared
`NRO_WORK_DIR`, `NRO_BASE_NAME` and `NRO_KEEP_DAYS`.

**Producer configuration.** `nro-extended-stats`' producer-specific vars are
`NRO_EXTENDED_STATS_URL` (the source file URL),
`NRO_EXTENDED_STATS_TIMEOUT_SECS` (the download timeout, `>= 1`),
`NRO_EXTENDED_STATS_BATCH_SIZE` (delegation records per delegation-table write
transaction, 1..=1000000, default 1000 — smaller batches hold the write locks
for less time) and `NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO` (how much of
a delegation table the staleness sweep may delete in one pass, `0.0..=1.0`,
default 0.05 — see below); the output directory, base name and run-retention
are the shared `NRO_WORK_DIR`, `NRO_BASE_NAME` and `NRO_KEEP_DAYS`, so one
`.env` points the producer and the consumer at the same snapshot directory.

The producer **requires** a database: it downloads the file, validates it,
UPSERTs the parsed records into `nro_ip_networks` / `nro_asn_allocations`, and
only then renames the staged file to its final timestamped name. The rename is
the commit point, so a failed download or a failed table load never leaves a
snapshot whose reference tables are missing, and the run exits non-zero.
Because the load is an idempotent UPSERT keyed on `network` /
`(registry, asn_start)`, re-running a failed snapshot converges rather than
duplicating rows.

**Staleness sweep.** The NRO file is a *complete* snapshot, so a delegation
that vanishes from it has left the delegation set — and UPSERTs alone would
leave that row in place forever, still attributing a returned network to its
old holder (or, for an ASN that moved between RIRs, leaving a live row under
both). After the final batch the producer therefore deletes every row whose
`snapshot_serial` is not the snapshot just loaded, and reports the counts in
the run detail. Because that is the pipeline's only destructive step, it
stands down rather than delete on any doubt:

| Skip reason | What it means |
| --- | --- |
| `no_serial` | The feed carried no serial, so "written by this snapshot" is undefined. |
| `incomplete_feed` | The load never touched all five RIRs; the missing registries' rows would go wholesale. |
| `serial_backwards` | This snapshot is older than what is stored — a replayed or mis-pointed file. |
| `deletion_volume` | More than the configured share of a table would go at once: a truncated feed, not a day's churn. |

A withheld sweep still completes the run — the UPSERTs are committed and
harmless, and *not* deleting is always the safe outcome. The reason lands in
the `task_runs` detail JSON under `sweep.reason`, so a skipped sweep is
visible rather than indistinguishable from a clean run that had nothing to
retire.

The share is `--max-stale-deletion-ratio` /
`NRO_EXTENDED_STATS_MAX_STALE_DELETION_RATIO`, a fraction in `0.0..=1.0`
defaulting to `0.05` (`nro_store::MAX_STALE_DELETION_RATIO`). Raise it for a
known bulk deallocation — a large address return or an ASN renumbering that
legitimately retires more than 5% of a table — and the sweep will follow it
instead of standing down. The endpoints are deliberate settings rather than
degenerate values: at `0.0` no deletion is tolerated at all, so the sweep
skips whenever any row is stale (how you stop retiring without disabling the
loader), and at `1.0` the guard cannot trip, so the sweep may delete every
stored row the snapshot does not vouch for — the serial, completeness and
direction guards are then the only protection. Values outside the interval,
and `NaN` or the infinities, are rejected at startup: a non-finite tolerance
would make the guard's comparison always false, which is the wrong direction
for a safety check, so the guard is written to fail safe by deleting nothing
if such a value ever reaches it.

**Runbook note:** real daily deletion churn across all five RIRs runs to tens
or low hundreds of rows, one to two orders of magnitude below the default 5%
threshold, so normal operation will not wedge the sweep. If `deletion_volume`
appears on *consecutive* runs, though, the sweep has stopped retiring
anything and the tables are drifting stale while still reporting success —
investigate the feed before trusting the tables' answers. `serial_backwards`
on a scheduled run means the source URL is pointing at an old artifact.

**PSL extract configuration.** `psl-extract`'s own `PSL_EXTRACT_*` namespace:
`PSL_EXTRACT_URL` / `PSL_EXTRACT_RDAP_URL` (the two source payloads),
`PSL_EXTRACT_TIMEOUT_SECS` (`>= 1`), `PSL_EXTRACT_MIN_LABELS` (`>= 1`), the
three output paths `PSL_EXTRACT_OUT` / `PSL_EXTRACT_PSL_OUT` /
`PSL_EXTRACT_RDAP_OUT`, and `PSL_EXTRACT_KEEP_DAYS` (`>= 1`).
The full ICANN list is also persisted to `psl_entries` with a `has_rdap` column
flagging RDAP-covered TLDs, so non-RDAP TLDs (e.g. `de`) are retained, not
dropped.

**Queue purge configuration.** `queue-purge`'s own `QUEUE_PURGE_*` namespace:
`QUEUE_PURGE_KEEP_DAYS` (days a job must have been terminal before removal,
1..=3650, default 7), `QUEUE_PURGE_BATCH_SIZE` (rows deleted per batch, the
sweep loops until a pass removes none, 1..=100000, default 5000),
`QUEUE_PURGE_TOPIC` (restrict to one topic, e.g. `nro-delegations/arin`;
unset = every topic) and `QUEUE_PURGE_DRY_RUN` (`true`/`false`, default
`false` — counts what would go without deleting). Only `done`/`failed` rows
are eligible; `pending`/`running` rows are active work and never removed, so
the purge is safe to run at any time. Each run records its counts in
`task_runs` under the `queue-purge` task.

**Stale result purge.** A stored `rdap_results` row is *stale* when the NRO
delegation table no longer vouches for it: no `nro_ip_networks` row both
*contains* the result's address and carries the *same* registry. The registry
arm is what catches a network re-delegated to a different RIR — under
address-only containment the old row would survive underneath its new owner's
block. `geofeed_entries` are never selected directly: they hang off their
result via `ON DELETE CASCADE`, so a deleted result takes its advertised
feed's lines with it. (Overclaimed feed lines are deliberately *not* swept on
their own `prefix` — they are the interesting data the `claim` / `sig_claim`
columns exist to surface, not staleness.)

The sweep runs in two places:

- **At every drain edge** in `nro-dequeue`: when a productive round is
  followed by an empty one, the worker sweeps its own registry before
  parking idle — before the idle heartbeat, so `nro-enqueue` never starts
  the next cycle against a not-yet-swept table. It fires once per drain
  episode (not per idle poll), is suppressed by `--dry-run` and by a
  triggered shutdown, and its counts land in the run's `stale_*` detail
  keys. A sweep failure is logged and counted as a skip; it never aborts the
  drain. Tunables: `NRO_STALE_SWEEP` (`true`/`false`, default `true`),
  `NRO_STALE_SWEEP_BATCH_SIZE` (1..=100000, default 5000) and
  `NRO_STALE_SWEEP_MAX_DELETE_RATIO` (0.0..=1.0, default 0.05).
- **Standalone**, as `geofeed-purge` — the cron-schedulable form, for a day
  when no worker drained. Its own `GEOFEED_PURGE_*` namespace:
  `GEOFEED_PURGE_REGISTRY` (comma-separated; unset = all five RIRs),
  `GEOFEED_PURGE_BATCH_SIZE` (1..=100000, default 5000),
  `GEOFEED_PURGE_MAX_DELETE_RATIO` (0.0..=1.0, default 0.05) and
  `GEOFEED_PURGE_DRY_RUN` (`true`/`false`). It requires `DATABASE_URL`
  (the delete *is* its output) and records its outcome in `task_runs` under
  the `geofeed-purge` task.

Either form stands down — reporting the reason rather than silently deleting
nothing — when the delegation tables are empty (`no_delegations`), when a
swept registry has no delegation rows at all (`registry_not_delegated`, a
partial snapshot), or when the stale share of a registry's stored results
exceeds the configured tolerance (`volume_tolerance`, a truncated feed
rather than a day of churn). Both forms take a transaction-scoped advisory
lock, so a drain-edge sweep and a `geofeed-purge` run never interleave
deletes against a shared guard read.

**Database configuration.** The `db` library no longer reads the environment:
each task binary builds a `db::DbConfig` from a shared set of clap flags
(`#[command(flatten)] DbArgs`) and passes it to `Db::connect`. The connection
string is `--database-url` / `DATABASE_URL`; the pool knobs are
`--max-connections` / `DB_MAX_CONNECTIONS` (1..=1000), `--min-connections` /
`DB_MIN_CONNECTIONS` (0..=1000), `--acquire-timeout-secs` /
`DB_ACQUIRE_TIMEOUT_SECS`, `--idle-timeout-secs` / `DB_IDLE_TIMEOUT_SECS` and
`--max-lifetime-secs` / `DB_MAX_LIFETIME_SECS` (each 1..=86400).
`nro-enqueue`, `nro-dequeue`, `nro-extended-stats`, `queue-purge` and
`db-migrate` require a connection string and fail without one (the producer's
real work is the delegation-table load, and the purge's is the delete, so each
fails rather than silently doing nothing); only the sync binary `psl-extract`
treats an unset `DATABASE_URL` as "run offline, record nothing" — to go
offline, unset the variable.

## Vendored assets

Committed to git so the build never needs a package manager:

- `static/vendor/` — htmx 2.0.11, Alpine.js 3.17.4 (see its README for versions
  and update commands)
- `static/fonts/` — Poppins 400/700, Goldman 400/700, Inconsolata 400/500, latin
  subset, SIL OFL (see its README; keep `css/fonts.css` in sync when updating)

## Testing

```sh
just test     # cargo test --workspace --features db/testutil  (unit + native RDAP/DNS integration tests; hits the network)
just clippy   # cargo clippy --workspace --all-targets
```

Browser-side behavior (htmx swaps, Alpine state, wasm lookups) is verified
manually; the wasm modules themselves can be exercised headlessly with Node, since
the `--target web` output is a plain ES module.
