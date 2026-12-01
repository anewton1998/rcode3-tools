# rcode3-tools

A server-rendered web toolkit built in Rust. The current app, **rdap-explorer**, is an
axum web service that combines three client-side strategies behind a single page:

- **HTMX** for server round-trips (HTML fragment swapping)
- **Alpine.js** for lightweight local interactivity
- **WebAssembly** (Rust compiled to wasm) for in-browser RDAP lookups, so domain/IP
  queries run entirely client-side against the official ICANN RDAP infrastructure

The whole project builds with **pure cargo** — no npm or node toolchain. JavaScript
libraries and fonts are vendored into git; the wasm module is built by `wasm-pack`
(a Rust binary) and is wired into the normal build via a build script.

## Workspace layout

```
rcode3-tools/
├── apps/
│   └── rdap-explorer/          # axum web app (the runnable service)
│       ├── build.rs          # auto-rebuilds the wasm module when it changes
│       ├── src/main.rs
│       ├── templates/        # layout.html, dashboard.html, status.html
│       └── static/
│           ├── vendor/       # committed: htmx.min.js, alpine.min.js
│           ├── fonts/        # committed: Poppins / Goldman / Inconsolata woff2
│           └── wasm/         # generated (gitignored): rdap_wasm.{js,wasm}
├── crates/
│   ├── ui-components/        # design system: askama components + global CSS
│   │   ├── css/              # fonts.css, rcode3.css, app.css
│   │   ├── src/components/   # button, text_input, text_area, status_text,
│   │   │                     # progress_bar, link_nav
│   │   └── src/theme.rs      # the 15-theme enum
│   └── rdap-wasm/            # wasm-bindgen crate wrapping icann-rdap-* crates
├── scripts/build-wasm.sh     # convenience alias for the wasm build path
└── .env                      # gitignored: HOST, PORT, THEME
```

## Architecture

```
                        browser
 ┌────────────────────────────────────────────────────────────┐
 │  layout.html (theme class on <html>, loaded from /)         │
 │  ├── /base.css          one global stylesheet               │
 │  ├── htmx.min.js        server round-trips                  │
 │  ├── alpine.min.js      local interactivity                 │
 │  └── rdap_wasm.js       window.RdapClient (ES module)       │
 │        └── rdap_wasm_bg.wasm                                │
 │             icann-rdap-client + custom Rust logic           │
 │             (bootstrap URL redirector → registry RDAP srvrs)│
 └───────────────┬────────────────────────────┬───────────────┘
                 │ htmx: POST /api/settings   │ direct: https://rdap.<tld>/...
                 ▼                            ▼
        axum (apps/rdap-explorer)         public RDAP endpoints
```

### apps/rdap-explorer

An axum service. Routes:

| Route | Purpose |
|---|---|
| `GET /` | Dashboard page (askama: `layout.html` + `dashboard.html`) |
| `POST /api/settings` | HTMX fragment endpoint (`status.html`, no layout) |
| `GET /base.css` | The concatenated global stylesheet, embedded at compile time |
| `GET /static/*` | Static assets (vendor JS, fonts, wasm) via `ServeDir` |

Conventions: full pages live at `/…`, HTMX fragment responses under `/api/…`.
Requests are logged with `tower-http`'s `TraceLayer`; all logging goes through
`tracing` and is filtered by `RUST_LOG` (default `info`).

**build.rs** keeps the wasm module fresh: it watches `crates/rdap-wasm/src/**`,
the crate's `Cargo.toml`, the workspace `Cargo.lock`, and the two artifact files.
When a source is newer than the artifacts (or they are missing), it runs
`wasm-pack build --release` — with a separate `CARGO_TARGET_DIR`
(`target/wasm-build`) to avoid deadlocking on the outer cargo lock — and copies
`rdap_wasm.js` / `rdap_wasm_bg.wasm` into `static/wasm/`. A steady-state
`cargo build` therefore costs nothing extra.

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
| `TextInput` (`value()`, `placeholder()`) | `rcode3_input_text` |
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
fetching IANA bootstrap JSON. The default is `https://bootstrap.rcode3.com/rdap`. It can be
changed at runtime with `RdapClient.set_bootstrap_url(url)` (trailing slashes
are trimmed), or page-wide by setting `window.RDAP_BOOTSTRAP_URL` before the
module script runs; `RdapClient.getBootstrapUrl()` returns the current value.

Exports:

- `rdap_explorer(query) → Promise<object>` — full parsed RDAP response as a JS object
- `rdap_explorer_html(query) → Promise<string>` — HTML fragment produced by the
  **custom client-side logic** in `src/custom.rs` (currently a domain summary);
  that module is where further browser-side Rust belongs

The page loads it as an ES module (`layout.html`), awaits `init()`, and exposes
`window.RdapClient` to htmx/Alpine code.

Two wasm-specific notes baked into this crate:

- `chrono = { features = ["wasmbind"] }` under `cfg(target_arch = "wasm32")` —
  `icann-rdap-common` calls `Utc::now()` on every response, and chrono without
  `wasmbind` panics on wasm ("time not implemented on this platform").
- `console_error_panic_hook` so Rust panics surface as readable JS errors instead
  of silent wasm traps.

The crate also builds natively (it is an `rlib` too) and carries tokio-based
integration tests that exercise the same lookup code path on the host.

## Building and running

Prerequisites: a Rust toolchain with the `wasm32-unknown-unknown` target
(`rustup target add wasm32-unknown-unknown`) and `wasm-pack`
(`cargo install wasm-pack`). No node/npm.

```sh
cp .env.example .env   # or create .env; all values have defaults
cargo run -p rdap-explorer
# → http://127.0.0.1:3000
```

The first build (or any change under `crates/rdap-wasm`) automatically runs the
wasm build as part of `cargo build`. To force it standalone, use
`scripts/build-wasm.sh`.

### Configuration (`.env`, gitignored)

| Variable | Default | Purpose |
|---|---|---|
| `HOST` | `127.0.0.1` | Listen address |
| `PORT` | `3000` | Listen port (must be a valid u16) |
| `THEME` | `green_on_black` | Any of the 15 theme names, with or without the `theme_` prefix |
| `RUST_LOG` | `info` | tracing filter, e.g. `info,rdap_explorer=debug` |
| `BOOTSTRAP_URL` | `https://bootstrap.rcode3.com/rdap` | RDAP bootstrap redirector for client-side lookups (injected into the page when set; otherwise the wasm default applies) |
| `EXTS_LIST` | *(empty)* | RDAP `exts_list` media-type parameter: unset/empty uses the library's default extension-id set, `__none` omits the parameter entirely, `default` sets it explicitly, or a comma/space-separated list of IANA ids (e.g. `cidr0 jscontact`) |

## Docker

Released as a multi-arch (`linux/amd64`, `linux/arm64`) image at
`ghcr.io/<owner>/rcode3-tools`. The same image serves three container roles:

**Gateway** (default command):

```sh
docker run -d --env-file .env -p 8080:8080 ghcr.io/<owner>/rcode3-tools:latest
```

**Cron** — the image ships [supercronic](https://github.com/aptible/supercronic)
and the `task-bin` job binaries (`/app/bin/{nro-enqueue,nro-dequeue,psl-extract,nro-extended-stats}`).
Launch a second container from the same tag with supercronic as the command:

```sh
docker run -d --env-file .env \
  ghcr.io/<owner>/rcode3-tools:latest \
  /usr/local/bin/supercronic /app/crontab
```

The default crontab (`docker/crontab`, baked in at `/app/crontab`) runs the
three jobs daily at 01:00/02:00/03:00 UTC. Jobs inherit the container
environment (`DATABASE_URL`, `RUST_LOG`, ...) and their output goes to the
container's stdout. Override the schedule without rebuilding by bind-mounting
your own file:

```sh
  -v ./my-crontab:/app/crontab:ro
```

supercronic forwards SIGTERM to the running job and exits, so `docker stop`
shuts the cron container down cleanly.

**Dequeue worker** — `nro-dequeue` runs as a **persistent set of per-registry
workers**: launching the binary starts one worker per RIR (or the subset given by
`--registry`), each draining its own registry-scoped queue
(`nro-delegations/<registry>`) and enforcing its **own** per-host rate limit, so
one slow or heavily-limited RIR never throttles the others. When a queue is empty
its worker idles (`--idle-poll-secs`, default 30) and re-checks rather than
exiting, so it picks up newly enqueued work without a restart. A single `SIGTERM`
(or Ctrl-C) shuts **all** workers down **gracefully**: each stops claiming new
rounds, releases any claimed-but-unstarted rows back to `pending`, and lets its
one in-flight RDAP/geofeed item finish before the process exits — so `docker
stop` never strands a row in `running`.

```sh
docker run -d --restart=unless-stopped --env-file .env \
  ghcr.io/<owner>/rcode3-tools:latest \
  /app/bin/nro-dequeue
```

**Per-registry rate limiting.** A global `--requests-per-min`/`--burst` (env
`NRO_REQUESTS_PER_MIN`/`NRO_BURST`) is the default for every RIR;
`--rate-limit REG=RPM[/BURST]` (env `NRO_RATE_LIMITS`, comma-separated)
overrides it for a named registry, e.g. `--rate-limit arin=12/2` or
`NRO_RATE_LIMITS=arin=12/2,apnic=4`. All three env vars are read by clap's
`env` feature, and a local `.env` file is loaded first (`dotenvy`), so
precedence is CLI flag → real env → `.env` file → built-in (6/min, burst 1);
a `--rate-limit` flag replaces `NRO_RATE_LIMITS` entirely rather than merging
with it. An empty or blank value (e.g. a bare `NRO_BURST=` line) is an
explicit startup error — unset the variable to use the default.

Pass `--once` for the drain-and-exit behaviour (useful for one-shot or
cron-style runs). Jobs are claimed with a lease, so running several dequeue
containers concurrently is safe. To keep that guarantee, each worker caps its
effective `--claim-batch` to `requests_per_min × lease_minutes`, so a claimed
batch always drains within one lease at the configured rate and its tail never
sits `running` past its lease where a peer could re-claim it.

**Enqueue gating.** `nro-enqueue` reads each RIR worker's idle state and only
enqueues to registries whose worker is idle (a still-draining RIR's records are
skipped so its queue never doubles); it refuses (exits non-zero) only when no
registry is idle. `--force` enqueues to every registry regardless.

**Enqueue configuration.** Every `nro-enqueue` flag is also readable from the
environment (clap's `env` feature, with a local `.env` loaded first via
`dotenvy`), so precedence is CLI flag → real env → `.env` file → built-in
default. The work directory, base name and run-retention are shared with the
producer `nro-extended-stats` (`NRO_WORK_DIR`, `NRO_BASE_NAME`, `NRO_KEEP_DAYS`);
the rest are enqueue-specific: `NRO_ENQUEUE_STATS_FILE`, `NRO_ENQUEUE_REFRESH`,
`NRO_ENQUEUE_BATCH_SIZE` (1..=1000000), `NRO_ENQUEUE_FORCE`, and
`NRO_ENQUEUE_DEQUEUE_IDLE_MAX_SECS` (1..=86400, the heartbeat staleness ceiling
— keep it larger than the dequeue `--idle-poll-secs`). Boolean flags take
`true`/`false`; a blank value for any flag is an explicit startup error rather
than a silent fallback — unset the variable to use the default.

**Producer configuration.** `nro-extended-stats` is configured the same way
(clap `env` + `dotenvy`, same precedence). Its producer-specific vars are
`NRO_EXTENDED_STATS_URL` (the source file URL) and
`NRO_EXTENDED_STATS_TIMEOUT_SECS` (the download timeout, `>= 1`); the output
directory, base name and run-retention are the shared `NRO_WORK_DIR`,
`NRO_BASE_NAME` and `NRO_KEEP_DAYS`, so one `.env` points the producer and the
consumer at the same snapshot directory. As with the enqueue binary, a blank
value for any flag is rejected rather than silently defaulted.

**PSL extract configuration.** `psl-extract` is configured the same way
(clap `env` + `dotenvy`, same precedence), but under its own self-contained
`PSL_EXTRACT_*` namespace: `PSL_EXTRACT_URL` and `PSL_EXTRACT_RDAP_URL` (the
two source payloads), `PSL_EXTRACT_TIMEOUT_SECS` (the download timeout, `>= 1`),
`PSL_EXTRACT_MIN_LABELS` (the `>= n` label gate, `>= 1`), the three output paths
`PSL_EXTRACT_OUT` / `PSL_EXTRACT_PSL_OUT` / `PSL_EXTRACT_RDAP_OUT`, and
`PSL_EXTRACT_KEEP_DAYS` (run-retention, `>= 1`). A blank value for a URL,
timeout, min-labels or keep-days flag is rejected rather than silently
defaulted — unset the variable to use the built-in default.

**Database configuration.** The `db` library no longer reads the environment:
each task binary builds a `db::DbConfig` from a shared set of clap flags
(`#[command(flatten)] DbArgs`) and passes it to `Db::connect`. The connection
string is `--database-url` / `DATABASE_URL`; the pool knobs are
`--max-connections` / `DB_MAX_CONNECTIONS` (1..=1000), `--min-connections` /
`DB_MIN_CONNECTIONS` (0..=1000), `--acquire-timeout-secs` /
`DB_ACQUIRE_TIMEOUT_SECS`, `--idle-timeout-secs` / `DB_IDLE_TIMEOUT_SECS` and
`--max-lifetime-secs` / `DB_MAX_LIFETIME_SECS` (each 1..=86400) — all under the
same clap `env` + `dotenvy` precedence as the other flags. `nro-enqueue` and
`nro-dequeue` require a connection string and fail without one; the sync
binaries `psl-extract` and `nro-extended-stats` treat an unset `DATABASE_URL`
as "run offline, record nothing". As with the other flags, a blank value is
rejected rather than silently defaulted — unset the variable to go offline.

## Vendored assets

Committed to git so the build never needs a package manager:

- `static/vendor/` — htmx 2.0.11, Alpine.js 3.17.4 (see its README for versions
  and update commands)
- `static/fonts/` — Poppins 400/700, Goldman 400/700, Inconsolata 400/500, latin
  subset, SIL OFL (see its README; keep `css/fonts.css` in sync when updating)

## Testing

```sh
cargo test --workspace     # unit + native RDAP integration tests (hit the network)
cargo clippy --all-targets
```

Browser-side behavior (htmx swaps, Alpine state, wasm lookups) is verified
manually; the wasm module itself can be exercised headlessly with Node, since the
`--target web` output is a plain ES module.
