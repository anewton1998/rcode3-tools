# PSL Extractor

A server-rendered web app that resolves a domain name to its **public suffix**
(eTLD) and explains the exact Public Suffix List rule that produced it —
plain, wildcard, or exception. The page shape mirrors the RDAP and DNS
explorers: input + help on top, **Results** and **Summary** (history) panels
below.

## How it differs from the other explorers

The dns/rdap explorers run their lookups in the browser via WASM and the
server never sees a query. The PSL Extractor resolves **server-side**: the
browser sends the name over HTMX (`GET /api/extract?name=…`), the app calls
[`db::psl::resolve`] against the `psl_entries` table, and swaps an HTML
result fragment into the Results panel. The Summary history stays
client-side (Alpine + `localStorage`), exactly like the other explorers.

Because it queries the database, the app needs `DATABASE_URL` pointing at a
Postgres whose `psl_entries` table is populated by the `psl-extract` task
(the daily cron job). The standalone binary refuses to start without it, and
the gateway refuses to start unless the database is reachable. (The router
itself still renders a "not configured" page when built without a database
handle.)

[`db::psl::resolve`]: ../../crates/db/src/psl.rs

## Routes

| Route | Purpose |
|---|---|
| `GET /` | Explorer page (`askama` `explorer.html`, `no-store`) |
| `GET /api/extract?name=…` | HTMX fragment: resolve + render the result |
| `POST /api/settings` | Status fragment (parity with the other explorers) |
| `GET /base.css` | The global stylesheet |
| `GET /static/*` | Static assets (vendor JS, fonts, images) |

## The result fragment

A successful extraction renders a `data_table` with:

- **Queried** — the name as entered
- **Normalized (A-labels)** — the punycode form actually matched
- **Public suffix (eTLD)** — e.g. `co.uk`
- **Registrable domain (eTLD+1)** — or "none — the name is itself a public
  suffix"
- **Matched rule** — the verbatim PSL line (`co.uk`, `*.ck`, `!www.ck`)
- **Rule type** — Plain suffix / Wildcard / Exception
- **PSL version / commit** — provenance of the stored list

plus a one-line plain-language explanation of how the rule produced the
suffix (e.g. "Wildcard rule: `*.ck` makes any single label under `ck` a
public suffix…").

### Inline RDAP links

The **Public suffix** and **Registrable domain** rows each carry a
`( RDAP )` link that opens the RDAP Explorer (same tab) and auto-runs a
domain query on that value (`{rdap_base}?query=…&type=domain`).

- The **registrable** link queries the registrable domain (e.g.
  `example.co.uk`) → the registry's domain record.
- The **public-suffix** link queries the **bare** suffix (e.g. `co.uk`,
  *no leading dot*). The bootstrap server's "bare TLD" rule sends a
  single-label query to IANA's TLD record; a leading dot would instead
  route it to the registry and 404, so the dot is deliberately omitted.

When the queried name *is* the public suffix (no registrable domain), only
the suffix link renders. The RDAP base is configurable via
`RDAP_EXPLORER_BASE` (default `/rdap-explorer`); the gateway passes the
same base it mounts the RDAP Explorer at, so the two can't drift.

User-level failures (empty input, invalid domain, no suffix found) render as
a 200 error fragment so the browser always swaps something in; only a
database failure returns 5xx. The fragment root carries
`data-status="ok|error"` and `data-suffix="…"` attributes, which the Alpine
component reads to record the Summary history entry.

## Input validation

`validate_name` trims, length-checks (253 chars), strips one trailing dot,
and IDNA-normalizes — mirroring `db::psl`'s internal normalization so the
displayed A-label form matches what was matched. Because `idna` (UTS #46)
is lenient (it keeps spaces and stray punctuation), the normalized form also
gets a structural check: non-empty labels of alphanumerics, hyphens, or
underscores, with no leading/trailing hyphen. That distinguishes "clearly
not a domain" from "a domain outside the list".

## Running

```sh
just pg-up && just db-migrate   # a local Postgres with the schema
just psl-extract                # populate psl_entries from the live PSL
just run-psl                    # standalone on PORT (default 3000)
# or via the gateway (mounts /psl-explorer when DATABASE_URL is set):
just run
```

Share links (`/psl-explorer?name=example.com`) pre-fill and auto-run the
lookup on page load.
