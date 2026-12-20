# Geofeeds

A server-rendered web app that, given an **IP address or CIDR block**, returns
every geofeed entry that **contains** it and was **contained** (not
overclaiming) within its advertising RDAP network — feed lines marked
`claim = 'contained'` whose `prefix` covers the entered address or block.
The page shape mirrors the other explorers: input + help on top, **Results**
and **Summary** (history) panels below.

## How it works

Resolution runs **server-side** against the geofeed pipeline tables
(`geofeed_entries`, `geofeed_errors`, `rdap_errors`, `rdap_results`),
populated by the `nro-dequeue` task. The browser sends the query over HTMX
(`GET /api/geofeeds?query=…`), and the app:

1. **Classifies** the input — IP address or CIDR (a bare address becomes a
   `/32` or `/128` host; host bits are canonicalized).
2. **Finds the covering entries** — `geofeed_entries` with `claim =
   'contained'` whose `prefix` contains the entered address or block
   (`prefix >>= query`), joined to `rdap_results` for the registry. So a
   displayed prefix always covers what you searched for.
3. **Enriches server-side** — country codes are resolved to ISO 3166-1
   names and region codes to ISO 3166-2 subdivision names with the
   `rust_iso3166` crate. **The crate's data never leaves the backend** —
   the browser only receives the rendered display strings in the HTML
   fragment.
4. **Renders** the result fragment. Each entry row shows the prefix,
   country, region, city, postal code, source line number, the **repaired**
   flag (the line failed strict RFC 8805 validation and was accepted after
   a recoverable repair — the geo fields shown are the repaired values),
   the record's **created date/time**, and the **`rdap_result_address`**
   with a `( RDAP )` link.

   Every geo field carries a copy icon next to the value it copies. Country
   and region get **two**, placed where each half reads: the name's icon
   trails the name, the code's sits inside the parentheses with the code —
   `United States of America⧉ (US⧉)`, `California⧉ (US-CA⧉)` —
   since which half you want depends on what you're pasting into. City and
   postal code get one each; an absent field shows a bare em dash with no
   icon. The value rides in a `data-copy` attribute and the handler reads
   it back through `$el.dataset.copy`, so a feed value is never embedded
   in a JS string literal — `St. John's` is ordinary feed data, and it
   cannot break out of the handler. The icon swaps to a checkmark for two
   seconds after a copy, the same affordance the RDAP Explorer's own
   buttons use; if the copy fails — clipboard permission denied, or the
   `execCommand` fallback failing — the button tints red for two seconds
   and logs a warning, so a failed copy is never mistaken for a dead
   control. The **How to use** panel carries the copy icon in its legend.

## No entries? Show the problems instead

When the query finds no contained entries, the app falls back to the
diagnostic stores and renders whatever exists for the entered range:

- **`geofeed_errors`** — fetch/parse problems with the feed itself (kind,
  severity, code, feed href, per-line context, detail, created time).
- **`rdap_errors`** — problems with the RDAP query that fronts the feed
  (transport / status / parse).
- **`rdap_results`** — the RDAP query succeeded; the row shows the
  address, registry, advertised geofeed href (or "none advertised"), and
  queried time. This is the "RDAP answered but no usable geofeed"
  diagnostic.

If nothing exists in any store, a swap-able error fragment says so and
offers the **RDAP handoff**: a "Query RDAP to find the geofeed." link that
opens the RDAP Explorer on the entered resource (`?query=<resource>&type=auto`,
so a bare address and a CIDR alike arrive exactly as typed — an
IPv4-mapped IPv6 input stays mapped, consistent with the family model
below). The handoff appears only in that nothing-found case — the
recorded-problems fragment already explains itself, per-address
`( RDAP )` links included.

The three stores are queried **independently, never joined through
`rdap_results`** — deliberately. `geofeed_errors` and `rdap_errors` have no
foreign key to `rdap_results`, and rows routinely have no matching result:
when the RDAP query itself fails, no result row is written but the error is
still recorded against the address it was trying to reach. Joining through
`rdap_results` would silently drop exactly the most interesting diagnostic
case.

## Range semantics

The entered network **Q** is matched with host-route b-tree range scans
against existing indexes (every stored `rdap_result_address` / `address`
is a `/32` or `/128` host route, and `inet` orders by family, then
address, then mask):

- entries: `rdap_result_address >= Q.network()/host AND <= Q.broadcast()/host`
  (uses `geofeed_entries_result_idx`)
- `rdap_results`: same shape against the primary key
- error tables: overlap — `query_start <= Q.broadcast() AND query_end >=
  Q.network()` (uses the existing `*_query_range_idx` b-trees; the
  same-family/ordered invariant on stored pairs prevents v4/v6
  cross-matches)

A bare IP is the degenerate one-address range.

IPv4-mapped IPv6 input (`::ffff:8.8.8.8`) is treated as its own v6 family
and will never match rows stored under the v4 address — consistent with the
family-gated model, but worth knowing if a mapped address ever reaches the
pipeline.

## Your own address

The **How to use** panel offers a one-click lookup of the visitor's own
address: the page fetches the `my-ip` app on load and, when it resolves,
shows the address as an example link that runs the normal geofeed lookup —
handy for asking "does my own network publish a geofeed?".

The endpoint URL is composed **server-side** from the my-ip mount base passed
to `router(.., my_ip_base)` — the gateway passes its `MY_IP_BASE` const; a
standalone run reads `MY_IP_BASE` (default `/my-ip`). The call is
same-origin, so no CORS is involved.

Resolution is best-effort and never blocks the page: if `my-ip` is not
mounted, is offline, or answers anything unexpected, the line simply never
appears.

## Guardrails

- **≤ 200 rows per table** (`MAX_ROWS`), with a truncation note when the
  cap bites.
- User-level failures (empty input, invalid resource, nothing found)
  render as a 200 error fragment so the browser always swaps something
  in; only a database failure returns 5xx. The fragment root carries
  `data-status="ok|error"` and a `data-summary` subtitle that the Alpine
  component records in the Summary history.

## Routes

| Route | Purpose |
|---|---|
| `GET /` | Explorer page (`askama` `explorer.html`, `no-store`) |
| `GET /api/geofeeds?query=…` | HTMX fragment: resolve + render the result |
| `POST /api/settings` | Status fragment (parity with the other explorers) |
| `GET /files/geofeed-YYYY-MM-DD.csv` | The daily export file (see below) |
| `GET /base.css` | The global stylesheet |
| `GET /static/*` | Static assets (vendor JS, fonts, images) |

## Daily export files

The `geofeed-export` task writes one RFC 8805 CSV per day — every
distinct `claim = 'contained'` prefix — into `GEOFEED_EXPORT_DIR`, and
this app serves those files verbatim under `/files/`. The app never
generates them. On the serving path a requested filename is validated
*before* it touches disk (exact `geofeed-` + fixed-width `YYYY-MM-DD` +
`.csv`, and a real calendar date), so traversal sequences and foreign
names answer 404 without a filesystem lookup. Only a regular file is
served — a symlink planted in the export dir is a 404, never its target.

Responses carry `Content-Type: application/vnd.geofeed+csv`,
`Content-Disposition: attachment`, and `Cache-Control: public,
max-age=86400, immutable`. That `immutable` is honest because the export
task enforces the invariant: it refuses to rewrite a day it has already
committed unless run with `--force`, so a dated URL names one fixed set of
bytes. Without `GEOFEED_EXPORT_DIR` the route still mounts and always
answers 404.

There is deliberately no stable alias (`/geofeeds.csv`) and no listing
page: the dated URL is the published one, so a consumer pins an exact day
and the retention window in the export task is the only lifetime knob.

### The download link

The **How to use** panel links the newest published export, labelled with
its date and row count:

> Download the whole feed:  `geofeed-2026-12-15.csv` ⇣ — 5935 contained prefixes as RFC 8805 CSV.

The link is resolved **from the manifest**, not from a listing of CSVs.
Each daily CSV ships with a `geofeed-<date>.meta.json` written by the
export task; on every page render the app takes the newest one and gates it
before rendering an href — the manifest must itself be a regular file under
64 KiB, its `file` must be a valid export name naming the same day as the
manifest itself, that file must exist as a regular file (never a symlink
the serving path would refuse), and the JSON must parse. Candidates are
tried newest-first, so one unreadable manifest falls through to the
previous day rather than killing the link. The size cap is checked against
the stat, before the read, so a planted file with a valid name cannot be
slurped into memory per page view. The manifest itself is never served:
the validator admits only `.csv`.

**A CSV without a valid manifest is not published** and produces no link.
That is the strict reading of the manifest-as-publication-record, and it
has two consequences worth knowing: on the day this ships, an export
written before the change shows no link until the next run writes its
manifest, and a failed manifest write leaves a committed day unlinked until
a `--force` rerun. Both are logged by the export task. When nothing is
published the line is hidden entirely rather than shown greyed out.

The row count comes from the manifest rather than the live database on
purpose: the contained set moves while the worker runs, so a live count
would describe a different file than the one being downloaded.

## Running

```sh
just pg-up && just db-migrate        # a local Postgres with the schema
just nro-dequeue --once              # or any way of populating the pipeline tables
just run-geofeeds                    # standalone on PORT (default 3000)
# or via the gateway (requires a reachable DATABASE_URL):
just run
```

The app needs `DATABASE_URL` pointing at a Postgres whose geofeed pipeline
tables are populated. The standalone binary refuses to start without it, and
the gateway refuses to start unless the database is reachable. (The router
itself still renders a "not configured" page when built without a database
handle.)

Share links (`/geofeeds?query=192.0.2.0/24`) pre-fill and auto-run the
lookup on page load.
