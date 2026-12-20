# ASN-IP Mapper

A server-rendered web app that, given an **IP address, CIDR block, or ASN**,
returns every IP network and every AS-number allocation held by the owning
organization — identified by the NRO `(registry, reg_id)` pair. The page shape
mirrors the other explorers: input + help on top, **Results** and **Summary**
(history) panels below.

## How it works

Resolution runs **server-side** against the NRO extended delegated-stats
tables (`nro_ip_networks` / `nro_asn_allocations`), populated daily by the
`nro-extended-stats` task. The browser sends the query over HTMX
(`GET /api/map?query=…`), and the app:

1. **Classifies** the input — IP address, CIDR, or ASN (a bare address
   becomes a `/32` or `/128` host; an optional `AS` prefix is accepted).
2. **Resolves the organization(s)** — finds the delegation row(s) that
   *contain* the resource (`network >>= $1` for IP/CIDR,
   `$1 BETWEEN asn_start AND asn_end` for an ASN) and takes the distinct
   non-null `(registry, reg_id)` pairs off them.
3. **Fans out** — for each org, returns its *full* set of networks and ASN
   allocations (`networks_for_org` / `asns_for_org`), not just the
   containing block.
4. **Renders** one result fragment grouped by org, with a
   `( RDAP )` link on every network and ASN.

The Summary history stays client-side (Alpine + `localStorage`), exactly like
the other explorers.

## Inline RDAP links

Every network and ASN row carries a `( RDAP )` link that opens the RDAP
Explorer (same tab) and auto-runs the matching query:

- IPv4 network → `{rdap_base}?query=192.0.2.0/24&type=ip_v4_cidr`
- IPv6 network → `{rdap_base}?query=2001:db8::/32&type=ip_v6_cidr`
- ASN → `{rdap_base}?query=64496&type=as_number` (a range links its start,
  the canonical handle)

The RDAP base is configurable via `RDAP_EXPLORER_BASE` (default
`/rdap-explorer`); the gateway passes the same base it mounts the RDAP
Explorer at, so the two can't drift.

Every **network** row additionally carries a `GEO` link next to the RDAP
link — `( RDAP GEO )` — opening the Geofeeds app on that CIDR
(`{geofeeds_base}?query=192.0.2.0%2F24`), which auto-runs the lookup.
ASN rows carry none: an ASN is not a geofeed resource. The Geofeeds base
is configurable via `GEOFEEDS_BASE` (default `/geofeeds`); the gateway
passes the same base it mounts the Geofeeds app at, so the two can't
drift.

## Linked from the RDAP Explorer

The link works in both directions. Every IP address, CIDR block, and ASN in
the RDAP Explorer's results carries an `AIM` link in the same parenthesis
as its scope icons (bare IPs and CIDRs also carry a `GEO` link into the
Geofeeds app):

```
192.0.2.1 (⌕ ↑↓ PTR RDNS AIM GEO)
192.0.2.0/24 (⌕ ↑↓ AIM GEO)
AS15169 (⌕ ↑↓ AIM)
```

Clicking one navigates to `../asn-ip-mapper?query=…`, which the mapper
reads on load and auto-runs. The link is gated on the value actually being
mappable (a bare IP, a CIDR, or a `u32` ASN), so a host name or a
malformed prefix never produces a dead link. Rendered by
`aim_query_link` / `asn_with_scopes` in
`crates/rdap-wasm/src/custom/html.rs`.

Unlike the outbound RDAP links, this one is a hardcoded relative
`../asn-ip-mapper` — the same convention the RDAP Explorer's
`../dns-explorer` links use — so it follows the gateway's sibling-mount
topology with no configuration.

## Your own address

The **How to use** panel offers a one-click lookup of the visitor's own
address: the page fetches the `my-ip` app on load and, when it resolves,
shows the address as an example link that runs the normal map lookup.

The endpoint URL is composed **server-side** from the my-ip mount base passed
to `router(.., my_ip_base)` — the gateway passes its `MY_IP_BASE` const; a
standalone run reads `MY_IP_BASE` (default `/my-ip`). The call is
same-origin, so no CORS is involved.

Resolution is best-effort and never blocks the page: if `my-ip` is not
mounted, is offline, or answers anything unexpected, the line simply never
appears.

## Guardrails

Unlike the other explorers, one query can resolve to a large set, so the
mapper caps the answer rather than emitting an unbounded page:

- **≤ 8 organizations** per query (`MAX_ORGS`). A resource normally maps to
  exactly one; a broad CIDR could straddle several, and past the cap the
  answer is "query a more specific resource".
- **≤ 1000 rows per category** per org (`MAX_ROWS`). Big LIRs and cloud
  providers hold thousands of blocks; the cap keeps the fragment renderable,
  with a truncation note when it bites.
- Rows with **no `reg-id`** cannot resolve an org and are reported as such
  rather than silently dropped.

User-level failures (empty input, invalid resource, no delegation, too many
orgs) render as a 200 error fragment so the browser always swaps something
in; only a database failure returns 5xx. The fragment root carries
`data-status="ok|error"` and a `data-summary="arin: 2 IP networks, 1 ASN"`
subtitle (registry + counts, no reg-id), which the Alpine component reads
to record the Summary history entry.

## Routes

| Route | Purpose |
|---|---|
| `GET /` | Explorer page (`askama` `explorer.html`, `no-store`) |
| `GET /api/map?query=…` | HTMX fragment: resolve + render the result |
| `POST /api/settings` | Status fragment (parity with the other explorers) |
| `GET /base.css` | The global stylesheet |
| `GET /static/*` | Static assets (vendor JS, fonts, images) |

## Running

```sh
just pg-up && just db-migrate        # a local Postgres with the schema
just nro-extended-stats             # populate the delegation tables
just run-mapper                     # standalone on PORT (default 3000)
# or via the gateway (requires a reachable DATABASE_URL):
just run
```

The app needs `DATABASE_URL` pointing at a Postgres whose `nro_ip_networks` /
`nro_asn_allocations` tables are populated. The standalone binary refuses to
start without it, and the gateway refuses to start unless the database is
reachable. (The router itself still renders a "not configured" page when
built without a database handle.)

Share links (`/asn-ip-mapper?query=8.8.8.8`) pre-fill and auto-run the
lookup on page load.
