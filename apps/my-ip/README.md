# my-ip

A single JSON endpoint that reports the **source IP address of the caller**.
It exists because a browser page cannot observe the public address its own
visitor came from — the other rcode3 apps call this endpoint to find out.

## Endpoint

```
GET /my-ip/api/ip
```

```json
{ "ip": "203.0.113.7", "source": "x-forwarded-for", "version": 4 }
```

| Field | Meaning |
| --- | --- |
| `ip` | The caller's address in canonical string form. |
| `source` | `x-forwarded-for` when the header produced it, `socket` when the TCP peer did. |
| `version` | Address family, `4` or `6`. |

Every response the endpoint itself produces carries `Cache-Control:
no-store`. That is mandatory, not hygiene: a cached body would hand one
visitor's address to the next. Router-generated 404/405 responses never
reach the handler and so carry no such header; they also carry no address.

When neither input yields an address the endpoint answers
`400 { "error": "no source address" }`.

## How the address is resolved

1. **`X-Forwarded-For` wins when present.** All header instances are
   scanned, and the **leftmost** token that parses as an address is used.
   Empty tokens and `unknown` (any case) are skipped, so
   `unknown, 203.0.113.7, 10.0.0.1` yields `203.0.113.7`.
2. **Otherwise the TCP socket peer** (`ConnectInfo<SocketAddr>`) is used.
   This requires the host to serve with
   `into_make_service_with_connect_info`, which both the gateway and the
   standalone binary do.
3. **Neither** → `400`.

Tokens are accepted in the shapes proxies actually emit: plain addresses,
`1.2.3.4:5678`, `[2001:db8::1]:8080`, and IPv6 zone identifiers
(`fe80::1%eth0` → `fe80::1`).

## Trust boundary

The app trusts `X-Forwarded-For` unconditionally by design. What makes that
safe in the deploy is the front proxy, not the app:

- **Through Caddy the value is genuine.** Caddy's `reverse_proxy` sets
  `X-Forwarded-For` from the real peer and by default **ignores any value
  the client sent**, to prevent spoofing. Verified against Caddy v2.11.9
  with this endpoint: a request carrying `X-Forwarded-For: 8.8.8.8,
  9.9.9.9` through Caddy reported Caddy's own view of the peer, and the
  client-supplied addresses never reached the backend.
- **Direct to the container it is not.** A client that reaches port `8080`
  without going through Caddy controls the header completely.
- **If `trusted_proxies` is ever configured** — for example a CDN in front
  of Caddy — Caddy starts trusting and appending incoming values instead of
  discarding them. The leftmost entry then becomes client-controlled even
  through the proxy, and the leftmost-entry rule becomes the wrong choice:
  switch to the rightmost entry, or to the socket peer.

The app has no trusted-proxy allowlist of its own. If a consumer ever uses
this value for anything security-relevant, add one and only honour the
header when the socket peer is a known proxy.

Note also that an IPv4-mapped IPv6 address (`::ffff:203.0.113.7`) is
reported as-is with `version: 6` — the canonical `IpAddr` form, deliberately
not collapsed to v4.

## Same-origin contract

`my-ip` is merged into the gateway and served from the gateway origin, so
callers use a **relative** path:

```js
const resp = await fetch(`${apiBase}/api/ip`);
const { ip } = await resp.json();
```

No CORS headers are served. A cross-origin consumer — a different subdomain,
a `file://` page, or my-ip split out onto its own host — needs
`Access-Control-Allow-Origin` added to the response deliberately.

## Running it

```console
$ just run-my-ip                      # standalone, PORT 8080 by default
$ just run                            # as part of the gateway, at /my-ip
$ curl -s localhost:8080/api/ip
{"ip":"127.0.0.1","source":"socket","version":4}
$ curl -s -H 'X-Forwarded-For: 203.0.113.7, 10.0.0.1' localhost:8080/api/ip
{"ip":"203.0.113.7","source":"x-forwarded-for","version":4}
```

Request logging is at `DEBUG`, not `INFO`: the other apps poll this
endpoint, and an INFO line per poll would dominate the gateway's logs.

## Tests

```console
$ cargo test -p my-ip
```

Unit tests cover the header parser (chains, `unknown` skipping, IPv6, zones,
port suffixes, garbage). Integration tests drive the router with one-shot
requests and cover the header path, the socket fallback, the no-address
error, base-path mounting, unknown routes, and method handling.
