# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: build
# Compiles the rcode3-gateway binary (which merges rcode3-tools,
# rdap-explorer and dns-explorer) and, via the apps' build.rs scripts, the
# rdap-wasm and dns-wasm browser modules.
# ---------------------------------------------------------------------------
FROM rust:1-slim-bookworm AS build

ARG WASM_PACK_VERSION=0.15.0
# Pinned supercronic release (static Go binary, arch-specific assets).
# SHA1 checksums are published in each release's notes by upstream.
ARG SUPERCRONIC_VERSION=0.2.51
# TARGETARCH is provided automatically by docker buildx (amd64 | arm64).
ARG TARGETARCH

# curl/ca-certs fetch the pinned wasm-pack release.
# clang is needed because dns-wasm's hickory-proto `dnssec-ring` feature pulls
# `ring`, which compiles C for wasm32-unknown-unknown; cc-rs defaults to `clang`
# for that target (gcc cannot target wasm32). ring uses `-nostdlibinc`, so no
# wasm32 sysroot is required beyond clang's built-in WebAssembly backend.
# perl + make are needed because task-bin's icann-rdap-client pulls
# openssl-sys (native-tls-vendored), which builds OpenSSL from source and
# requires full perl (FindBin) + make.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates clang perl make \
    && rm -rf /var/lib/apt/lists/*

# Target required by the wasm crate + the wasm-pack binary itself.
# wasm-pack release assets are arch-specific, so pick the triple for TARGETARCH.
RUN set -eux; \
    case "${TARGETARCH}" in \
        amd64) WASM_PACK_ARCH=x86_64-unknown-linux-musl ;; \
        arm64) WASM_PACK_ARCH=aarch64-unknown-linux-musl ;; \
        *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    rustup target add wasm32-unknown-unknown; \
    curl -fsSL "https://github.com/wasm-bindgen/wasm-pack/releases/download/v${WASM_PACK_VERSION}/wasm-pack-v${WASM_PACK_VERSION}-${WASM_PACK_ARCH}.tar.gz" \
        | tar -xz -C /usr/local/bin --strip-components=1 \
            "wasm-pack-v${WASM_PACK_VERSION}-${WASM_PACK_ARCH}/wasm-pack"; \
    wasm-pack --version

WORKDIR /app

# Full workspace: backend source, templates, assets/ (symlink targets), manifests.
# static/wasm is gitignored, so build.rs regenerates it deterministically here.
COPY . .

# task-bin provides the queue binaries: the cron jobs (nro-enqueue,
# psl-extract, nro-extended-stats) and the dequeue worker (nro-dequeue).
RUN cargo build --release -p rcode3-gateway -p task-bin

# Fetch the pinned supercronic release for this architecture. Upstream publishes
# SHA1 checksums in the release notes; verify before installing. The binary is a
# static Go executable, so it runs unmodified in the slim runtime stage.
RUN set -eux; \
    case "${TARGETARCH}" in \
        amd64) SUPERCRONIC_SHA1=1692066e350a88ff4d7d6474fe3c7a6c41ec5e89 ;; \
        arm64) SUPERCRONIC_SHA1=9d4c2000493215a1898502b2fc2dada3e8ea8c7a ;; \
        *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    SUPERCRONIC="supercronic-linux-${TARGETARCH}"; \
    curl -fsSLo "/tmp/${SUPERCRONIC}" \
        "https://github.com/aptible/supercronic/releases/download/v${SUPERCRONIC_VERSION}/${SUPERCRONIC}"; \
    echo "${SUPERCRONIC_SHA1}  /tmp/${SUPERCRONIC}" | sha1sum -c -; \
    mkdir -p /payload/usr/local/bin; \
    install -m 0755 "/tmp/${SUPERCRONIC}" /payload/usr/local/bin/supercronic

# Assemble a self-contained, symlink-free payload at the exact absolute
# CARGO_MANIFEST_DIR paths the binary was compiled against (/app/apps/...),
# so ServeDir resolves at runtime without assets/ or symlinks. Every app's
# static/ tree is copied via a glob (apps/*/static) so a newly-added app's
# assets land automatically — a hand-maintained list silently 404s their
# JS/CSS. Apps without a static/ dir (my-ip) are simply skipped.
RUN set -eux; \
    mkdir -p /payload/app/bin; \
    for dir in apps/*/static; do \
        app="$(basename "$(dirname "$dir")")"; \
        mkdir -p "/payload/app/apps/${app}"; \
        cp -rL "$dir" "/payload/app/apps/${app}/static"; \
    done; \
    cp target/release/rcode3-gateway /payload/app/rcode3-gateway; \
    cp target/release/nro-enqueue target/release/nro-dequeue target/release/psl-extract target/release/nro-extended-stats target/release/queue-purge target/release/geofeed-purge target/release/geofeed-export target/release/geofeed-query target/release/db-migrate /payload/app/bin/

# ---------------------------------------------------------------------------
# Stage 2: runtime
# Minimal image: just the compiled binary + dereferenced static trees.
# No source, no toolchain, no assets/, no symlinks.
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

# reqwest's `rustls` feature verifies TLS via rustls-platform-verifier, which
# loads the *system* trust store at Client::new(). bookworm-slim ships without
# any CA bundle, so without this the gateway panics with
# "No CA certificates were loaded from the system".
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 10001 --user-group \
        --home-dir /app --shell /usr/sbin/nologin app

COPY --from=build --chown=10001:10001 /payload/app /app
COPY --from=build /payload/usr/local/bin/supercronic /usr/local/bin/supercronic

# Default crontab for the cron container (same image, overridden CMD).
# Operators can bind-mount their own file over /app/crontab without rebuilding.
COPY --chown=10001:10001 docker/crontab /app/crontab

WORKDIR /app
USER 10001:10001

# HOST defaults to 127.0.0.1 in code; override so the container is reachable.
ENV HOST=0.0.0.0 \
    PORT=8080 \
    RUST_LOG=info

EXPOSE 8080

CMD ["/app/rcode3-gateway"]
