# Development tasks for rcode3-tools.
# Run `just` (or `just --list`) to see available recipes.
# Override host/port/base either as a just variable before the recipe
# (`just port=8080 run`) or as an env var (`PORT=8080 just run`).

# Default host/port/base for the rdap-explorer dev server.
host := env_var_or_default("HOST", "0.0.0.0")
port := env_var_or_default("PORT", "3000")
base := env_var_or_default("BASE_PATH", "/")

# Local image name/tag for the Docker build (consumed by rcode3-pyinfra local tests).
image_name := env_var_or_default("IMAGE_NAME", "rcode3-tools")
image_tag  := env_var_or_default("IMAGE_TAG", "latest")

default:
    @just --list

# ---- run dev servers -------------------------------------------------------

# Run the gateway
run:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p rcode3-gateway
    
# Run the rdap-explorer server (BOOTSTRAP_URL/IANA_REFRESH_SECS/etc. via env).
run-rdap:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p rdap-explorer

# Run the dns-explorer server.
run-dns:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p dns-explorer

# Run the combined rcode3-tools server.
run-tools:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p rcode3-tools

# ---- task binaries -----------------------------------------------------
#
# One-shot pipeline binaries (the same ones the cron container runs). They
# read DATABASE_URL and their knobs from `.env` / the environment, so have
# a `.env` in place or the vars exported. Extra flags pass through after
# the recipe name, e.g.
#   just queue-purge --keep-days 14 --topic nro-delegations/arin

# Purge terminal (done/failed) queue jobs older than the retention window (default 7 days); active pending/running jobs are never touched.
queue-purge *ARGS:
    cargo run -q -p task-bin --bin queue-purge -- {{ARGS}}

# Dry-run the queue purge: report what would be deleted, delete nothing.
queue-purge-dry *ARGS:
    cargo run -q -p task-bin --bin queue-purge -- --dry-run {{ARGS}}

# Delete stale RDAP results (and their cascaded geofeed entries): rows no same-registry NRO delegation covers any more.
geofeed-purge *ARGS:
    cargo run -q -p task-bin --bin geofeed-purge -- {{ARGS}}

# Dry-run the stale purge: report what would be deleted, delete nothing.
geofeed-purge-dry *ARGS:
    cargo run -q -p task-bin --bin geofeed-purge -- --dry-run {{ARGS}}

# ---- quality gates -------------------------------------------------------

# Build the whole workspace.
build:
    cargo build --workspace

# Run the whole workspace test suite (matches the CI gate).
test:
    cargo test --workspace --features db/testutil

# Run tests for rdap-explorer + ui-components only.
test-rdap:
    cargo test -p rdap-explorer -p ui-components

# Lint the whole workspace.
clippy:
    cargo clippy --workspace --all-targets

# Format all Rust code.
fmt:
    cargo fmt --all

# Check formatting without writing (CI-style).
fmt-check:
    cargo fmt --all -- --check

# fmt + clippy + tests in one shot.
check: fmt-check clippy test

# ---- releases ----------------------------------------------------------
#
# Uses cargo-release (one-time: `cargo install cargo-release`). cargo-release
# 1.x does not run tests itself, so the gate is `just check` run up front.
# `-x/--execute` bumps [workspace.package], updates Cargo.lock, commits,
# creates the annotated tag v<version>, and pushes — firing the release
# workflow. Dry-run is the default when -x is omitted.

# Cut a release: bump (major|minor|patch), commit, tag v<version>, push.
release KIND:
    @just check-clean
    @just check
    cargo release {{KIND}} --execute

# Release a specific version, e.g. `just release-version 1.2.0`.
release-version VERSION:
    @just check-clean
    @just check
    cargo release {{VERSION}} --execute

# Preview a release without changing anything.
release-dry KIND:
    cargo release {{KIND}}

# Refuse to release with a dirty working tree.
check-clean:
    @git diff --quiet HEAD || (echo "uncommitted changes — commit first" >&2; exit 1)

# ---- docker ------------------------------------------------------------
#
# Build the local image consumed by the rcode3-pyinfra local tests
# (test-local / test-deploy-local use IMAGE_RCODE3_TOOLS=rcode3-tools:latest).
# Tag defaults to :latest to match the contract; override with
# `just image_tag=v1.2.3 docker-build` or `IMAGE_TAG=v1.2.3 just docker-build`.
# TARGETARCH is auto-set by BuildKit;
# WASM_PACK_VERSION / SUPERCRONIC_VERSION use the Dockerfile ARG defaults.

# Build the local rcode3-tools:latest image for the pyinfra local tests.
docker-build:
    docker build -t {{image_name}}:{{image_tag}} .

# ---- helpers -----------------------------------------------------------

# Print the base-URL groups the running explorer rendered (expects `run` up).
groups:
    @curl -s http://{{host}}:{{port}}/ | grep -o 'optgroup label="[^"]*"' || echo "server not reachable on {{host}}:{{port}}"

# Remove build artifacts.
clean:
    cargo clean
