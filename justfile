# Development tasks for rcode3-tools.
# Run `just` (or `just --list`) to see available recipes.
# Override host/port/base either as a just variable before the recipe
# (`just port=8080 run`) or as an env var (`PORT=8080 just run`).

# Load `.env` into the recipe environment, mirroring the precedence the
# task binaries use themselves (real env > .env > built-in default).
set dotenv-load

# Default host/port/base for the rdap-explorer dev server.
host := env_var_or_default("HOST", "0.0.0.0")
port := env_var_or_default("PORT", "3000")
base := env_var_or_default("BASE_PATH", "/")

# Local image name/tag for the Docker build (consumed by rcode3-pyinfra local tests).
image_name := env_var_or_default("IMAGE_NAME", "rcode3-tools")
image_tag  := env_var_or_default("IMAGE_TAG", "latest")

# ---- local postgres (docker) ---------------------------------------------
#
# A throwaway Postgres for running the task binaries locally. Mirrors the
# deploy's postgres:19-alpine image and `rcode3` database, but uses a
# distinct container name/volume so it never collides with the pyinfra
# `rcode3-db`. Data persists in a named volume across stop/start; only
# `pg-reset` wipes it.
pg_container := env_var_or_default("PG_CONTAINER", "rcode3-pg")
pg_image     := env_var_or_default("PG_IMAGE", "postgres:19-alpine")
pg_port      := env_var_or_default("PG_PORT", "5432")
pg_user      := env_var_or_default("PGUSER", "postgres")
pg_password  := env_var_or_default("PGPASSWORD", "postgres")
pg_db        := env_var_or_default("PGDATABASE", "rcode3")
pg_volume    := env_var_or_default("PG_VOLUME", "rcode3_pg_data")

# Connection string the task binaries use. Defaults to the local container;
# override with a real DATABASE_URL env var or in `.env` (which wins over
# the default here via `set dotenv-load`). Built by concatenation because
# just does not interpolate `{{}}` inside string literals.
db_url := env_var_or_default("DATABASE_URL", "postgres://" + pg_user + ":" + pg_password + "@localhost:" + pg_port + "/" + pg_db)

# Where the geofeed-export binary writes its dated CSVs (and where the
# Geofeeds app reads them from). Mirrors the deploy's shared-volume path.
geofeed_export_dir := env_var_or_default("GEOFEED_EXPORT_DIR", "work/geofeeds")

default:
    @just --list

# ---- run dev servers -------------------------------------------------------

# Run the gateway (GEOFEED_EXPORT_DIR points at the daily geofeed-export CSVs).
run:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} GEOFEED_EXPORT_DIR={{geofeed_export_dir}} cargo run -p rcode3-gateway
    
# Run the rdap-explorer server (BOOTSTRAP_URL/IANA_REFRESH_SECS/etc. via env).
run-rdap:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p rdap-explorer

# Run the dns-explorer server.
run-dns:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p dns-explorer

# Run the psl-explorer server (requires DATABASE_URL with a populated psl_entries table).
run-psl:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p psl-explorer

# Run the asn-ip-mapper server (requires DATABASE_URL with populated nro_ip_networks / nro_asn_allocations tables).
run-mapper:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p asn-ip-mapper

# Run the geofeeds server (requires DATABASE_URL with populated geofeed_entries / error tables).
run-geofeeds:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} GEOFEED_EXPORT_DIR={{geofeed_export_dir}} cargo run -p geofeeds

# Run the combined rcode3-tools server.
run-tools:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p rcode3-tools

# Run the my-ip server (reports the caller's source IP at /api/ip).
run-my-ip:
    HOST={{host}} PORT={{port}} BASE_PATH={{base}} cargo run -p my-ip

# ---- postgres recipes ----------------------------------------------------

# Start the local Postgres container (detached), recreating it if absent.
pg-up:
    #!/usr/bin/env bash
    set -euo pipefail
    if docker ps -q -f name=^{{pg_container}}$ | grep -q .; then
        echo "postgres already running: {{pg_container}}"
    elif docker ps -aq -f name=^{{pg_container}}$ | grep -q .; then
        echo "starting existing container: {{pg_container}}"
        docker start {{pg_container}} >/dev/null
    else
        echo "creating postgres container: {{pg_container}} ({{pg_image}})"
        docker run -d \
            --name {{pg_container}} \
            -e POSTGRES_USER={{pg_user}} \
            -e POSTGRES_PASSWORD={{pg_password}} \
            -e POSTGRES_DB={{pg_db}} \
            -e PGDATA=/var/lib/postgresql/data \
            -p {{pg_port}}:5432 \
            -v {{pg_volume}}:/var/lib/postgresql/data \
            --health-cmd "pg_isready -U {{pg_user}} -d {{pg_db}}" \
            --health-interval 2s --health-timeout 5s --health-retries 30 \
            {{pg_image}} >/dev/null
    fi
    echo "waiting for postgres to accept connections on {{pg_port}}..."
    until docker exec {{pg_container}} pg_isready -U {{pg_user}} -d {{pg_db}} >/dev/null 2>&1; do
        sleep 0.5
    done
    echo "ready. DATABASE_URL={{db_url}}"

# Stop the container (data kept in the volume).
pg-down:
    docker stop {{pg_container}} >/dev/null && echo "stopped {{pg_container}}" || echo "{{pg_container}} not running"

# Remove the container AND wipe its data volume. Destructive.
pg-reset:
    #!/usr/bin/env bash
    set -euo pipefail
    docker rm -f {{pg_container}} >/dev/null 2>&1 || true
    docker volume rm -f {{pg_volume}} >/dev/null 2>&1 || true
    echo "removed container {{pg_container}} and volume {{pg_volume}}"

# Show the container's status and health.
pg-status:
    #!/usr/bin/env bash
    set -euo pipefail
    if docker ps -q -f name=^{{pg_container}}$ | grep -q .; then
        echo "{{pg_container}}: running ($(docker inspect -f '{{"{{"}}.State.Health.Status{{"}}"}}' {{pg_container}} 2>/dev/null || echo unknown))"
    elif docker ps -aq -f name=^{{pg_container}}$ | grep -q .; then
        echo "{{pg_container}}: stopped"
    else
        echo "{{pg_container}}: absent"
    fi

# Open a psql shell against the local database.
psql:
    docker exec -it {{pg_container}} psql -U {{pg_user}} -d {{pg_db}}

# ---- task binaries -----------------------------------------------------
#
# One-shot pipeline binaries (the same ones the cron container runs). Each
# recipe passes `DATABASE_URL={{db_url}}`, which resolves to your real
# `DATABASE_URL` (env or `.env`) when set, else the local `pg-up`
# container. Typical first-run order against a fresh local database:
#   just pg-up && just db-migrate
# Extra flags pass through after the recipe name, e.g.
#   just queue-purge --keep-days 14 --topic nro-delegations/arin

# Apply pending sqlx migrations and exit (idempotent; no-op if already current).
db-migrate *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin db-migrate -- {{ARGS}}

# Download the NRO extended stats snapshot and atomically load the delegation/ASN tables.
nro-extended-stats *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin nro-extended-stats -- {{ARGS}}

# Enqueue each per-RIR IP delegation of the latest snapshot (gated on idle dequeue workers).
nro-enqueue *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin nro-enqueue -- {{ARGS}}

# Run the per-RIR dequeue workers that drain the queue with RDAP lookups. Add --once to drain-and-exit.
nro-dequeue *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin nro-dequeue -- {{ARGS}}

# Download the Public Suffix List + IANA RDAP bootstrap and emit the committed artifacts.
psl-extract *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin psl-extract -- {{ARGS}}

# Purge terminal (done/failed) queue jobs older than the retention window (default 7 days); active pending/running jobs are never touched.
queue-purge *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin queue-purge -- {{ARGS}}

# Dry-run the queue purge: report what would be deleted, delete nothing.
queue-purge-dry *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin queue-purge -- --dry-run {{ARGS}}

# Delete stale RDAP results (and their cascaded geofeed entries): rows no same-registry NRO delegation covers any more.
geofeed-purge *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin geofeed-purge -- {{ARGS}}

# Dry-run the stale purge: report what would be deleted, delete nothing.
geofeed-purge-dry *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin geofeed-purge -- --dry-run {{ARGS}}

# Export all contained geofeed entries to a dated RFC 8805 CSV in the export dir
# (default ./work/geofeeds) and prune exports older than the retention window.
geofeed-export *ARGS:
    DATABASE_URL={{db_url}} GEOFEED_EXPORT_DIR={{geofeed_export_dir}} cargo run -q -p task-bin --bin geofeed-export -- {{ARGS}}

# One-shot: query RDAP for one or more IP prefixes and process any advertised geofeed
# (same pipeline as the dequeue, but bypasses the queue). Registry is inferred from the
# RDAP host unless --registry is given. e.g. `just geofeed-query 1.0.0.0/24`
geofeed-query *ARGS:
    DATABASE_URL={{db_url}} cargo run -q -p task-bin --bin geofeed-query -- {{ARGS}}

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
