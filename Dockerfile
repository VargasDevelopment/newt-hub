# Railway passes service variables as build arguments. Its IaC build schema
# has no target field, so each Railway service selects its stage through this
# ARG: runtime (or cutover, for Decision P) for the server, backup for the worker.
ARG HUB_IMAGE_STAGE=runtime

# PostgreSQL 17 for the storage tests, from the official image pinned by
# digest. The tree keeps Debian's layout so the binaries find their share and
# library directories, carries their shared libraries (glibc excepted), and
# bin/ holds wrappers that point the loader at them. The verify stage copies
# it; tools/postgres.sh exports it for hosts without PostgreSQL 17.
FROM postgres:17.11-bookworm@sha256:665dc7b37ac52a17e298511414c21d23ffa4e6a6ef6225b3e5d59c7afb35e994 AS postgres-base
FROM postgres-base AS postgres
RUN set -eu; \
    root=/opt/newt-postgres; pg=/usr/lib/postgresql/17; \
    mkdir -p "$root/bin" "$root/lib" "$root$pg" "$root/usr/share/postgresql"; \
    cp -RL "$pg/bin" "$pg/lib" "$root$pg/"; \
    rm -rf "$root$pg/lib/llvmjit.so" "$root$pg/lib/llvmjit_types.bc" "$root$pg/lib/bitcode"; \
    cp -RL /usr/share/postgresql/17 "$root/usr/share/postgresql/"; \
    ldd "$root$pg"/bin/* "$root$pg"/lib/*.so \
        | awk '$2 == "=>" && $3 ~ /^\// { print $3 }' | sort -u \
        | grep -Ev '/(libc|libm|libdl|libpthread|librt|libresolv)\.so' \
        | xargs -r cp -L -t "$root/lib/"; \
    for tool in initdb pg_ctl postgres; do \
        printf '#!/bin/sh\nhere=$(cd "$(dirname "$0")/.." && pwd)\nLD_LIBRARY_PATH="$here/lib" exec "$here%s/bin/%s" "$@"\n' \
            "$pg" "$tool" > "$root/bin/$tool"; \
        chmod 0755 "$root/bin/$tool"; \
    done; \
    "$root/bin/postgres" --version

FROM scratch AS postgres-dist
COPY --from=postgres /opt/newt-postgres /

FROM rust:1.93.1-bookworm@sha256:1d33950f982ca6411f5e0ee4850be46e03f066f1a9efaeb41922a0e59497c9c2 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --locked --release --bin newt-hub

# The verify stage runs the same tools/check.py gate as local development.
# Its tools never reach the runtime image below.
FROM build AS verify
RUN rustup component add rustfmt clippy \
    && rustup target add riscv32imc-unknown-none-elf
# PostgreSQL refuses to run as root, so the checks run as an unprivileged
# user that owns the workspace and the Cargo home.
RUN useradd --create-home verify && chown -R verify:verify /src "$CARGO_HOME"
COPY --from=postgres /opt/newt-postgres /opt/newt-postgres
ENV NEWT_HUB_PG_BIN=/opt/newt-postgres/bin
# A one-shot build never reuses incremental state, and full debug info in
# every test binary would outgrow a CI runner's disk; line tables keep panic
# locations and backtraces.
ENV CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=line-tables-only
USER verify
# Fetch every locked dependency, including the embedded target's, so each
# check below builds offline.
RUN cargo fetch --locked
COPY --chown=verify:verify .cz.toml Dockerfile ./
COPY --chown=verify:verify tools/dev-tls.sh tools/check.py tools/test_check.py \
     tools/rust_source.py tools/rust_health.py tools/rust_health_test.py \
     tools/rust-health-baseline.json tools/
RUN python3 tools/check.py --suite quick
RUN python3 tools/check.py --suite tests
RUN cargo build --locked --offline --release -p newt-hub-server --examples
# tools/test-compose.sh runs the examples as root, so they can read the TLS
# files it mounts from the host.
USER root

# The backup image uses the same PostgreSQL 17 base as the test tools.
FROM build AS backup-build
RUN cargo build --locked --release --bin backup-pg

FROM postgres-base AS backup
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl util-linux \
    && rm -rf /var/lib/apt/lists/*
ARG TARGETARCH
RUN set -eu; \
    age_version="v1.4.0"; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
        amd64) age_sha256="63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd" ;; \
        arm64) age_sha256="2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436" ;; \
        *) echo "unsupported architecture for age: $arch" >&2; exit 1 ;; \
    esac; \
    archive="age-${age_version}-linux-${arch}.tar.gz"; \
    curl --proto '=https' --tlsv1.2 --retry 3 -fsSL -o "/tmp/${archive}" \
        "https://github.com/FiloSottile/age/releases/download/${age_version}/${archive}"; \
    printf '%s  %s\n' "$age_sha256" "/tmp/${archive}" | sha256sum --check --strict; \
    tar --no-same-owner -xzf "/tmp/${archive}" -C /tmp age/age age/age-keygen age/LICENSE; \
    install -m 0755 /tmp/age/age /tmp/age/age-keygen /usr/local/bin/; \
    install -D -m 0644 /tmp/age/LICENSE /usr/local/share/doc/age/LICENSE; \
    test "$(/usr/local/bin/age --version)" = "$age_version"; \
    test "$(/usr/local/bin/age-keygen --version)" = "$age_version"; \
    rm -rf "/tmp/${archive}" /tmp/age
COPY --from=backup-build /src/target/release/backup-pg /usr/local/bin/
COPY --from=build /src/target/release/newt-hub /usr/local/bin/
COPY crates/hub-server/src/pg/catalog.txt /usr/local/share/newt-hub/catalog.txt
COPY deploy/backup.sh /usr/local/bin/
RUN install -d -m 0700 -o postgres -g postgres /data /backups
USER postgres
ENTRYPOINT ["/usr/local/bin/backup.sh"]
CMD ["schedule"]

FROM debian:bookworm-slim@sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/newt-hub /usr/local/bin/
COPY deploy/start-hub.sh /usr/local/bin/
ARG HUB_VERSION=0.0.0
ARG HUB_REVISION=unknown
LABEL org.opencontainers.image.version="${HUB_VERSION}" \
      org.opencontainers.image.revision="${HUB_REVISION}" \
      org.opencontainers.image.source="https://github.com/VargasDevelopment/newt-hub"
ENTRYPOINT ["/usr/local/bin/start-hub.sh"]

# The SQLite-to-PostgreSQL cutover image: the runtime image plus
# newt-hub-migrate, which links SQLite. Select it with
# HUB_IMAGE_STAGE=cutover; the default runtime image never carries the tool.
FROM build AS migrate-build
RUN cargo build --locked --release --bin newt-hub-migrate

FROM runtime AS cutover
COPY --from=migrate-build /src/target/release/newt-hub-migrate /usr/local/bin/

FROM ${HUB_IMAGE_STAGE}
