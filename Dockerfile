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
# Fetch every locked dependency, including the embedded target's, so each
# check below builds offline.
RUN cargo fetch --locked
COPY .cz.toml Dockerfile ./
COPY tools/dev-tls.sh tools/check.py tools/test_check.py \
     tools/rust_source.py tools/rust_health.py tools/rust_health_test.py \
     tools/rust-health-baseline.json tools/
RUN python3 tools/check.py --suite quick
RUN python3 tools/check.py --suite tests
RUN cargo build --locked --offline --release -p newt-hub-server --examples

FROM debian:bookworm-slim@sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f
RUN apt-get update \
    && apt-get install -y --no-install-recommends age ca-certificates curl sqlite3 util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/newt-hub /usr/local/bin/
COPY deploy/start-hub.sh deploy/backup.sh /usr/local/bin/
ARG HUB_VERSION=0.0.0
ARG HUB_REVISION=unknown
LABEL org.opencontainers.image.version="${HUB_VERSION}" \
      org.opencontainers.image.revision="${HUB_REVISION}" \
      org.opencontainers.image.source="https://github.com/VargasDevelopment/newt-hub"
ENTRYPOINT ["/usr/local/bin/start-hub.sh"]
