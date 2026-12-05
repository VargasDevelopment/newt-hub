FROM rust:1.93.1-bookworm@sha256:1d33950f982ca6411f5e0ee4850be46e03f066f1a9efaeb41922a0e59497c9c2 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo build --locked --release --bin newt-hub

FROM build AS verify
COPY tools/dev-tls.sh tools/dev-tls.sh
RUN cargo test --locked --workspace --all-features
RUN cargo build --locked --release -p newt-hub-server --examples

FROM debian:bookworm-slim@sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f
RUN apt-get update \
    && apt-get install -y --no-install-recommends age ca-certificates curl sqlite3 util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/newt-hub /usr/local/bin/
COPY deploy/start-hub.sh deploy/backup.sh /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/start-hub.sh"]
