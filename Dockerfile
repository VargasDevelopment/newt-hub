FROM rust:1.93.1-bookworm@sha256:1d33950f982ca6411f5e0ee4850be46e03f066f1a9efaeb41922a0e59497c9c2 AS build
ARG TARGETARCH
# Pin official FiloSottile/age release (>= v1.4.0 for mlkem768x25519 PQ hybrid
# recipients) by exact tarball SHA-256; fail closed on arch or digest mismatch.
# aws-lc-sys 0.47.0 compiles via cc on linux amd64/arm64 with the base image's gcc.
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
    && apt-get install -y --no-install-recommends ca-certificates curl sqlite3 util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/newt-hub /usr/local/bin/
COPY --from=build /usr/local/bin/age /usr/local/bin/age-keygen /usr/local/bin/
COPY --from=build /usr/local/share/doc/age/LICENSE /usr/local/share/doc/age/LICENSE
COPY deploy/start-hub.sh deploy/backup.sh /usr/local/bin/
ARG HUB_VERSION=0.0.0
ARG HUB_REVISION=unknown
LABEL org.opencontainers.image.version="${HUB_VERSION}" \
      org.opencontainers.image.revision="${HUB_REVISION}" \
      org.opencontainers.image.source="https://github.com/VargasDevelopment/newt-hub"
ENTRYPOINT ["/usr/local/bin/start-hub.sh"]
