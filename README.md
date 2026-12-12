# Newt Hub

> **Status:** Newt Hub is under active development (pre-`v0.1.0`). Managed
> public enrollment is not yet available. Self-hosting from source is supported
> via Docker Compose below; configuration, deployment, and upgrade surfaces may
> still change before the first tagged release.

Newt Hub syncs encrypted reading positions. The server runs HTTPS and keeps
its state in one PostgreSQL 17 database. Self-hosting requires Docker with Compose, a
stable HTTPS origin reachable by your readers, and a TLS certificate chain
and key for that origin. No managed Newt service is required.

## Run with Docker Compose

1. Save the PEM chain (leaf first) and private key as `cert.pem` and
   `key.pem` in a directory outside this repository. Your readers need to trust
   that certificate according to their setup profile.
2. In the repository root, set these local values in `.env`:

   ```dotenv
   HUB_ORIGIN=https://hub.example.com:8443
   HUB_TLS_DIR=/absolute/path/to/tls
   HUB_LISTEN_ADDRESS=0.0.0.0
   HUB_DB_PASSWORD=<letters and digits, such as from openssl rand -hex 32>
   ```

   The default listener is loopback and the default published port is 8443.
   Set `HUB_PORT` to publish another port. `HUB_ORIGIN` is the address that
   appears in the readers' setup files and proofs. Use the port that readers
   dial and keep this origin stable for the life of the database.
3. Build and start the same image used for the managed deployment:

   ```sh
   docker compose up -d --build
   docker compose logs hub
   ```

Compose mounts the TLS files read-only, runs PostgreSQL 17 as the `db` service
with its data in the `db-data` volume, and keeps `/data` in the `hub-data`
volume. Use one Hub per database. To update, check out the reviewed commit
and rerun `docker compose up -d --build`. A Hub that stored its data in
SQLite (`/data/hub.sqlite`) can't be updated in place: this build doesn't
read SQLite and would start with an empty database. Move it with
[`newt-hub-migrate`](docs/HUB-OPERATIONS.md#move-a-sqlite-hub-to-postgresql)
first. `docker compose down`
retains the volumes. Avoid its `--volumes` option on an installation you want
to keep. For rollback, return to a known-good commit with the same schema
version and reuse the same volumes.

To enroll a reader, export the same `HUB_ORIGIN` in your shell and run:

```sh
docker compose exec -w /data hub newt-hub add-a-newt \
  --origin "$HUB_ORIGIN" --cert /tls/cert.pem --key /tls/key.pem
docker compose cp hub:/data/newt-sync.txt /path/to/card/Newt/Sync/newt-sync.txt
docker compose exec -T hub rm /data/newt-sync.txt
```

Create the card's `Newt/Sync` directory first. Copy the file before removing
the container's copy. The setup file is a short-lived credential. Complete
setup before issuing another file. For details, see the
[reader enrollment contract](docs/PROTOCOL.md).

The server writes structured operation logs to stdout. Device attribution is
off by default. To opt in, pass a dedicated random 32-byte hex key to the
container as `HUB_LOG_DEVICE_KEY`. Keep the key outside source control and
choose access controls and retention for your own log sink. Docker can also
discard container logs with the `none` logging driver.

[Hub operations](docs/HUB-OPERATIONS.md) covers storage and database roles,
operator controls, restore, updates and rollback, retiring a lost device, and
health checks. The [release guide](docs/RELEASING.md) explains which versions
work together and how to use tagged GHCR images once published.

## Protocol library

`crates/hub-protocol` provides the version 1 deterministic CBOR codec and
cryptographic primitives. It uses caller-owned buffers and builds without
`std` or an allocator. The default build has no external dependencies.

- `client-crypto` enables AES-256-GCM-SIV, X25519, HPKE Base, SHA-256,
  HMAC, HKDF, the roster chain verifier and `client`, the device side of the
  service routes. Callers open an entropy
  session only after establishing fresh entropy in the current network
  boot. Retry by sending the saved sealed bytes. The record profile allows
  up to 2^32 fresh seals per content key with 512-byte plaintext,
  including failed and staged seals.
- `host-verify` enables host P-256 point and prehash signature verification
  (`roster::P256::HOST`, `verify::HostPort`) and the host roster store. A
  firmware caller implements `ecdsa::P256Port` over its SDK and passes
  `roster::P256::of` it.
- Supply limits for each variable field through `wire::Bounds`. Field
  numbers count from zero after the purpose tag. Byte and text limits
  measure payload bytes. List limits count rows. The schemas bound nesting
  depth, and the decoder validates the entire object before lending its
  bytes to the caller. Durable state, signature authorization and replay
  checks belong to protocol state machines.

## Verification

Run the host suite with `--all-features` to include the wire and crypto tests.

Use the pinned Rust 1.93.1 toolchain with the `riscv32imc-unknown-none-elf`
standard library installed. Set `CARGO_HOME="$PWD/.cargo-home"` before acquiring
the locked dependencies. The default crate and all tests
can be built offline once the approved archives are local.

```sh
cargo test --locked --offline --all-features
cargo +1.93.1 build --locked --offline --release -p newt-hub-protocol \
  --features client-crypto --target riscv32imc-unknown-none-elf
```

The checked-in wire vectors use CPython 3.14.4, cbor2 6.3.0 and synthetic
P-256 public points from OpenSSL. Build the OpenSSL vector tool below and set `OPENSSL_VECTORS` to its path
when running `tools/wire_vectors.py` in that interpreter environment. Primitive known answers use
RFC 4231, RFC 5869, RFC 6979, RFC 7748, RFC 8452 and RFC 9180.

The optional Wycheproof test reads a local projection of the five
Apache-2.0 vector files from C2SP Wycheproof revision
`65ca494727a52944c204441c860b039e6786b99b`. Keep the original files
and their license in `.tools/hub-vectors/wycheproof`. The projector
checks their pinned Git blob hashes and selects the protocol suites and
stricter wire rules.

```sh
python3 tools/wycheproof_vectors.py .tools/hub-vectors/wycheproof \
  > .tools/hub-vectors/wycheproof.txt
WYCHEPROOF_VECTORS="$PWD/.tools/hub-vectors/wycheproof.txt" \
  cargo test --locked --offline --all-features --test crypto \
  wycheproof_protocol_profiles -- --ignored
```

For draft differential checks, build the local test executable against
OpenSSL 3.5.5. The test exercises fixed synthetic records and wraps.

```sh
cc -Wall -Wextra -Werror tools/openssl_vectors.c \
  -o .tools/hub-vectors/openssl-vectors $(pkg-config --cflags --libs libcrypto)
OPENSSL_VECTORS="$PWD/.tools/hub-vectors/openssl-vectors" \
  cargo test --locked --offline --all-features --test crypto \
  openssl_seals_and_opens_protocol_contexts -- --ignored
```

## Server

`crates/hub-server` builds `newt-hub`, a thin HTTPS adapter around the Hub
core in `hub-protocol`. It stores state in one PostgreSQL 17 database and
runs each request's transaction on one database thread behind a bounded
queue. TLS uses rustls with the aws-lc-rs provider, supporting hybrid post-quantum
`X25519MLKEM768` key exchange for PQ-capable TLS 1.3 clients (with
`X25519MLKEM768` prioritized in its provider) while remaining compatible with
classical TLS 1.3 and TLS 1.2 clients. The core keeps every
authentication, scope and transaction rule.

Make a synthetic CA and server certificate with the system `openssl` CLI.
`.dev-hub/` is ignored by Git; never commit keys or certificates. Point
`HUB_DATABASE_URL` at an empty PostgreSQL 17 database that the Hub's role
owns. The server reads it only from the environment.

```sh
tools/dev-tls.sh .dev-hub/tls hub.example.com
cargo build --locked --release -p newt-hub-server
export HUB_DATABASE_URL=postgres://hub:...@localhost/hub_dev
target/release/newt-hub --origin https://hub.example.com:8443 \
  --cert .dev-hub/tls/hub.example.com.pem --key .dev-hub/tls/hub.example.com.key
```

The default bind address is `127.0.0.1:8443`. Pass `--bind ADDRESS:PORT`
to listen on another interface. The origin names the endpoint that devices
dial and that proofs bind to, so it need not match the bind address.
Clients trust `.dev-hub/tls/ca.pem` for that host.

The first start initializes the empty database and binds it to the origin.
Later starts refuse a database for another origin and any database that
holds something other than the Hub's schema, without changing it.

For a device test against a running Hub, seed a new database before the
first start. The development-only `dev-seed` example installs a synthetic
collection and prints the origin, the roster head, the roster's genesis, the
collection keys and each reader's device ID, grant and keys. `--readers 2`
adds a second reader with a signed roster commit, which it prints as
`successor`, and prints that reader's fields with the suffix `2`; each reader
has its own grant, because a grant holds one live challenge. Every key
is a public test value and the output repeats, so never use it for a real
collection. It reads `HUB_DATABASE_URL`, refuses a database that already
holds a collection, and is not part of the `newt-hub` binary.

```sh
cargo run --locked -p newt-hub-server --example dev-seed -- \
  --origin https://hub.example.com:8443 --readers 2 > .dev-hub/device.txt
```

The server tests run `tools/dev-tls.sh` and so need the `openssl` CLI. They
also start private PostgreSQL 17 servers from the pinned binaries that
`tools/postgres.sh` exports, and fail without them.

## File-free enrollment

The server defaults to refusing file-free enrollment. Set
`HUB_ENROLLMENT_CAPACITY` to an unsigned collection count in the server process
environment and restart to enable it (`0` admits no new collections). Unset it
to disable it. The existing `pause-enrollment` control also pauses this endpoint;
closing enrollment leaves existing signed sync and reconciliation working.
The cap counts all retained collections, including fenced ones, so fencing
never silently frees enrollment space. Count, collection, grant and setup
membership are committed in one transaction. Setup files
from `add-a-newt` remain an explicit operator bypass of this enrollment policy.
Multiple processes with inconsistent capacities are unsupported: use the
existing one-instance-per-database deployment model.

The [integration contract](docs/PROTOCOL.md#file-free-first-reader-enrollment-default-off)
contains the proof, response and durability requirements. No setup file is
needed for a first reader using this endpoint. The existing setup-file path
remains available. The [second-reader rendezvous](docs/PROTOCOL.md#file-free-second-reader-pairing)
uses the same pairing relay and signed roster without a setup file.

Synthetic tests and their negative controls run entirely against temporary
PostgreSQL databases and loopback TLS:

```sh
CARGO_HOME="$PWD/.cargo-home" cargo test --locked --offline --all-features --test enrollment
python3 tools/test-enrollment-controls.py
```

## Contributing, security and license

See [CONTRIBUTING.md](CONTRIBUTING.md) for checks and pull request rules, and
[SECURITY.md](SECURITY.md) to report a vulnerability privately. Newt Hub is
under the [MIT License](LICENSE). Third-party components and their licenses
are listed in [docs/NOTICES.txt](docs/NOTICES.txt).
