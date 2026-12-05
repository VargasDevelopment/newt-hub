# Newt Hub protocol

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
cargo +1.93.1 build --locked --offline --release --features client-crypto \
  --target riscv32imc-unknown-none-elf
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
core in `hub-protocol`. It stores state in SQLite (WAL, `synchronous=FULL`)
and runs each request's transaction on one database thread behind a bounded
queue. TLS uses rustls with the ring provider. The core keeps every
authentication, scope and transaction rule.

Make a synthetic CA and server certificate with the system `openssl` CLI.
`.dev-hub/` is ignored by Git; never commit keys or certificates.

```sh
tools/dev-tls.sh .dev-hub/tls hub.example.com
cargo build --locked --release -p newt-hub-server
target/release/newt-hub --origin https://hub.example.com:8443 \
  --cert .dev-hub/tls/hub.example.com.pem --key .dev-hub/tls/hub.example.com.key \
  --db .dev-hub/hub.sqlite
```

The default bind address is `127.0.0.1:8443`. Pass `--bind ADDRESS:PORT`
to listen on another interface. The origin names the endpoint that devices
dial and that proofs bind to, so it need not match the bind address.
Clients trust `.dev-hub/tls/ca.pem` for that host.

The first start initializes an empty database file and binds it to the
origin. Later starts refuse a database for another origin and any file that
is not a Hub database, without changing it.

For a device test against a running Hub, seed a new database before the
first start. The development-only `dev-seed` example installs a synthetic
collection and prints the origin, the roster head, the roster's genesis, the
collection keys and each reader's device ID, grant and keys. `--readers 2`
adds a second reader with a signed roster commit, which it prints as
`successor`, and prints that reader's fields with the suffix `2`; each reader
has its own grant, because a grant holds one live challenge. Every key
is a public test value and the output repeats, so never use it for a real
collection. It refuses a database that already exists and is not part of the
`newt-hub` binary.

```sh
cargo run --locked -p newt-hub-server --example dev-seed -- \
  --origin https://hub.example.com:8443 --db .dev-hub/hub.sqlite \
  --readers 2 > .dev-hub/device.txt
```

The server tests run `tools/dev-tls.sh` and so need the `openssl` CLI.

The private managed profile has separate [founder deployment](docs/FOUNDER-DEPLOY.md)
and [operator instructions](docs/HUB-OPERATIONS.md).
