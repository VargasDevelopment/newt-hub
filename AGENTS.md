# Newt Hub: notes for coding agents

Newt Hub syncs end-to-end encrypted reading positions between Newt readers.
The server never sees a reading position in the clear. These rules protect
readers' keys and data and the firmware that shares this protocol. Follow
them even when a change looks too small to need them.

## Start here

- Map:
  - `crates/hub-protocol`: the protocol core, shared with Newt firmware. It is
    `no_std`, builds without an allocator for `riscv32imc-unknown-none-elf`,
    and has no dependencies by default. `wire` and `cbor` hold the frozen v1
    encoding; `client`, `device`, `roster`, `record`, `crypto` and `ecdsa`
    the reader side (feature `client-crypto`). `hub` is the server's state
    machine with every authentication, scope and transaction rule; it builds
    only on the host (`client-crypto` plus `host-verify`).
  - `crates/hub-server`: the `newt-hub` binary, a thin HTTPS adapter around
    `hub` (axum, hyper and rustls with aws-lc-rs), SQLite storage and its
    migrations, the operator control fence and the setup CLI. Examples:
    `dev-seed` and `synthetic-probe`. `pg` is the PostgreSQL 17 storage
    adapter and its migrations.
  - `deploy/`, `Dockerfile`, `compose.yaml`, `.railway/railway.ts`: the
    container image, its entrypoint and backups, the tunnel connector, the
    Compose setup and the official deployment's configuration.
  - `tools/check.py`: the gate. `tools/rust_health.py` with
    `tools/rust-health-baseline.json`: the code-health ratchet (unsafe,
    panics, lint suppressions, crate edges, allocation in the core and the
    pinned dependency set). `tools/*controls.py`: mutation controls.
    `tools/wire_vectors.py`, `tools/wycheproof_vectors.py`,
    `tools/openssl_vectors.c`: test vector generators.
  - `docs/PROTOCOL.md`: the normative protocol. `docs/ACCEPTANCE-TESTS.md`:
    its verification. `docs/HUB-OPERATIONS.md`: running a Hub.
    The [release guide](docs/RELEASING.md) covers compatibility and releases.
- Toolchain: Rust 1.93.1 with rustfmt, clippy and the embedded target, pinned
  in `rust-toolchain.toml`. Dependencies are exact pins; build with `--locked`.
- Larger changes: open an issue first. A protocol, wire, schema, endpoint,
  dependency or deployment change needs the owner's agreement before any code.

## Check your work

CI runs the full gate on every pull request. The gate builds offline, so
run `cargo fetch --locked` once first. The `tests` and `controls` suites
also need the pinned PostgreSQL 17 binaries: run `tools/postgres.sh` (needs
Docker) once. Locally, run focused checks:

| What you changed | Run |
|---|---|
| Most code | `python3 tools/check.py --suite quick`, plus the tests you touched |
| All tests | `python3 tools/check.py --suite tests` |
| A guarded safeguard | `python3 tools/check.py --suite controls` |
| `Dockerfile`, `compose.yaml` or `deploy/` | `python3 tools/check.py --suite container` |
| Only Markdown | nothing more |

`python3 tools/check.py` (suite `all`) runs everything.

Tests of security bounds, authorization, replay protection, durability,
restore safety and enrollment gating need a negative control: a deliberate
break of the safeguard that makes the test fail. Add it to the existing
control harnesses where one fits. Other tests don't need one.

## Rules that keep the Hub correct

1. **Protocol rules live in `hub-protocol`.** The server adapts HTTP and
   SQLite to the core and adds no authentication, scope or transaction rules
   of its own.
2. **The core stays embedded-safe.** No `std` or allocator in the default and
   `client-crypto` builds; `--suite quick` builds them for the embedded
   target.
3. **The wire is frozen.** v1 bytes, bounds and vectors don't change. A new
   form needs a spec change in `docs/PROTOCOL.md`, independent vectors and the
   owner's agreement.
4. **Fail closed.** A missing or invalid control mode means `closed`. A
   database for another origin is refused unchanged. A restored snapshot
   stays latched closed.
5. **Logs stay private.** Only the allow-listed fields reach the logs. Never
   log client IPs, raw device IDs, keys, request bodies or reading data.
6. **Schema changes migrate forward and are tested from the previous
   schema.** An older build must refuse a newer database without changing it.
7. **Production features stay minimal.** The server may enable only the
   protocol features `default`, `client-crypto` and `host-verify`; the gate
   checks this.

## Fixtures and data

Use synthetic keys, generated vectors and `tools/dev-tls.sh` certificates,
with `example.com` hostnames and documentation IP ranges. Never commit real
keys, certificates, setup files, databases, backups, books or reading data.
Third-party test vectors stay outside the repository; only their projectors
are committed.

## Working notes stay out of the repo

Working notes, logs, measurements, review rounds and plans never go in the
repository. Put them in the pull request or its issue. Docs describe the
current system only: when the system changes, change the doc.

## Pull requests

- One change per pull request, with its tests.
- Titles are [Conventional Commits](https://www.conventionalcommits.org/)
  (`fix(server): refuse a stale challenge`). Pull requests are squash-merged
  and the title becomes the commit subject.
- The body says what changed, why, the checks you ran, and `Closes #N`.
- Comments explain why, briefly. Keep them true when the code changes.
- Never add or upgrade a dependency without agreement. When `Cargo.lock`
  changes, update `docs/NOTICES.txt` and the baseline's `external_packages`.
- Never push to `production`, deploy, publish a release or image, or change
  hosting, DNS, storage or credentials without the owner's explicit approval
  for that action.
