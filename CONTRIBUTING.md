# Contributing to Newt Hub

Thanks for your interest in Newt Hub, the encrypted reading-position sync
server for [Newt](https://github.com/VargasDevelopment/newt).

The Hub is developed mostly by its owner. Small, focused fixes, tests and
documentation corrections are welcome. For anything larger, such as a
protocol or wire change, a new endpoint, a schema change, a new dependency or
a change to deployment, open an issue first and wait for agreement before
writing code. The protocol is shared with Newt firmware, so changes there are
hard to undo.

## Before you open a pull request

Start with [AGENTS.md](AGENTS.md): it maps the code and lists the rules that
keep the Hub correct.

The gate is `tools/check.py`. It uses the toolchain pinned in
`rust-toolchain.toml`, runs on Linux x86_64, and builds offline, so run
`cargo fetch --locked` once first. The `tests` and `controls` suites also
need the pinned PostgreSQL 17 binaries: run `tools/postgres.sh` (needs
Docker) once, or point `NEWT_HUB_PG_BIN` at a PostgreSQL 17 `bin`
directory. CI runs the full gate on every pull request, so run focused
checks locally:

| What you changed | Run |
|---|---|
| Most code | `python3 tools/check.py --suite quick` (formatting, lints, the rust-health ratchet, the protocol feature matrix, the embedded build and the production feature guard), plus the tests you touched |
| All tests | `python3 tools/check.py --suite tests` |
| A safeguard with a mutation control | `python3 tools/check.py --suite controls` |
| `Dockerfile`, `compose.yaml` or `deploy/` | `python3 tools/check.py --suite container` (needs Docker) |
| Only Markdown | nothing; CI checks the rest |

`python3 tools/check.py` with no options runs every suite. Hub CI also runs
`python3 tools/test_release_image.py` on its GitHub runner. See the
[release guide](docs/RELEASING.md) for versioning and release preparation.

## Rules

- **One change per pull request**, with its tests.
- **Conventional Commit titles**, such as `fix(server): refuse a stale challenge`.
  Pull requests are squash-merged, and the title becomes the commit subject.
- **Safeguard tests need a negative control.** A test of a security bound,
  authorization, replay protection, durability, restore safety or enrollment
  gating must come with a control: a deliberate break of the safeguard that
  makes the test fail. `tools/setup-controls.py` and
  `tools/test-enrollment-controls.py` hold the existing controls.
- **Synthetic fixtures only.** Use generated keys, vectors and certificates
  (`tools/dev-tls.sh`), `example.com` hostnames and documentation IP ranges.
  Never commit real keys, certificates, setup files, databases, backups,
  books or reading data.
- **No unreviewed dependencies.** Dependencies are pinned exactly and built
  with `--locked`. Adding or upgrading one needs prior agreement in an issue.
  When `Cargo.lock` changes, update [docs/NOTICES.txt](docs/NOTICES.txt) and
  the `external_packages` list in `tools/rust-health-baseline.json`.
- **Working notes stay out of the repository.** Logs, measurements, review
  rounds and plans go in the pull request or its issue. Docs describe the
  current system.
- **Never include secrets** in a pull request, issue or log: no credentials,
  private hostnames or personal paths.

AI coding tools are welcome. Whatever wrote the code, you are responsible for
understanding it, verifying it and answering review.

Report security problems privately as described in [SECURITY.md](SECURITY.md).

## Review

Submitting a pull request doesn't guarantee a review or a merge. A change can
be declined for scope, timing or maintenance cost even when it is correct. The
owner has final say over architecture, merges and releases.

## License

Newt Hub is licensed under the [MIT License](LICENSE). By contributing, you
agree that your contribution is licensed under the same terms.
