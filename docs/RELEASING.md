# Newt Hub releases

Newt Hub starts its own [SemVer 2.0.0](https://semver.org/spec/v2.0.0.html)
release series at `v0.1.0`. Newt firmware has its own product milestones and
release cadence. Use the compatibility notes for the Hub release and the
firmware it supports.

| Identity | What to check |
|---|---|
| Hub software | `newt-hub --version`, [`.cz.toml`](../.cz.toml), both crate manifests, the workspace crate entries in [`Cargo.lock`](../Cargo.lock), and `ARG HUB_VERSION` in the [Dockerfile](../Dockerfile). The image reports the same version in `org.opencontainers.image.version`. Git tags use `vX.Y.Z`. GHCR tags use the bare version `X.Y.Z`. |
| Wire and cryptography | Wire `v1` with crypto suites `1` (classical `X25519` + `AES-128-GCM`) and `2` (hybrid `X-Wing 0x647a` + `AES-256-GCM`) in [`hub-protocol`](../crates/hub-protocol). Suite 1 encoding, unpaginated `roster/read`, and cryptographic behavior remain 100% backward-compatible for Suite 1 firmware. Suite 2 collections (and collections upgraded via atomic `kind = 8` rotation) require Suite 2-capable firmware with paginated `roster/read` support; monotonic `min_suite` prevents Suite 1 downgrades once raised. A breaking wire change requires a coordinated protocol version and Hub major-version decision with firmware. |
| SQLite schema | The [server](../crates/hub-server) uses `PRAGMA user_version = 8` and migrates databases from versions `2` through `7` to `8`. The conditional offline rollback floor is schema `6`. |
| Deployment | Keep the same `HUB_ORIGIN` and persistent volume across upgrades. The origin binds the database and reader proofs to the endpoint. The volume holds the database and its durable state. |

## Upgrade and rollback

1. Take and verify an [encrypted backup](HUB-OPERATIONS.md#backups).
2. Read the target release's wire version, crypto suite, schema version and
   rollback floor. Confirm the readers support the target and plan the rollback
   before the new build migrates the database. Check the
   [operator controls](HUB-OPERATIONS.md#operator-controls) before upgrading
   a Hub that relies on `sync-only` to keep pairing paused.
3. Once tagged images are available, set `HUB_IMAGE` in your Compose
   `.env` to the versioned tag or pinned digest from the GitHub Release.
   With the [Compose setup](../README.md#run-with-docker-compose), run
   `docker compose pull hub`, then
   `docker compose up -d --no-build --pull never hub`. Reuse the existing
   volume and origin. Keep `HUB_IMAGE` set in `.env` and use
   `--no-build --pull never` when recreating the container.
4. Run `docker compose exec hub newt-hub --version` and check that it matches
   the release. Verify the intended operator mode and endpoint using the
   [health checks](HUB-OPERATIONS.md#health-checks-and-logs).

Roll back only to a build that supports the on-disk schema. For schema `8`
to `6`, follow the [offline rollback procedure](../deploy/ROLLBACK.md),
which checks whether the current data can be downgraded. If a downgrade is
unavailable, fix forward. Use a compatible encrypted backup for supervised
[restore](HUB-OPERATIONS.md#restore) for inspection or rehearsal. This release
cannot reopen a restored live snapshot. If you cannot fix forward, the
restore guide explains how to return to service with a fresh database and
new enrollments.

## Prepare and publish a release

1. Open a preparation PR titled `chore(release): X.Y.Z`. Update the version
   in `.cz.toml`, both `crates/*/Cargo.toml` manifests, the workspace crate
   versions in `Cargo.lock`, and `ARG HUB_VERSION` in the Dockerfile. Write
   the release notes and changelog entry. Run `python3 tools/check.py` and
   land the reviewed PR through the normal gates.
2. Get explicit owner approval to push `vX.Y.Z` and publish its GHCR image.
   Tag the reviewed release commit on `main` and push only that tag. Keep
   the Git tag fixed after publication. A managed production branch
   deployment and a change to enrollment policy (`HUB_ENROLLMENT_CAPACITY`)
   each require independent owner approval.
3. Wait for the [Release Image workflow](../.github/workflows/release-image.yml)
   to finish. It validates the release tag and version fields, checks the
   tagged commit is in `origin/main` history, and extracts compatibility
   metadata. The helper accepts `vX.Y.Z` and numbered `alpha`, `beta` and
   `rc` prerelease tags.
   - `verify` runs `tools/test_release_image.py` and
     `python3 tools/check.py --suite container`. It builds the exact tagged
     image once, checks the binary version and OCI version, revision and
     source labels, runs `tools/test-backup.sh` in the image, and exports the
     tested image as an artifact.
   - `controls` runs the full mutation suite.
   - `publish` is the sole job with `packages: write`. It verifies the
     artifact SHA-256 and loaded image identity, then checks that the GHCR tag
     is absent. It pushes one tag to `ghcr.io/vargasdevelopment/newt-hub`
     using the software version, including the prerelease suffix when
     present. There is no `latest` alias. It verifies the pushed
     image's `RepoDigests` against the registry manifest digest and records
     the result in the workflow summary.
4. Confirm the image digest is pullable by the intended audience, then
   publish the GitHub Release. Use the workflow summary and include all
   of these fields.

   | Field | Value to record |
   |---|---|
   | Source commit | Full Git SHA |
   | Container | Immutable version tag and registry `sha256:…` manifest digest |
   | Dependencies | SHA-256 of the release's `Cargo.lock` |
   | Reader compatibility | Wire protocol and crypto suite versions, supported firmware, and any upgrade notes |
   | Data compatibility | SQLite schema version, migration range, rollback floor, and any rollback or restore limits |

## Dependency and security policy

Keep dependencies pinned and build with `--locked`.
[`deny.toml`](../deny.toml) defines the policy for advisories, yanks, licenses,
and sources. The [dependency audit](../.github/workflows/dependency-audit.yml)
checks the locked graph on dependency changes, release tags, and a weekly
schedule. It reports findings without upgrading packages. Handle advisories
and yanked crates in deliberate, owner-approved dependency PRs with their
own verification.
