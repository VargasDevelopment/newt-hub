#!/usr/bin/env python3
"""Unit tests and negative controls for tools/release_image.py and release-image.yml."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

# Keep tests read-only: no __pycache__ beside tools/.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_image  # noqa: E402

WORKFLOW_PATH = release_image.ROOT / ".github/workflows/release-image.yml"
SHA40_USES_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
SHA256_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
DUMMY_SHA = "a" * 40
DUMMY_DIGEST = "sha256:" + ("b" * 64)

FIXTURE_WIRE_SCHEMA = """\
const ONE: Field = Uint(1, 1);
impl Form {
    pub(super) fn fields(self) -> &'static [Field] {
        match self {
            Genesis => &[ONE, ONE, Device],
            Core => &[ONE, ONE, HASH],
            PairStart => &[ONE, ONE, HASH],
            RecordHeader => &[ONE, ONE, HASH],
            CutoverIntent => &[ONE, ONE, HASH],
            ServiceProof => &[ONE, ONE, HASH],
            Receipt => &[ONE, ONE, HASH],
            LocalSealingInfo => &[ONE, ONE, SEALING_PURPOSE],
            LocalSealingHeader => &[ONE, ONE, HASH],
            ContentDerivationInfo | IdDerivationInfo => &[ONE, ONE],
        }
    }
}
"""

FIXTURE_PG_SCHEMA = """\
const MIGRATIONS: &[&str] = &[
    include_str!("migrations/0001_baseline.sql"),
    // A comment between entries is not a migration.
    include_str!("migrations/0002_next.sql"),
];
pub const LATEST: i64 = MIGRATIONS.len() as i64;
"""
FIXTURE_DOCKERFILE = (
    "FROM rust:1.93.1-bookworm@sha256:" + ("1" * 64) + " AS build\n"
    "FROM build AS verify\n"
    "FROM debian:bookworm-slim@sha256:" + ("2" * 64) + "\n"
    "ARG HUB_VERSION={version}\n"
    "ARG HUB_REVISION=unknown\n"
)


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ("git", *args),
        cwd=repo,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
    )
    return result.stdout.strip()


def _create_fixture_repo(directory: Path, version: str = "0.2.0") -> Path:
    """Create a self-contained git repo independent of future live-repo schema bumps."""
    repo = directory / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Release Test")
    _git(repo, "config", "user.email", "release-test@example.com")

    files = {
        ".cz.toml": (
            "[tool.commitizen]\n"
            f'version = "{version}"\n'
            'tag_format = "v$version"\n'
        ),
        "crates/hub-protocol/Cargo.toml": f'[package]\nname = "p"\nversion = "{version}"\n',
        "crates/hub-server/Cargo.toml": f'[package]\nname = "s"\nversion = "{version}"\n',
        "crates/hub-protocol/src/wire/schema.rs": FIXTURE_WIRE_SCHEMA,
        "crates/hub-server/src/pg/schema.rs": FIXTURE_PG_SCHEMA,
        "crates/hub-server/src/pg/migrations/0001_baseline.sql": "CREATE TABLE hub ();\n",
        "crates/hub-server/src/pg/migrations/0002_next.sql": "CREATE TABLE next ();\n",
        "Cargo.lock": 'version = 4\n[[package]]\nname = "fixture"\n',
        "Dockerfile": FIXTURE_DOCKERFILE.format(version=version),
    }
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", f"chore: prepare v{version}")
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    return repo


class TagParsingTests(unittest.TestCase):
    def test_accepts_strict_semver2_tags(self) -> None:
        for tag, expected in (
            ("v0.0.0", "0.0.0"),
            ("v0.1.0", "0.1.0"),
            ("v1.2.3", "1.2.3"),
            ("v10.20.30", "10.20.30"),
            ("v1.2.3-alpha.0", "1.2.3-alpha.0"),
            ("v1.2.3-beta.1", "1.2.3-beta.1"),
            ("v1.2.3-rc.12", "1.2.3-rc.12"),
        ):
            with self.subTest(tag=tag):
                self.assertEqual(release_image.parse_release_tag(tag), expected)

    def test_rejects_floating_latest_and_malformed_tags(self) -> None:
        for tag in (
            "",
            "latest",
            "vlatest",
            "1.2.3",
            "v1",
            "v1.2",
            "v1.2.3.4",
            "v01.2.3",
            "v1.02.3",
            "v1.2.03",
            "v1.2.3-rc.01",
            "v1.2.3-dev.1",
            "v1.2.3+build.1",
            "v1.2.3\n",
            "release-1.2.3",
        ):
            with self.subTest(tag=tag):
                with self.assertRaises(release_image.ReleaseError):
                    release_image.parse_release_tag(tag)

    def test_validate_image_ref_rejects_latest_and_foreign_repo(self) -> None:
        self.assertEqual(
            release_image.validate_image_ref("ghcr.io/vargasdevelopment/newt-hub:0.2.0"),
            ("ghcr.io/vargasdevelopment/newt-hub", "0.2.0"),
        )
        for bad in (
            "ghcr.io/vargasdevelopment/newt-hub:latest",
            "ghcr.io/vargasdevelopment/newt-hub:v0.2.0",
            "ghcr.io/vargasdevelopment/newt-hub:0.2",
            "ghcr.io/other/newt-hub:0.2.0",
            "ghcr.io/vargasdevelopment/newt-hub:0.2.0@" + DUMMY_DIGEST,
        ):
            with self.subTest(image=bad):
                with self.assertRaises(release_image.ReleaseError):
                    release_image.validate_image_ref(bad)


class CompatibilityAndPinTests(unittest.TestCase):
    def test_live_repository_satisfies_structural_manifest_invariants(self) -> None:
        # Assert invariants rather than today's exact schema number so future
        # schema migrations (e.g., v9) do not break tag release self-tests.
        repo_version = release_image.check.check_version_consistency(release_image.ROOT)
        manifest = release_image.build_manifest(
            release_image.ROOT,
            tag=f"v{repo_version}",
            commit=DUMMY_SHA,
        )
        self.assertEqual(manifest.version, repo_version)
        self.assertGreaterEqual(manifest.wire_version, 1)
        self.assertGreaterEqual(manifest.wire_suite, 1)
        self.assertGreaterEqual(manifest.schema_version, 1)
        expected_lock = hashlib.sha256((release_image.ROOT / "Cargo.lock").read_bytes()).hexdigest()
        self.assertEqual(manifest.cargo_lock_sha256, expected_lock)
        self.assertGreaterEqual(len(manifest.base_images), 1)
        for image in manifest.base_images:
            self.assertRegex(image, SHA256_PIN_RE)

        roundtrip = release_image.ReleaseManifest.from_json(manifest.to_json())
        self.assertEqual(roundtrip, manifest)

    def test_dockerfile_negative_controls_reject_unpinned_or_latest_base(self) -> None:
        pinned = (
            "ARG HUB_IMAGE_STAGE=runtime\n"
            "FROM --platform=$BUILDPLATFORM \\\n"
            "  # comment inside continuation\n"
            "  rust:1.93.1-bookworm@sha256:" + ("1" * 64) + " AS build\n"
            "FROM build AS verify\n"
            "FROM debian:bookworm-slim@sha256:" + ("2" * 64) + " AS runtime\n"
            "FROM ${HUB_IMAGE_STAGE}\n"
        )
        self.assertEqual(len(release_image.extract_base_images(pinned)), 2)

        for label, bad_dockerfile in (
            ("missing digest", "FROM rust:1.93.1-bookworm AS build\nFROM debian:bookworm-slim\n"),
            ("truncated digest", "FROM debian:bookworm-slim@sha256:deadbeef\n"),
            ("latest tag with digest", "FROM debian:latest@sha256:" + ("1" * 64) + "\n"),
            ("variable image", "ARG BASE=debian:bookworm-slim\nFROM ${BASE}\n"),
            ("stage selector pointing outside the file", pinned.replace("STAGE=runtime", "STAGE=debian")),
            (
                "duplicate global stage selector",
                pinned.replace("ARG HUB_IMAGE_STAGE=runtime\n",
                               "ARG HUB_IMAGE_STAGE=runtime\narg HUB_IMAGE_STAGE=debian:latest\n"),
            ),
            ("no external base", "FROM scratch\n"),
            (
                "unpinned COPY --from",
                "FROM debian:bookworm-slim@sha256:" + ("2" * 64) + "\nCOPY --from=alpine:3.22 /bin/sh /tmp/sh\n",
            ),
            (
                "unpinned RUN --mount from",
                "FROM debian:bookworm-slim@sha256:"
                + ("2" * 64)
                + "\nRUN --mount=type=bind,from=alpine:3.22,source=/bin,target=/mnt true\n",
            ),
            (
                "unpinned BuildKit # syntax= directive",
                "# syntax=docker/dockerfile:1\nFROM debian:bookworm-slim@sha256:" + ("2" * 64) + "\n",
            ),
        ):
            with self.subTest(case=label):
                with self.assertRaises(release_image.ReleaseError):
                    release_image.extract_base_images(bad_dockerfile)


class AncestryAndVersionNegativeControls(unittest.TestCase):
    def test_valid_tag_on_main_ancestor_passes_and_extracts_exact_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_fixture_repo(Path(tmp), version="0.2.0")
            _git(repo, "tag", "-a", "v0.2.0", "-m", "Release v0.2.0")
            head_sha = _git(repo, "rev-parse", "HEAD")

            # Add a newer commit on origin/main to confirm ancestor (not just tip) passes.
            (repo / "README.txt").write_text("newer commit on main\n", encoding="utf-8")
            _git(repo, "add", "README.txt")
            _git(repo, "commit", "-m", "docs: post-tag commit")
            _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
            _git(repo, "checkout", "--quiet", "v0.2.0")

            resolved = release_image.verify_tag_ancestry(repo, tag="v0.2.0")
            self.assertEqual(resolved, head_sha)
            manifest = release_image.build_manifest(repo, tag="v0.2.0", commit=resolved)
            self.assertEqual((manifest.wire_version, manifest.wire_suite), (1, 1))
            self.assertEqual(manifest.schema_version, 2)
            self.assertEqual(len(manifest.base_images), 2)

            summary = manifest.format_summary(DUMMY_DIGEST)
            self.assertIn(f"`ghcr.io/vargasdevelopment/newt-hub:0.2.0@{DUMMY_DIGEST}`", summary)
            self.assertIn("`v1` / suite `1`", summary)
            self.assertIn("**PostgreSQL schema:** `v2`", summary)
            self.assertIn(manifest.cargo_lock_sha256, summary)

    def test_rejects_tag_not_on_origin_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_fixture_repo(Path(tmp), version="0.2.0")
            _git(repo, "checkout", "-b", "unmerged-feature")
            (repo / "unmerged.txt").write_text("not on main\n", encoding="utf-8")
            _git(repo, "add", "unmerged.txt")
            _git(repo, "commit", "-m", "feat: unmerged work")
            _git(repo, "tag", "v0.2.0")

            with self.assertRaisesRegex(release_image.ReleaseError, "not an ancestor of refs/remotes/origin/main"):
                release_image.verify_tag_ancestry(repo, tag="v0.2.0")

            # A decoy tag named `origin/main` (refs/tags/origin/main) must NOT bypass ancestry.
            _git(repo, "tag", "origin/main", "HEAD")
            with self.assertRaisesRegex(release_image.ReleaseError, "not an ancestor of refs/remotes/origin/main"):
                release_image.verify_tag_ancestry(repo, tag="v0.2.0")

            # Unqualified short refs must be rejected so tag shadowing cannot recur.
            with self.assertRaisesRegex(release_image.ReleaseError, "fully qualified git ref"):
                release_image.verify_tag_ancestry(repo, tag="v0.2.0", base_ref="origin/main")

    def test_rejects_head_mismatch_and_moved_tag_against_expected_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_fixture_repo(Path(tmp), version="0.2.0")
            first_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "tag", "-a", "v0.2.0", "-m", "Release v0.2.0")

            # Advance HEAD on main past the tag so HEAD != tag.
            (repo / "README.txt").write_text("second commit\n", encoding="utf-8")
            _git(repo, "add", "README.txt")
            _git(repo, "commit", "-m", "docs: second commit")
            second_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")

            with self.assertRaisesRegex(release_image.ReleaseError, "does not match tag"):
                release_image.verify_tag_ancestry(repo, tag="v0.2.0")

            # Re-tag v0.2.0 at second_sha while the expected commit was first_sha.
            _git(repo, "tag", "-f", "v0.2.0", second_sha)
            with self.assertRaisesRegex(release_image.ReleaseError, "does not match expected commit"):
                release_image.verify_tag_ancestry(repo, tag="v0.2.0", expected_sha=first_sha)

            # Matching expected_sha succeeds.
            self.assertEqual(
                release_image.verify_tag_ancestry(repo, tag="v0.2.0", expected_sha=second_sha),
                second_sha,
            )

    def test_rejects_inconsistent_migrations_and_wire_shadowing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_fixture_repo(Path(tmp), version="0.2.0")
            head_sha = _git(repo, "rev-parse", "HEAD")

            # The schema version must match the binary's: no reordered, extra,
            # unlisted or uncounted migration.
            schema_path = repo / "crates/hub-server/src/pg/schema.rs"
            original_schema = schema_path.read_text(encoding="utf-8")
            unlisted = schema_path.parent / "migrations/0003_unlisted.sql"
            edits = {
                "reordered": original_schema.replace("0001_baseline", "0003_swap")
                .replace("0002_next", "0001_baseline")
                .replace("0003_swap", "0002_next"),
                "extra": original_schema.replace("];", '    "CREATE TABLE extra ();",\n];'),
                "latest": original_schema.replace("MIGRATIONS.len() as i64", "1"),
            }
            for label, error in (
                ("reordered", "migration 1 is"),
                ("unlisted", "disagree"),
                ("extra", "list only"),
                ("latest", "LATEST must be"),
            ):
                with self.subTest(case=label):
                    if label in edits:
                        schema_path.write_text(edits[label], encoding="utf-8")
                    else:
                        unlisted.write_text("CREATE TABLE unlisted ();\n", encoding="utf-8")
                    try:
                        with self.assertRaisesRegex(release_image.ReleaseError, error):
                            release_image.build_manifest(repo, tag="v0.2.0", commit=head_sha)
                    finally:
                        schema_path.write_text(original_schema, encoding="utf-8")
                        unlisted.unlink(missing_ok=True)

            # A suffixed form like SealedReceipt must not match Receipt.
            wire_path = repo / "crates/hub-protocol/src/wire/schema.rs"
            original_wire = wire_path.read_text(encoding="utf-8")
            try:
                wire_path.write_text(
                    "const TWO: Field = Uint(2, 2);\n"
                    + original_wire.replace("Receipt => &[ONE, ONE, HASH],", "SealedReceipt => &[TWO, TWO, HASH],"),
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(release_image.ReleaseError, "wire form 'Receipt' not found"):
                    release_image.build_manifest(repo, tag="v0.2.0", commit=head_sha)
            finally:
                wire_path.write_text(original_wire, encoding="utf-8")

    def test_env_ref_and_repository_guards(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "v0.2.0", "GITHUB_REF": "refs/heads/v0.2.0"},
            clear=True,
        ):
            with self.assertRaisesRegex(release_image.ReleaseError, "expected a tag ref"):
                release_image._resolve_tag_from_env(None)

        with mock.patch.dict(
            os.environ,
            {"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": "v0.2.0", "GITHUB_REF": "refs/tags/v0.2.1"},
            clear=True,
        ):
            with self.assertRaisesRegex(release_image.ReleaseError, "does not match refs/tags/v0.2.0"):
                release_image._resolve_tag_from_env(None)

        with mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "other/fork"}, clear=True):
            args = argparse.Namespace(
                tag="v0.0.0",
                require_repository="VargasDevelopment/newt-hub",
                github_env=None,
                manifest_out=None,
            )
            with self.assertRaisesRegex(release_image.ReleaseError, "refusing publish from repository"):
                release_image.cmd_verify(args)

    def test_rejects_version_mismatch_across_every_source_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_fixture_repo(Path(tmp), version="0.2.0")
            head_sha = _git(repo, "rev-parse", "HEAD")

            with self.assertRaisesRegex(release_image.ReleaseError, "does not match repository version"):
                release_image.build_manifest(repo, tag="v0.2.1", commit=head_sha)

            mutations = (
                (".cz.toml", 'version = "0.2.0"', 'version = "0.2.9"'),
                ("crates/hub-protocol/Cargo.toml", 'version = "0.2.0"', 'version = "0.2.9"'),
                ("crates/hub-server/Cargo.toml", 'version = "0.2.0"', 'version = "0.2.9"'),
                ("Dockerfile", "ARG HUB_VERSION=0.2.0", "ARG HUB_VERSION=0.2.9"),
            )
            for rel, before, after in mutations:
                with self.subTest(source=rel):
                    path = repo / rel
                    original = path.read_text(encoding="utf-8")
                    try:
                        path.write_text(original.replace(before, after, 1), encoding="utf-8")
                        with self.assertRaisesRegex(release_image.ReleaseError, "version mismatch"):
                            release_image.build_manifest(repo, tag="v0.2.0", commit=head_sha)
                    finally:
                        path.write_text(original, encoding="utf-8")


class ImmutabilityAndImageMetadataTests(unittest.TestCase):
    def test_manifest_inspect_classification_fails_closed(self) -> None:
        ref = "ghcr.io/vargasdevelopment/newt-hub:0.2.0"
        with self.assertRaisesRegex(release_image.ReleaseError, "refusing to overwrite"):
            release_image.classify_manifest_inspect(0, '{"schemaVersion": 2}', ref)

        for msg in (
            f"no such manifest: {ref}",
            "manifest unknown: manifest unknown",
            "name unknown: repository name not known to registry",
        ):
            with self.subTest(msg=msg):
                release_image.classify_manifest_inspect(1, msg, ref)

        # Auth, credential-helper, network, and generic "not found" errors MUST fail closed.
        for msg in (
            'error getting credentials - err: exec: "docker-credential-pass": executable file not found in $PATH',
            "docker: command not found",
            "denied: permission_denied: The token provided does not match expected scopes.",
            "unauthorized: authentication required",
            "dial tcp: i/o timeout",
            "503 Service Unavailable",
            "",
        ):
            with self.subTest(error=msg):
                with self.assertRaisesRegex(release_image.ReleaseError, "failed closed"):
                    release_image.classify_manifest_inspect(1, msg, ref)

    def test_verify_image_metadata_and_registry_digest(self) -> None:
        labels = {
            "org.opencontainers.image.version": "0.2.0",
            "org.opencontainers.image.revision": DUMMY_SHA,
            "org.opencontainers.image.source": release_image.SOURCE_URL,
        }
        release_image.verify_image_metadata(
            labels, "newt-hub 0.2.0\n", version="0.2.0", revision=DUMMY_SHA
        )

        with self.assertRaisesRegex(release_image.ReleaseError, "newt-hub --version"):
            release_image.verify_image_metadata(
                labels, "newt-hub 0.0.0\n", version="0.2.0", revision=DUMMY_SHA
            )
        for key in list(labels):
            with self.subTest(bad_label=key):
                bad = dict(labels)
                bad[key] = "wrong"
                with self.assertRaisesRegex(release_image.ReleaseError, key):
                    release_image.verify_image_metadata(
                        bad, "newt-hub 0.2.0\n", version="0.2.0", revision=DUMMY_SHA
                    )

        self.assertEqual(release_image.parse_registry_digest(DUMMY_DIGEST + "\n"), DUMMY_DIGEST)
        for bad_digest in ("", "sha256:deadbeef", "ghcr.io/vargasdevelopment/newt-hub@" + DUMMY_DIGEST):
            with self.subTest(digest=bad_digest):
                with self.assertRaises(release_image.ReleaseError):
                    release_image.parse_registry_digest(bad_digest)

        repo_digest = f"{release_image.IMAGE_REPO}@{DUMMY_DIGEST}"
        other_digest = "sha256:" + ("c" * 64)
        self.assertEqual(release_image.verify_pushed_digest([repo_digest], DUMMY_DIGEST + "\n"), DUMMY_DIGEST)
        with self.assertRaisesRegex(release_image.ReleaseError, "does not match pushed RepoDigests"):
            release_image.verify_pushed_digest([repo_digest], other_digest)
        with self.assertRaisesRegex(release_image.ReleaseError, "no pushed digest"):
            release_image.verify_pushed_digest([], DUMMY_DIGEST)
        with self.assertRaisesRegex(release_image.ReleaseError, "no pushed digest"):
            release_image.verify_pushed_digest([f"ghcr.io/other/repo@{DUMMY_DIGEST}"], DUMMY_DIGEST)

    def test_cmd_load_image_rejects_corrupt_tar_before_calling_docker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tar_path = Path(tmp) / "release-image.tar"
            tar_path.write_bytes(b"tampered artifact bytes")
            args = argparse.Namespace(
                tar=str(tar_path),
                expected_tar_sha256="0" * 64,
                expected_image_id=DUMMY_DIGEST,
                image=f"{release_image.IMAGE_REPO}:0.2.0",
                version="0.2.0",
                revision=DUMMY_SHA,
            )
            with mock.patch.object(release_image, "_docker") as mock_docker:
                with self.assertRaisesRegex(release_image.ReleaseError, "tarball SHA-256 mismatch"):
                    release_image.cmd_load_image(args)
                mock_docker.assert_not_called()

    def test_cmd_summary_rejects_digest_mismatch_between_local_and_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_fixture_repo(Path(tmp), version="0.2.0")
            head_sha = _git(repo, "rev-parse", "HEAD")
            manifest = release_image.build_manifest(repo, tag="v0.2.0", commit=head_sha)
            manifest_path = Path(tmp) / "manifest.json"
            summary_path = Path(tmp) / "summary.md"
            manifest_path.write_text(manifest.to_json(), encoding="utf-8")

            other_digest = "sha256:" + ("c" * 64)
            args = argparse.Namespace(
                manifest=str(manifest_path),
                image=manifest.image_ref,
                summary_file=str(summary_path),
            )
            responses = [
                subprocess.CompletedProcess(("docker",), 0, stdout=f'["{release_image.IMAGE_REPO}@{DUMMY_DIGEST}"]\n'),
                subprocess.CompletedProcess(("docker",), 0, stdout=other_digest + "\n"),
            ]
            with mock.patch.object(release_image, "_docker", side_effect=responses):
                with self.assertRaisesRegex(release_image.ReleaseError, "does not match pushed RepoDigests"):
                    release_image.cmd_summary(args)
            self.assertFalse(summary_path.exists())


class WorkflowAstTests(unittest.TestCase):
    def setUp(self) -> None:
        self.raw = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.workflow = yaml.safe_load(self.raw)
        self.assertIsInstance(self.workflow, dict)

    def test_trigger_is_tag_only_semver(self) -> None:
        on_block = self.workflow.get("on", self.workflow.get(True))
        self.assertIsInstance(on_block, dict)
        self.assertEqual(set(on_block.keys()), {"push"})
        push_block = on_block["push"]
        self.assertEqual(set(push_block.keys()), {"tags"})
        self.assertEqual(push_block["tags"], ["v[0-9]+.[0-9]+.[0-9]+*"])

    def test_permissions_are_minimal_and_packages_write_only_on_publish(self) -> None:
        self.assertEqual(self.workflow.get("permissions"), {"contents": "read"})
        jobs = self.workflow["jobs"]
        self.assertIn("publish", jobs)
        for job_name, job in jobs.items():
            perms = job.get("permissions")
            if job_name == "publish":
                self.assertEqual(perms, {"contents": "read", "packages": "write"})
                needs = job.get("needs")
                needed = {needs} if isinstance(needs, str) else set(needs or [])
                self.assertTrue({"verify", "controls"}.issubset(needed))
            else:
                if perms is not None:
                    self.assertNotIn("packages", perms, f"job {job_name} must not grant packages permission")
                    self.assertEqual(perms, {"contents": "read"})

    def test_all_actions_pinned_to_40_hex_sha_and_no_expression_in_run(self) -> None:
        jobs = self.workflow["jobs"]
        uses_count = 0
        for job_name, job in jobs.items():
            for idx, step in enumerate(job.get("steps", [])):
                uses = step.get("uses")
                if uses is not None:
                    uses_count += 1
                    self.assertRegex(
                        uses,
                        SHA40_USES_RE,
                        f"{job_name}.steps[{idx}] uses unpinned action {uses!r}",
                    )
                    if uses.startswith("actions/checkout@"):
                        self.assertEqual(
                            step.get("with", {}).get("persist-credentials"),
                            False,
                            f"{job_name}.steps[{idx}] checkout must set persist-credentials: false",
                        )
                        self.assertEqual(
                            step.get("with", {}).get("fetch-depth"),
                            0,
                            f"{job_name}.steps[{idx}] checkout must set fetch-depth: 0",
                        )
                run_cmd = step.get("run")
                if run_cmd is not None:
                    self.assertNotIn(
                        "${{",
                        run_cmd,
                        f"{job_name}.steps[{idx}] interpolates GitHub expression inside run:",
                    )
        self.assertGreaterEqual(uses_count, 6)

    def test_publish_pushes_tested_artifact_without_rebuilding_and_logs_in_late(self) -> None:
        steps = self.workflow["jobs"]["publish"]["steps"]
        load_idx = next(i for i, s in enumerate(steps) if "load-image" in (s.get("run") or ""))
        login_idx = next(
            i for i, s in enumerate(steps) if (s.get("uses") or "").startswith("docker/login-action@")
        )
        push_idx = next(i for i, s in enumerate(steps) if "docker push" in (s.get("run") or ""))
        self.assertLess(load_idx, login_idx)
        self.assertLess(login_idx, push_idx)
        for step in steps:
            self.assertNotIn("docker build", step.get("run") or "")

        # Verify check-absent precedes docker push and only "$HUB_IMAGE_REF" is pushed anywhere.
        push_run = steps[push_idx]["run"]
        self.assertLess(push_run.index("check-absent"), push_run.index("docker push"))
        all_pushes = re.findall(r"docker\s+push\s+[^\n]+", self.raw)
        self.assertEqual(all_pushes, ['docker push "$HUB_IMAGE_REF"'])

    def test_no_latest_tag_or_production_deployment_anywhere_in_workflow(self) -> None:
        # Exclude `ubuntu-latest` runner image while forbidding `:latest` or `latest` image tags.
        stripped = self.raw.replace("ubuntu-latest", "")
        self.assertNotRegex(stripped, r"(?i)\blatest\b")
        self.assertNotIn("production", self.raw)
        self.assertNotIn("HUB_ENROLLMENT_CAPACITY", self.raw)
        self.assertNotIn("railway", self.raw.lower())


if __name__ == "__main__":
    unittest.main()
