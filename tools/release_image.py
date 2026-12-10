#!/usr/bin/env python3
"""Validate tagged Newt Hub releases and enforce GHCR image immutability.

Subcommands:
  verify        Verify tag syntax, origin/main ancestry, version consistency,
                Dockerfile base-image digest pins, and print the compatibility
                and pin manifest.
  verify-image  Confirm a built runtime image reports the expected --version
                and OCI labels.
  save-image    Export a verified image to a tarball and emit its SHA-256 and
                Docker image ID to GITHUB_OUTPUT.
  load-image    Verify a saved tarball's SHA-256, load it into Docker, verify
                the image ID, binary --version, and OCI labels.
  check-absent  Fail closed unless the target GHCR tag is confirmed absent.
  summary       Query the pushed immutable digest from the registry and write
                the compatibility manifest to GITHUB_STEP_SUMMARY.

Stdlib only; never edits tracked files.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

# Keep the tool read-only: no __pycache__ beside tools/.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
IMAGE_REPO = "ghcr.io/vargasdevelopment/newt-hub"
SOURCE_URL = "https://github.com/VargasDevelopment/newt-hub"
EXPECTED_CZ_TAG_FORMAT = "v$version"

# Strict SemVer2 `vX.Y.Z` or `vX.Y.Z-(alpha|beta|rc).N` matching `v$version`
# (no leading zeros, no moving/floating tags like `latest`, `v1`, or `v1.2`).
RELEASE_TAG_RE = re.compile(
    r"^v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-(?:alpha|beta|rc)\.(?:0|[1-9]\d*))?)$"
)
SHA1_HEX_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_REPO_RE = re.compile(r"^[a-z0-9][a-z0-9.-]*(?:/[a-z0-9][a-z0-9._-]*)+$")
FROM_LINE_RE = re.compile(
    r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?(?:\s|$)",
    re.IGNORECASE | re.MULTILINE,
)
SYNTAX_DIRECTIVE_RE = re.compile(r"^\s*#\s*syntax\s*=\s*(\S+)\s*$", re.IGNORECASE)
COPY_FROM_RE = re.compile(r"^\s*COPY\b[^\n]*?\s--from=(\S+)", re.IGNORECASE | re.MULTILINE)
MOUNT_FROM_RE = re.compile(r"--mount=[^\s]*\bfrom=([^,\s]+)", re.IGNORECASE)
FROM_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
DEFAULT_BASE_REF = "refs/remotes/origin/main"

# Versioned wire forms in crates/hub-protocol/src/wire/schema.rs whose first two
# positional fields after the purpose tag are `(version, suite)`.
VERSIONED_WIRE_FORMS = (
    "Genesis",
    "Core",
    "PairStart",
    "RecordHeader",
    "CutoverIntent",
    "ServiceProof",
    "Receipt",
    "LocalSealingInfo",
    "LocalSealingHeader",
    "ContentDerivationInfo | IdDerivationInfo",
)
# Forms that accept agile suites via `Field::Suite` (1..=Suite::MAX).
AGILE_WIRE_FORMS = frozenset({"Genesis", "Core", "PairStart"})

# Registry-specific diagnostics that confirm a manifest/tag does not exist.
# Deliberately excludes generic phrases like "not found" so local errors such as
# a missing credential helper (`executable file not found in $PATH`) fail closed.
MANIFEST_ABSENT_MARKERS = (
    "no such manifest",
    "manifest unknown",
    "name unknown",
)


class ReleaseError(Exception):
    """Raised when a release invariant or immutability check fails."""


@dataclass(frozen=True)
class ReleaseManifest:
    tag: str
    version: str
    commit: str
    wire_version: int
    wire_suite: int
    schema_min: int
    schema_version: int
    downgrade_floor: int
    cargo_lock_sha256: str
    base_images: tuple[str, ...]

    @property
    def image_ref(self) -> str:
        return f"{IMAGE_REPO}:{self.version}"

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, sort_keys=True) + "\n"

    @classmethod
    def from_json(cls, raw: str) -> ReleaseManifest:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as error:
            raise ReleaseError(f"invalid release manifest JSON: {error}") from error
        if not isinstance(data, dict):
            raise ReleaseError("release manifest JSON must be an object")
        try:
            manifest = cls(
                tag=str(data["tag"]),
                version=str(data["version"]),
                commit=str(data["commit"]),
                wire_version=int(data["wire_version"]),
                wire_suite=int(data["wire_suite"]),
                schema_min=int(data["schema_min"]),
                schema_version=int(data["schema_version"]),
                downgrade_floor=int(data["downgrade_floor"]),
                cargo_lock_sha256=str(data["cargo_lock_sha256"]),
                base_images=tuple(str(item) for item in data["base_images"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise ReleaseError(f"malformed release manifest JSON: {error}") from error
        if parse_release_tag(manifest.tag) != manifest.version:
            raise ReleaseError("manifest tag and version disagree")
        if not SHA1_HEX_RE.fullmatch(manifest.commit):
            raise ReleaseError(f"invalid commit SHA in manifest: {manifest.commit!r}")
        if not SHA256_HEX_RE.fullmatch(manifest.cargo_lock_sha256):
            raise ReleaseError("invalid Cargo.lock SHA-256 in manifest")
        return manifest

    def format_text(self) -> str:
        return "\n".join(
            [
                f"Release tag:        {self.tag}",
                f"Hub version:        {self.version}",
                f"Commit SHA:         {self.commit}",
                f"Image tag:          {self.image_ref}",
                f"Wire protocol:      v{self.wire_version} / suite {self.wire_suite}",
                f"SQLite schema:      v{self.schema_version} "
                f"(migrates v{self.schema_min}..=v{self.schema_version}, "
                f"downgrade floor v{self.downgrade_floor})",
                f"Cargo.lock SHA-256: {self.cargo_lock_sha256}",
                "Dockerfile bases:   " + ", ".join(self.base_images),
            ]
        )

    def format_summary(self, image_digest: str) -> str:
        if not SHA256_DIGEST_RE.fullmatch(image_digest):
            raise ReleaseError(f"invalid OCI image digest {image_digest!r}")
        lines = [
            f"## Newt Hub Release Image `{self.tag}`",
            "",
            f"- **Immutable image:** `{self.image_ref}@{image_digest}`",
            f"- **Hub version:** `{self.version}`",
            f"- **Commit:** `{self.commit}`",
            f"- **Wire protocol:** `v{self.wire_version}` / suite `{self.wire_suite}` "
            "(decoupled from Hub software SemVer)",
            f"- **SQLite schema:** `v{self.schema_version}` "
            f"(migrates from `v{self.schema_min}`, rollback floor `v{self.downgrade_floor}`)",
            f"- **`Cargo.lock` SHA-256:** `{self.cargo_lock_sha256}`",
            "- **Pinned Dockerfile base images:**",
        ]
        for image in self.base_images:
            lines.append(f"  - `{image}`")
        return "\n".join(lines) + "\n"


def parse_release_tag(tag: str) -> str:
    """Validate a strict SemVer2 `v*` tag and return the bare version string."""
    if not isinstance(tag, str) or not tag:
        raise ReleaseError("release tag must be a non-empty string")
    match = RELEASE_TAG_RE.fullmatch(tag)
    if match is None:
        raise ReleaseError(
            f"invalid release tag {tag!r}: expected strict SemVer2 "
            "vMAJOR.MINOR.PATCH[-(alpha|beta|rc).N] (no floating or 'latest' tags)"
        )
    return match.group(1)


def validate_image_ref(image_ref: str, *, expected_repo: str = IMAGE_REPO) -> tuple[str, str]:
    """Ensure an image reference is `<expected_repo>:<semver>` and never `:latest`."""
    if not IMAGE_REPO_RE.fullmatch(expected_repo):
        raise ReleaseError(f"invalid lowercase image repository {expected_repo!r}")
    repo, sep, tag = image_ref.partition(":")
    if not sep or "@" in image_ref or repo != expected_repo:
        raise ReleaseError(f"expected image reference {expected_repo}:<semver>, got {image_ref!r}")
    version = parse_release_tag(f"v{tag}")
    return repo, version


def verify_cz_tag_format(workspace: Path) -> None:
    path = workspace / ".cz.toml"
    try:
        config = tomllib.loads(path.read_text(encoding="utf-8"))
        tag_format = config["tool"]["commitizen"]["tag_format"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise ReleaseError(f"cannot read tag_format from .cz.toml: {error}") from error
    if tag_format != EXPECTED_CZ_TAG_FORMAT:
        raise ReleaseError(
            f"expected .cz.toml tag_format {EXPECTED_CZ_TAG_FORMAT!r}, got {tag_format!r}"
        )


def _validate_external_image_pin(image: str, *, context: str) -> None:
    if "$" in image:
        raise ReleaseError(f"unpinned variable base image in Dockerfile {context}: {image!r}")
    if image.split("@", 1)[0].endswith(":latest"):
        raise ReleaseError(f"floating :latest tag is forbidden in Dockerfile {context}: {image!r}")
    if not FROM_DIGEST_RE.search(image):
        raise ReleaseError(
            f"Dockerfile base image in {context} must be pinned by @sha256:<64-hex> digest: {image!r}"
        )


def extract_base_images(dockerfile_text: str) -> tuple[str, ...]:
    """Return every external Dockerfile base image and require `@sha256:` pins."""
    stages: set[str] = set()
    external: list[str] = []

    # BuildKit parser directives (`# syntax=...`) are valid only in the leading comment block.
    for raw_line in dockerfile_text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if not stripped.startswith("#"):
            break
        syntax_match = SYNTAX_DIRECTIVE_RE.match(raw_line)
        if syntax_match is not None:
            syntax_image = syntax_match.group(1)
            _validate_external_image_pin(syntax_image, context="# syntax=")
            external.append(syntax_image)

    # Join backslash-continued lines before scanning directives.
    joined = re.sub(r"\\[ \t]*\n(?:[ \t]*#[^\n]*\n)*", " ", dockerfile_text)

    for image, alias in FROM_LINE_RE.findall(joined):
        if alias:
            stages.add(alias.lower())
        if image.lower() == "scratch" or image.lower() in stages:
            continue
        _validate_external_image_pin(image, context="FROM")
        if image not in external:
            external.append(image)

    for context, pattern in (("COPY --from", COPY_FROM_RE), ("RUN --mount", MOUNT_FROM_RE)):
        for source in pattern.findall(joined):
            lowered = source.lower()
            if lowered == "scratch" or lowered in stages or source.isdigit():
                continue
            _validate_external_image_pin(source, context=context)
            if source not in external:
                external.append(source)

    if not external:
        raise ReleaseError("no external FROM base images found in Dockerfile")
    return tuple(external)


def _strip_rust_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", source)


def extract_wire_compatibility(workspace: Path) -> tuple[int, int]:
    """Extract fixed `(wire_version, wire_suite)` from `wire/schema.rs`."""
    path = workspace / "crates/hub-protocol/src/wire/schema.rs"
    try:
        source = _strip_rust_comments(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ReleaseError(f"cannot read {path}: {error}") from error

    fixed_uints: dict[str, int] = {
        name: int(low)
        for name, low, high in re.findall(
            r"\bconst\s+([A-Z0-9_]+)\s*:\s*Field\s*=\s*Uint\(\s*(\d+)\s*,\s*(\d+)\s*\)\s*;",
            source,
        )
        if low == high
    }

    def resolve_token(token: str) -> int | None:
        token = token.strip()
        if token in fixed_uints:
            return fixed_uints[token]
        literal = re.fullmatch(r"Uint\(\s*(\d+)\s*,\s*(\d+)\s*\)", token)
        if literal and literal.group(1) == literal.group(2):
            return int(literal.group(1))
        return None

    def extract_max_suite() -> int:
        suite_path = workspace / "crates/hub-protocol/src/wire/suite.rs"
        try:
            suite_src = _strip_rust_comments(suite_path.read_text(encoding="utf-8"))
        except OSError as error:
            raise ReleaseError(f"cannot read {suite_path}: {error}") from error
        enum_match = re.search(r"\bpub\s+enum\s+Suite\s*\{(.*?)\}", suite_src, re.DOTALL)
        if enum_match is None:
            raise ReleaseError(f"cannot find `pub enum Suite` in {suite_path}")
        values = sorted(int(val) for val in re.findall(r"=\s*(\d+)\s*,", enum_match.group(1)))
        if not values or values != list(range(1, len(values) + 1)):
            raise ReleaseError(f"non-contiguous Suite discriminants in {suite_path}: {values!r}")
        return values[-1]

    agile_suite: int | None = None
    versions: dict[str, int] = {}
    fixed_suites: dict[str, int] = {}
    agile_suites: dict[str, int] = {}
    for form in VERSIONED_WIRE_FORMS:
        match = re.search(rf"\b{re.escape(form)}\s*=>\s*&\[(.*?)\]\s*,", source, re.DOTALL)
        if match is None:
            raise ReleaseError(f"wire form {form!r} not found in crates/hub-protocol/src/wire/schema.rs")
        items = [part.strip() for part in match.group(1).split(",") if part.strip()]
        if len(items) < 2:
            raise ReleaseError(f"wire form {form!r} missing version/suite fields")
        version = resolve_token(items[0])
        if version is None:
            raise ReleaseError(f"wire form {form!r} does not pin fixed (version, suite): {items[:2]!r}")
        versions[form] = version
        if form in AGILE_WIRE_FORMS and items[1] == "Suite":
            if agile_suite is None:
                agile_suite = extract_max_suite()
            agile_suites[form] = agile_suite
        else:
            suite = resolve_token(items[1])
            if suite is None:
                raise ReleaseError(f"wire form {form!r} does not pin fixed (version, suite): {items[:2]!r}")
            fixed_suites[form] = suite

    if len(set(versions.values())) != 1:
        details = ", ".join(f"{form}={ver}" for form, ver in versions.items())
        raise ReleaseError(f"inconsistent wire version across forms: {details}")
    if len(set(fixed_suites.values())) != 1:
        details = ", ".join(f"{form}={suite}" for form, suite in fixed_suites.items())
        raise ReleaseError(f"inconsistent fixed wire suite across forms: {details}")
    fixed_suite = next(iter(fixed_suites.values()))
    if agile_suites and (set(agile_suites) != AGILE_WIRE_FORMS or agile_suite is None or agile_suite < fixed_suite):
        raise ReleaseError(f"inconsistent agile wire suites across forms: {agile_suites!r}")
    wire_version = next(iter(versions.values()))
    wire_suite = agile_suite if agile_suites else fixed_suite
    return (wire_version, wire_suite)


def extract_sqlite_compatibility(workspace: Path) -> tuple[int, int, int]:
    """Extract `(min_schema, current_schema, downgrade_floor)` from sqlite sources."""
    try:
        schema_src = _strip_rust_comments(
            (workspace / "crates/hub-server/src/sqlite/schema.rs").read_text(encoding="utf-8")
        )
        sqlite_src = _strip_rust_comments(
            (workspace / "crates/hub-server/src/sqlite.rs").read_text(encoding="utf-8")
        )
        downgrade_src = _strip_rust_comments(
            (workspace / "crates/hub-server/src/sqlite/downgrade.rs").read_text(encoding="utf-8")
        )
    except OSError as error:
        raise ReleaseError(f"cannot read SQLite schema sources: {error}") from error

    migrations_match = re.search(
        r"\bconst\s+MIGRATIONS\s*:\s*\[\(i64\s*,\s*&str\)\s*;\s*(\d+)\]\s*=\s*\[(.*?)\]\s*;",
        schema_src,
        re.DOTALL,
    )
    if migrations_match is None:
        raise ReleaseError("cannot find MIGRATIONS table in crates/hub-server/src/sqlite/schema.rs")
    declared_len = int(migrations_match.group(1))
    versions = [int(v) for v in re.findall(r"\(\s*(\d+)\s*,\s*[A-Z0-9_]+\s*\)", migrations_match.group(2))]
    if not versions or len(versions) != declared_len:
        raise ReleaseError(
            f"MIGRATIONS length mismatch in sqlite/schema.rs: declared {declared_len}, parsed {len(versions)}"
        )
    if any(b <= a for a, b in zip(versions, versions[1:])):
        raise ReleaseError(f"MIGRATIONS versions are not strictly ascending: {versions}")

    version_const = re.search(
        r"\bpub(?:\([^)]+\))?\s+const\s+VERSION\s*:\s*i64\s*=\s*([^;]+);",
        schema_src,
    )
    if version_const is None:
        raise ReleaseError("cannot find schema::VERSION in crates/hub-server/src/sqlite/schema.rs")
    expr = re.sub(r"\s+", "", version_const.group(1))
    if expr.isdigit():
        current_version = int(expr)
        if current_version != versions[-1]:
            raise ReleaseError(
                f"schema::VERSION ({current_version}) disagrees with last migration ({versions[-1]})"
            )
    elif expr == "MIGRATIONS[MIGRATIONS.len()-1].0":
        current_version = versions[-1]
    else:
        raise ReleaseError(f"unsupported schema::VERSION expression: {version_const.group(1).strip()!r}")

    min_version = versions[0]
    downgrades = [int(v) for v in re.findall(r"\bpub\s+use\s+downgrade::downgrade_v(\d+)\s*;", sqlite_src)]
    if len(downgrades) != 1:
        raise ReleaseError(
            f"expected one downgrade export in crates/hub-server/src/sqlite.rs, found {downgrades!r}"
        )
    downgrade_floor = downgrades[0]
    if not (min_version <= downgrade_floor < current_version):
        raise ReleaseError(
            f"downgrade floor v{downgrade_floor} outside valid range v{min_version}..<v{current_version}"
        )
    if not re.search(rf"PRAGMA\s+user_version\s*=\s*{downgrade_floor}\s*;", downgrade_src):
        raise ReleaseError(
            f"crates/hub-server/src/sqlite/downgrade.rs does not set PRAGMA user_version = {downgrade_floor}"
        )
    return min_version, current_version, downgrade_floor


def sha256_file(path: Path) -> str:
    try:
        hasher = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                hasher.update(chunk)
    except OSError as error:
        raise ReleaseError(f"cannot read {path}: {error}") from error
    return hasher.hexdigest()


def build_manifest(workspace: Path, *, tag: str, commit: str) -> ReleaseManifest:
    """Validate all tree-level release invariants and construct the manifest."""
    version = parse_release_tag(tag)
    if not SHA1_HEX_RE.fullmatch(commit):
        raise ReleaseError(f"invalid git commit SHA {commit!r}")

    verify_cz_tag_format(workspace)
    try:
        repo_version = check.check_version_consistency(workspace)
    except check.GateFailure as error:
        raise ReleaseError(str(error)) from error
    if repo_version != version:
        raise ReleaseError(
            f"release tag {tag!r} (version {version}) does not match repository version {repo_version}"
        )

    try:
        dockerfile_text = (workspace / "Dockerfile").read_text(encoding="utf-8")
    except OSError as error:
        raise ReleaseError(f"cannot read Dockerfile: {error}") from error
    base_images = extract_base_images(dockerfile_text)
    wire_version, wire_suite = extract_wire_compatibility(workspace)
    schema_min, schema_version, downgrade_floor = extract_sqlite_compatibility(workspace)
    lock_path = workspace / "Cargo.lock"
    if not lock_path.is_file() or lock_path.stat().st_size == 0:
        raise ReleaseError("Cargo.lock is missing or empty")

    return ReleaseManifest(
        tag=tag,
        version=version,
        commit=commit,
        wire_version=wire_version,
        wire_suite=wire_suite,
        schema_min=schema_min,
        schema_version=schema_version,
        downgrade_floor=downgrade_floor,
        cargo_lock_sha256=sha256_file(lock_path),
        base_images=base_images,
    )


def _git(workspace: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ("git", *args),
        cwd=workspace,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def verify_tag_ancestry(
    workspace: Path,
    *,
    tag: str,
    base_ref: str = DEFAULT_BASE_REF,
    expected_sha: str | None = None,
) -> str:
    """Confirm `refs/tags/<tag>` matches HEAD (and `expected_sha`) and is on `base_ref`."""
    parse_release_tag(tag)
    if not base_ref.startswith("refs/"):
        raise ReleaseError(
            f"base_ref must be a fully qualified git ref (e.g. {DEFAULT_BASE_REF}), got {base_ref!r}"
        )
    tag_result = _git(workspace, "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}^{{commit}}")
    if tag_result.returncode != 0:
        raise ReleaseError(f"tag {tag!r} does not resolve to a commit in {workspace}")
    tag_sha = tag_result.stdout.strip()
    if not SHA1_HEX_RE.fullmatch(tag_sha):
        raise ReleaseError(f"unexpected commit SHA for tag {tag!r}: {tag_sha!r}")

    head_result = _git(workspace, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
    if head_result.returncode != 0:
        raise ReleaseError("cannot resolve HEAD commit")
    head_sha = head_result.stdout.strip()
    if head_sha != tag_sha:
        raise ReleaseError(f"checked-out HEAD ({head_sha}) does not match tag {tag!r} ({tag_sha})")

    if expected_sha is not None:
        if not SHA1_HEX_RE.fullmatch(expected_sha):
            raise ReleaseError(f"invalid expected commit SHA {expected_sha!r}")
        expected_result = _git(
            workspace, "rev-parse", "--verify", "--quiet", f"{expected_sha}^{{commit}}"
        )
        if expected_result.returncode != 0:
            raise ReleaseError(f"expected commit {expected_sha} not found in repository")
        expected_commit = expected_result.stdout.strip()
        if expected_commit != tag_sha:
            raise ReleaseError(
                f"tag {tag!r} ({tag_sha}) does not match expected commit {expected_commit}"
            )

    base_result = _git(workspace, "rev-parse", "--verify", "--quiet", f"{base_ref}^{{commit}}")
    if base_result.returncode != 0:
        raise ReleaseError(
            f"base ref {base_ref!r} is unavailable (ensure checkout uses fetch-depth: 0)"
        )
    base_sha = base_result.stdout.strip()

    ancestor = _git(workspace, "merge-base", "--is-ancestor", tag_sha, base_sha)
    if ancestor.returncode == 1:
        raise ReleaseError(
            f"refusing release: tag {tag!r} ({tag_sha}) is not an ancestor of {base_ref} ({base_sha})"
        )
    if ancestor.returncode != 0:
        raise ReleaseError(
            f"git merge-base failed checking {tag!r} against {base_ref}: {ancestor.stdout.strip()}"
        )
    return tag_sha


def classify_manifest_inspect(returncode: int, output: str, image_ref: str) -> None:
    """Enforce immutability: fail if the tag exists OR if absence cannot be proven."""
    if returncode == 0:
        raise ReleaseError(f"refusing to overwrite existing immutable image {image_ref}")
    lowered = output.lower()
    if any(marker in lowered for marker in MANIFEST_ABSENT_MARKERS):
        return
    detail = output.strip() or f"exit code {returncode}"
    raise ReleaseError(
        f"cannot confirm {image_ref} is absent (registry check failed closed): {detail}"
    )


def verify_image_metadata(
    labels: dict[str, str],
    binary_output: str,
    *,
    version: str,
    revision: str,
) -> None:
    """Confirm the built image's binary --version and OCI labels match the release."""
    expected_binary = f"newt-hub {version}\n"
    if binary_output != expected_binary:
        raise ReleaseError(
            f"expected newt-hub --version output {expected_binary!r}, got {binary_output!r}"
        )
    expected_labels = {
        "org.opencontainers.image.version": version,
        "org.opencontainers.image.revision": revision,
        "org.opencontainers.image.source": SOURCE_URL,
    }
    mismatches = [
        f"{key}: expected {expected!r}, got {labels.get(key)!r}"
        for key, expected in expected_labels.items()
        if labels.get(key) != expected
    ]
    if mismatches:
        raise ReleaseError("OCI image label mismatch:\n  " + "\n  ".join(mismatches))


def parse_registry_digest(output: str) -> str:
    """Validate and return a `sha256:<64-hex>` digest from registry inspection output."""
    digest = output.strip()
    if not SHA256_DIGEST_RE.fullmatch(digest):
        raise ReleaseError(f"expected sha256:<64-hex> registry digest, got {output!r}")
    return digest


def verify_pushed_digest(
    repo_digests: list[str],
    registry_digest: str,
    *,
    image_repo: str = IMAGE_REPO,
) -> str:
    """Confirm the pushed local RepoDigest matches the registry-reported digest."""
    expected = parse_registry_digest(registry_digest)
    prefix = f"{image_repo}@"
    pushed = {
        entry[len(prefix) :]
        for entry in repo_digests
        if isinstance(entry, str)
        and entry.startswith(prefix)
        and SHA256_DIGEST_RE.fullmatch(entry[len(prefix) :])
    }
    if not pushed:
        raise ReleaseError(
            f"no pushed digest matching {prefix}sha256:... in RepoDigests: {repo_digests!r}"
        )
    if expected not in pushed or len(pushed) != 1:
        raise ReleaseError(
            f"registry digest {expected} does not match pushed RepoDigests {sorted(pushed)!r}"
        )
    return expected


def _resolve_tag_from_env(explicit_tag: str | None) -> str:
    if explicit_tag is not None:
        return explicit_tag
    ref_type = os.environ.get("GITHUB_REF_TYPE")
    ref_name = os.environ.get("GITHUB_REF_NAME")
    full_ref = os.environ.get("GITHUB_REF")
    if ref_type and ref_type != "tag":
        raise ReleaseError(f"expected a tag ref, got GITHUB_REF_TYPE={ref_type!r}")
    if not ref_name:
        raise ReleaseError("no release tag provided (--tag or GITHUB_REF_NAME required)")
    if full_ref and full_ref != f"refs/tags/{ref_name}":
        raise ReleaseError(f"GITHUB_REF ({full_ref!r}) does not match refs/tags/{ref_name}")
    return ref_name


def _append_kv(path: Path, values: dict[str, str]) -> None:
    for key, value in values.items():
        if "\n" in value or "\r" in value:
            raise ReleaseError(f"refusing to write multiline value for {key}")
    with path.open("a", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write(f"{key}={value}\n")


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ("docker", *args),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def _inspect_and_verify_local_image(image: str, *, version: str, revision: str) -> str:
    parse_release_tag(f"v{version}")
    if not SHA1_HEX_RE.fullmatch(revision):
        raise ReleaseError(f"invalid revision SHA {revision!r}")

    inspect = _docker("image", "inspect", "--format", "{{json .}}", image)
    if inspect.returncode != 0:
        raise ReleaseError(f"docker image inspect failed for {image}: {inspect.stdout.strip()}")
    try:
        info = json.loads(inspect.stdout)
    except json.JSONDecodeError as error:
        raise ReleaseError(f"invalid JSON from docker image inspect: {error}") from error
    if not isinstance(info, dict):
        raise ReleaseError(f"unexpected docker inspect payload for {image}")

    image_id = info.get("Id", "")
    if not isinstance(image_id, str) or not SHA256_DIGEST_RE.fullmatch(image_id):
        raise ReleaseError(f"unexpected Docker image ID on {image}: {image_id!r}")
    labels = (info.get("Config") or {}).get("Labels")
    if not isinstance(labels, dict):
        raise ReleaseError(f"expected label mapping on {image}, got {labels!r}")

    binary = _docker(
        "run", "--rm", "--network", "none",
        "--entrypoint", "/usr/local/bin/newt-hub",
        image, "--version",
    )
    if binary.returncode != 0:
        raise ReleaseError(f"newt-hub --version failed in {image}: {binary.stdout.strip()}")

    verify_image_metadata(labels, binary.stdout, version=version, revision=revision)
    return image_id


def cmd_verify(args: argparse.Namespace) -> int:
    if args.require_repository:
        actual_repo = os.environ.get("GITHUB_REPOSITORY", "")
        if actual_repo != args.require_repository:
            raise ReleaseError(
                f"refusing publish from repository {actual_repo!r} "
                f"(expected {args.require_repository!r})"
            )
    tag = _resolve_tag_from_env(args.tag)
    expected_sha = os.environ.get("GITHUB_SHA") if args.tag is None else None
    commit = verify_tag_ancestry(ROOT, tag=tag, expected_sha=expected_sha)
    manifest = build_manifest(ROOT, tag=tag, commit=commit)
    print(manifest.format_text(), flush=True)
    if args.github_env:
        _append_kv(
            Path(args.github_env),
            {
                "HUB_VERSION": manifest.version,
                "HUB_REVISION": manifest.commit,
                "HUB_IMAGE_REF": manifest.image_ref,
            },
        )
    if args.manifest_out:
        out = Path(args.manifest_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(manifest.to_json(), encoding="utf-8")
    print(f"PASS: release tag {manifest.tag} verified against origin/main", flush=True)
    return 0


def cmd_verify_image(args: argparse.Namespace) -> int:
    image_id = _inspect_and_verify_local_image(
        args.image, version=args.version, revision=args.revision
    )
    print(
        f"PASS: {args.image} verified (newt-hub {args.version}, revision {args.revision}, id {image_id})",
        flush=True,
    )
    return 0


def cmd_save_image(args: argparse.Namespace) -> int:
    validate_image_ref(args.image)
    inspect = _docker("image", "inspect", "--format", "{{.Id}}", args.image)
    if inspect.returncode != 0:
        raise ReleaseError(f"docker image inspect failed for {args.image}: {inspect.stdout.strip()}")
    image_id = inspect.stdout.strip()
    if not SHA256_DIGEST_RE.fullmatch(image_id):
        raise ReleaseError(f"unexpected Docker image ID on {args.image}: {image_id!r}")

    tar_path = Path(args.tar)
    tar_path.parent.mkdir(parents=True, exist_ok=True)
    save = _docker("save", "-o", str(tar_path), args.image)
    if save.returncode != 0:
        raise ReleaseError(f"docker save failed for {args.image}: {save.stdout.strip()}")
    tar_sha256 = sha256_file(tar_path)
    if args.github_output:
        _append_kv(
            Path(args.github_output),
            {"tar_sha256": tar_sha256, "image_id": image_id},
        )
    print(f"PASS: saved {args.image} (id {image_id}, tar sha256 {tar_sha256})", flush=True)
    return 0


def cmd_load_image(args: argparse.Namespace) -> int:
    validate_image_ref(args.image)
    if not SHA256_HEX_RE.fullmatch(args.expected_tar_sha256):
        raise ReleaseError(f"invalid expected tar SHA-256: {args.expected_tar_sha256!r}")
    if not SHA256_DIGEST_RE.fullmatch(args.expected_image_id):
        raise ReleaseError(f"invalid expected image ID: {args.expected_image_id!r}")

    tar_path = Path(args.tar)
    actual_tar_sha256 = sha256_file(tar_path)
    if actual_tar_sha256 != args.expected_tar_sha256:
        raise ReleaseError(
            f"image tarball SHA-256 mismatch: expected {args.expected_tar_sha256}, "
            f"got {actual_tar_sha256}"
        )

    load = _docker("load", "-i", str(tar_path))
    if load.returncode != 0:
        raise ReleaseError(f"docker load failed for {tar_path}: {load.stdout.strip()}")

    actual_id = _inspect_and_verify_local_image(
        args.image, version=args.version, revision=args.revision
    )
    if actual_id != args.expected_image_id:
        raise ReleaseError(
            f"loaded image ID mismatch: expected {args.expected_image_id}, got {actual_id}"
        )
    print(f"PASS: loaded and verified {args.image} (id {actual_id})", flush=True)
    return 0


def cmd_check_absent(args: argparse.Namespace) -> int:
    validate_image_ref(args.image)
    result = _docker("manifest", "inspect", args.image)
    classify_manifest_inspect(result.returncode, result.stdout, args.image)
    print(f"PASS: {args.image} is absent in registry; safe to publish", flush=True)
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    validate_image_ref(args.image)
    try:
        manifest = ReleaseManifest.from_json(Path(args.manifest).read_text(encoding="utf-8"))
    except OSError as error:
        raise ReleaseError(f"cannot read manifest {args.manifest}: {error}") from error
    if manifest.image_ref != args.image:
        raise ReleaseError(
            f"image ref mismatch: manifest expects {manifest.image_ref!r}, got {args.image!r}"
        )

    local_inspect = _docker("image", "inspect", "--format", "{{json .RepoDigests}}", args.image)
    if local_inspect.returncode != 0:
        raise ReleaseError(
            f"docker image inspect failed for {args.image}: {local_inspect.stdout.strip()}"
        )
    try:
        repo_digests = json.loads(local_inspect.stdout)
    except json.JSONDecodeError as error:
        raise ReleaseError(f"invalid RepoDigests JSON from docker inspect: {error}") from error
    if not isinstance(repo_digests, list):
        raise ReleaseError(f"expected RepoDigests list on {args.image}, got {repo_digests!r}")

    inspect = _docker(
        "buildx", "imagetools", "inspect", "--format", "{{.Manifest.Digest}}", args.image
    )
    if inspect.returncode != 0:
        raise ReleaseError(
            f"registry digest inspection failed for {args.image}: {inspect.stdout.strip()}"
        )
    digest = verify_pushed_digest(repo_digests, inspect.stdout)
    summary = manifest.format_summary(digest)
    print(summary, end="", flush=True)
    with Path(args.summary_file).open("a", encoding="utf-8") as handle:
        handle.write(summary)
    print(f"PASS: recorded immutable digest {manifest.image_ref}@{digest}", flush=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify tag, ancestry, versions, pins, and manifest.")
    p_verify.add_argument("--tag", default=None)
    p_verify.add_argument("--require-repository", default=None)
    p_verify.add_argument("--github-env", default=None)
    p_verify.add_argument("--manifest-out", default=None)
    p_verify.set_defaults(func=cmd_verify)

    p_img = sub.add_parser("verify-image", help="Verify --version and OCI labels on a local image.")
    p_img.add_argument("--image", required=True)
    p_img.add_argument("--version", required=True)
    p_img.add_argument("--revision", required=True)
    p_img.set_defaults(func=cmd_verify_image)

    p_save = sub.add_parser("save-image", help="Export verified image to tar and record digests.")
    p_save.add_argument("--image", required=True)
    p_save.add_argument("--tar", required=True)
    p_save.add_argument("--github-output", default=None)
    p_save.set_defaults(func=cmd_save_image)

    p_load = sub.add_parser("load-image", help="Verify tar SHA-256, docker load, and verify image.")
    p_load.add_argument("--tar", required=True)
    p_load.add_argument("--expected-tar-sha256", required=True)
    p_load.add_argument("--expected-image-id", required=True)
    p_load.add_argument("--image", required=True)
    p_load.add_argument("--version", required=True)
    p_load.add_argument("--revision", required=True)
    p_load.set_defaults(func=cmd_load_image)

    p_absent = sub.add_parser("check-absent", help="Refuse to overwrite an existing GHCR tag.")
    p_absent.add_argument("--image", required=True)
    p_absent.set_defaults(func=cmd_check_absent)

    p_sum = sub.add_parser("summary", help="Write immutable digest and manifest to step summary.")
    p_sum.add_argument("--manifest", required=True)
    p_sum.add_argument("--image", required=True)
    p_sum.add_argument("--summary-file", required=True)
    p_sum.set_defaults(func=cmd_summary)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ReleaseError as error:
        print(f"FAIL: {error}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
