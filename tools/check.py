#!/usr/bin/env python3
"""Run the Newt Hub engineering gate shared by local development and CI.

Suites:
  quick      version consistency, formatting, lints, the rust-health ratchet, the
             protocol feature matrix, the embedded no_std/allocator-free build
             and the production feature guard
  tests      the rust-health self-tests/controls and the full locked workspace
             test suite
  controls   every mutation control (tools/setup-controls.py and
             tools/test-enrollment-controls.py), timed
  container  the verify, runtime, cutover and backup images, Compose
             persistence, Railway IaC and database, the entrypoint's offline
             latches and SIGTERM handling, the SQLite cutover snapshot and
             the managed tunnel image
  all        every suite above (default; the landing and release gate)

The gate never edits tracked files. Builds write only to ignored caches
(target/ and .tools/) and to temporary copies of the workspace.
"""

import argparse
from collections.abc import Iterator
from contextlib import contextmanager
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

sys.dont_write_bytecode = True  # read-only: no __pycache__ beside the tool

ROOT = Path(__file__).resolve().parents[1]
CARGO = ("cargo",)
LOCKED = ("--locked", "--offline")

PROTOCOL = "newt-hub-protocol"
SERVER = "newt-hub-server"
# `default` is empty, so `--no-default-features` is also the default build.
PROTOCOL_FEATURE_SETS = (
    ("--no-default-features",),
    ("--no-default-features", "--features", "client-crypto"),
    ("--no-default-features", "--features", "sdk-crypto"),
    ("--no-default-features", "--features", "crypto-vectors"),
    ("--no-default-features", "--features", "host-verify"),
    ("--no-default-features", "--features", "reviewed-ca-date-exception"),
    ("--no-default-features", "--features", "test-faults"),
    ("--all-features",),
)

EMBEDDED_TARGET = "riscv32imc-unknown-none-elf"
EMBEDDED_FEATURE_SETS = ((), ("client-crypto",), ("sdk-crypto",))
# rustc reports this when any crate linked into an image without a global
# allocator depends on `alloc`.
ALLOCATOR_ERROR = "no global memory allocator found"
STD_ERROR = "can't find crate for `std`"

# The shipped server may resolve only these protocol features. Everything
# else (test-faults, reviewed-ca-date-exception, crypto-vectors, ...) is
# test-only, and so is the hpke differential-test crate. The server itself
# ships with no feature but its empty default.
PRODUCTION_FEATURES = frozenset({"default", "client-crypto", "host-verify"})
SERVER_FEATURES = frozenset({"default"})
TEST_ONLY_PACKAGES = frozenset({"hpke"})
# Only the newt-hub-migrate tool links SQLite; the server never does.
SQLITE_PACKAGES = frozenset({"rusqlite", "libsqlite3-sys"})
SERVER_SQLITE_DEPENDENCY = 'rusqlite = { version = "=0.41.1", features = ["bundled"] }'
SERVER_PROTOCOL_FEATURES = 'features = ["client-crypto", "host-verify"]'

CONTROL_SCRIPTS = ("tools/setup-controls.py", "tools/test-enrollment-controls.py")
BACKUP_IMAGE = "newt-hub-backup:ci"
SQLITE_TOOLS_IMAGE = "newt-hub-sqlite-tools:ci"


class GateFailure(Exception):
    pass


def cargo_env() -> dict[str, str]:
    # Match the control scripts: prefer the workspace's vendored CARGO_HOME.
    env = dict(os.environ)
    local_home = ROOT / ".cargo-home"
    if "CARGO_HOME" not in env and (local_home / "registry").is_dir():
        env["CARGO_HOME"] = str(local_home)
    return env


def pin_toolchain(directory: Path) -> None:
    # rustup finds rust-toolchain.toml by walking up from the working
    # directory, so temporary copies outside ROOT need their own. Docker
    # builds exclude the file and use the image's pinned toolchain instead.
    toolchain = ROOT / "rust-toolchain.toml"
    if toolchain.is_file():
        shutil.copyfile(toolchain, directory / toolchain.name)


def run(*command: str | Path, cwd: Path = ROOT) -> None:
    print("$", " ".join(str(part) for part in command), flush=True)
    subprocess.run(command, cwd=cwd, env=cargo_env(), check=True)


def capture(*command: str | Path, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command, cwd=cwd, env=cargo_env(), text=True,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )


@contextmanager
def workspace_copy() -> Iterator[Path]:
    """Yield a disposable copy of the Cargo workspace for negative controls."""
    with tempfile.TemporaryDirectory(prefix="newt-hub-check-") as name:
        copy = Path(name)
        shutil.copytree(ROOT / "crates", copy / "crates")
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / file, copy / file)
        pin_toolchain(copy)
        yield copy


def check_version_consistency(workspace: Path) -> str:
    versions: dict[str, str] = {}
    for path, tables in (
        (".cz.toml", ("tool", "commitizen")),
        ("crates/hub-protocol/Cargo.toml", ("package",)),
        ("crates/hub-server/Cargo.toml", ("package",)),
    ):
        try:
            section = tomllib.loads((workspace / path).read_text())
            for table in tables:
                section = section[table]
            version = section["version"]
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise GateFailure(f"cannot read version from {path}: {error}") from error
        if not isinstance(version, str) or not version:
            raise GateFailure(f"expected a nonempty version string in {path}")
        versions[path] = version

    try:
        dockerfile = (workspace / "Dockerfile").read_text()
    except OSError as error:
        raise GateFailure(f"cannot read Dockerfile: {error}") from error
    defaults = re.findall(r"^ARG HUB_VERSION=(\S+)[ \t]*$", dockerfile, re.MULTILINE)
    if len(defaults) != 1:
        raise GateFailure("expected one ARG HUB_VERSION default in Dockerfile")
    versions["Dockerfile"] = defaults[0]

    if len(set(versions.values())) != 1:
        by_file = "\n  ".join(f"{path}: {version}" for path, version in versions.items())
        raise GateFailure(f"version mismatch:\n  {by_file}")
    return versions[".cz.toml"]


RUNTIME_IMAGE_CHECK = """\
set -eu
test "$(/usr/local/bin/newt-hub --version)" = "newt-hub $1"
for tool in cmake gcc g++ cc clang cargo rustc age age-keygen curl pg_dump pg_restore backup.sh backup-pg \
    newt-hub-migrate; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "unexpected runtime tool: $tool" >&2
        exit 1
    fi
done
for path in /src /tools /.github /usr/local/tools; do
    if [ -e "$path" ]; then
        echo "unexpected path: $path" >&2
        exit 1
    fi
done
if env | cut -d= -f1 | grep -qE '^HUB_(R2_|BACKUP_)'; then
    echo "unexpected backup configuration in the runtime image" >&2
    exit 1
fi
"""

# The cutover image is the runtime image plus the migration tool, with all
# five commands.
CUTOVER_IMAGE_CHECK = """\
set -eu
test "$(/usr/local/bin/newt-hub --version)" = "newt-hub $1"
status=0
usage=$(/usr/local/bin/newt-hub-migrate 2>&1) || status=$?
test "$status" = 2
for command in preflight copy verify digest reverse; do
    printf '%s\\n' "$usage" | grep -q "^  $command "
done
"""

TUNNEL_IMAGE_CHECK = """\
set -eu
cloudflared --version >/dev/null
help_out=$(cloudflared tunnel --no-autoupdate --loglevel fatal --post-quantum run --help 2>&1)
if printf '%s\\n' "$help_out" | grep -q 'Incorrect Usage'; then
    echo "cloudflared rejected --post-quantum flag:" >&2
    printf '%s\\n' "$help_out" >&2
    exit 1
fi
printf '%s\\n' "$help_out" | grep -q 'cloudflared tunnel run'
printf '%s\\n' "$help_out" | grep -q -- '--post-quantum'

# Exercise real start-tunnel -> real cloudflared with an invalid token so flag
# parsing reaches tunnel run (urfave/cli exits 0 on unknown flags, 255 on bad token).
rm -f /tmp/hub-origin-ca.pem
if real_out=$(TUNNEL_TOKEN=invalid TUNNEL_ORIGIN_CA_PEM=c TUNNEL_POST_QUANTUM=true \
    /usr/local/bin/start-tunnel 2>&1); then
    echo "real cloudflared unexpectedly exited 0 for invalid token" >&2
    printf '%s\\n' "$real_out" >&2
    exit 1
fi
printf '%s\\n' "$real_out" | grep -q 'Provided Tunnel token is not valid.'

stub=$(mktemp -d)
trap 'rm -rf "$stub" /tmp/hub-origin-ca.pem' EXIT
cat > "$stub/cloudflared" <<'EOF'
#!/bin/sh
printf 'argv=%s\npq=%s\nca=%s\nmode=%s\n' \
    "$*" "${TUNNEL_POST_QUANTUM-UNSET}" "${TUNNEL_ORIGIN_CA_PEM-UNSET}" \
    "$(stat -c %a /tmp/hub-origin-ca.pem)"
EOF
chmod +x "$stub/cloudflared"

check_ok() {
    expected=$1
    shift
    rm -f /tmp/hub-origin-ca.pem
    out=$(PATH="$stub:$PATH" env "$@" TUNNEL_TOKEN=t TUNNEL_ORIGIN_CA_PEM=c /usr/local/bin/start-tunnel)
    test "$out" = "$(printf 'argv=%s\npq=UNSET\nca=UNSET\nmode=600' "$expected")"
}

check_bad() {
    rm -f /tmp/hub-origin-ca.pem
    err=$(PATH="$stub:$PATH" env "$1" TUNNEL_TOKEN=t TUNNEL_ORIGIN_CA_PEM=c /usr/local/bin/start-tunnel 2>&1) && {
        echo "start-tunnel unexpectedly accepted $1" >&2
        exit 1
    }
    test "$err" = "Set TUNNEL_POST_QUANTUM to true or false."
    test ! -e /tmp/hub-origin-ca.pem
}

check_ok "tunnel --no-autoupdate --loglevel fatal run" -u TUNNEL_POST_QUANTUM
check_ok "tunnel --no-autoupdate --loglevel fatal run" TUNNEL_POST_QUANTUM=false
check_ok "tunnel --no-autoupdate --loglevel fatal --post-quantum run" TUNNEL_POST_QUANTUM=true
check_bad "TUNNEL_POST_QUANTUM=invalid"
check_bad "TUNNEL_POST_QUANTUM="
"""


def check_runtime_image(image: str) -> None:
    version = check_version_consistency(ROOT)
    label = capture(
        "docker", "image", "inspect", "--format",
        '{{ index .Config.Labels "org.opencontainers.image.version" }}', image,
    )
    if label.returncode != 0 or label.stdout != f"{version}\n":
        raise GateFailure(f"expected OCI version {version} on {image}, got {label.stdout!r}")
    probe = capture(
        "docker", "run", "--rm", "--network", "none",
        "--entrypoint", "/bin/sh", image, "-c", RUNTIME_IMAGE_CHECK, "sh", version,
    )
    if probe.returncode != 0:
        raise GateFailure(f"runtime image check failed on {image}:\n{probe.stdout}")
    print(f"PASS: {image} version label, binary ({version}) and runtime hygiene verified", flush=True)


def check_cutover_image(image: str) -> None:
    version = check_version_consistency(ROOT)
    probe = capture(
        "docker", "run", "--rm", "--network", "none",
        "--entrypoint", "/bin/sh", image, "-c", CUTOVER_IMAGE_CHECK, "sh", version,
    )
    if probe.returncode != 0:
        raise GateFailure(f"cutover image check failed on {image}:\n{probe.stdout}")
    print(f"PASS: {image} carries newt-hub {version} and newt-hub-migrate", flush=True)


def check_entrypoint_signals(image: str) -> None:
    """As PID 1, the entrypoint must stop its Hub on SIGTERM and pass on its exit status.

    A PID 1 without a handler ignores SIGTERM, so a stop would wait for the kill
    (exit 137). A stub with no handler stands in for the Hub, which has none.
    """
    environment = [
        f"--env={name}={value}" for name, value in (
            ("HUB_DATASET", "synthetic"), ("HUB_DATABASE_URL", "unused"),
            ("HUB_ORIGIN", "https://hub.example.com"), ("HUB_TUNNEL_HOST", "hub.example.com"),
            ("HUB_TLS_CERT_PEM", "unused"), ("HUB_TLS_KEY_PEM", "unused"),
        )
    ]
    with tempfile.TemporaryDirectory(prefix="newt-hub-stub-") as name:
        stub = Path(name) / "newt-hub"
        stub.write_text(
            "#!/bin/sh\n"
            "[ -n \"$STUB_EXIT\" ] && exit \"$STUB_EXIT\"\n"
            "touch /run/hub/stub-ready\n"
            "exec sleep infinity\n"
        )
        stub.chmod(0o755)
        base = ["docker", "run", "--network", "none", "--tmpfs", "/data",
                "-v", f"{stub}:/usr/local/bin/newt-hub:ro", *environment]
        failed = capture(*base, "--rm", "--env=STUB_EXIT=3", image)
        if failed.returncode != 3:
            raise GateFailure(f"entrypoint exited {failed.returncode}, not the Hub's 3:\n{failed.stdout}")
        container = capture(*base, "--detach", image).stdout.strip()
        try:
            for _ in range(100):
                if capture("docker", "exec", container, "test", "-e", "/run/hub/stub-ready").returncode == 0:
                    break
                time.sleep(0.1)
            else:
                raise GateFailure("the stub Hub never started")
            capture("docker", "stop", "--time", "10", container)
            status = capture("docker", "inspect", "--format", "{{.State.ExitCode}}", container).stdout.strip()
        finally:
            capture("docker", "rm", "--force", container)
    if status != "0":
        raise GateFailure(f"entrypoint exited {status} on SIGTERM, not 0")
    print(f"PASS: {image} entrypoint stops its Hub on SIGTERM and passes on its exit status", flush=True)


def check_tunnel_image(image: str) -> None:
    probe = capture(
        "docker", "run", "--rm", "--network", "none",
        "--entrypoint", "/bin/sh", image, "-c", TUNNEL_IMAGE_CHECK,
    )
    if probe.returncode != 0:
        raise GateFailure(f"tunnel image check failed on {image}:\n{probe.stdout}")
    print(f"PASS: {image} start-tunnel verified for default, --post-quantum and invalid TUNNEL_POST_QUANTUM", flush=True)


# Production feature isolation


def production_violations(tree: str) -> list[str]:
    """Return every test-only feature or package in the server's normal graph.

    `tree` is `cargo tree --prefix none --format '{p}|{f}'` output.
    """
    violations = []
    protocol_seen = False
    for line in tree.splitlines():
        package, _, features = line.partition("|")
        name = package.split(" ", 1)[0]
        if name in TEST_ONLY_PACKAGES:
            violations.append(f"test-only package {name} is in the production graph")
        if name in SQLITE_PACKAGES:
            violations.append(f"SQLite package {name} is in the production graph")
        if name == SERVER:
            violations += [
                f"{SERVER} feature {feature} is enabled in production"
                for feature in sorted(set(filter(None, features.split(","))) - SERVER_FEATURES)
            ]
        if name == PROTOCOL:
            protocol_seen = True
            enabled = set(filter(None, features.split(",")))
            violations += [
                f"{PROTOCOL} feature {feature} is enabled in production"
                for feature in sorted(enabled - PRODUCTION_FEATURES)
            ]
    if not protocol_seen:
        # Fail closed: an unparsable tree must not pass as a clean one.
        violations.append(f"{PROTOCOL} is missing from the production graph")
    return violations


def server_production_tree(workspace: Path, locked: tuple[str, ...] = LOCKED) -> str:
    # Normal edges only: dev-dependencies and their features never ship.
    result = capture(
        *CARGO, "tree", *locked, "-p", SERVER, "-e", "normal",
        "--prefix", "none", "--format", "{p}|{f}", cwd=workspace,
    )
    if result.returncode != 0:
        raise GateFailure(f"cargo tree failed\n{result.stdout}")
    return result.stdout


def check_production_features() -> None:
    violations = production_violations(server_production_tree(ROOT))
    if violations:
        raise GateFailure("production feature isolation:\n  " + "\n  ".join(violations))
    print(f"PASS: {SERVER} resolves only {', '.join(sorted(PRODUCTION_FEATURES))}", flush=True)


def production_features_control() -> None:
    """Prove the guard notices a test-only feature reaching the server, from
    the protocol or from a feature of the server's own."""
    with workspace_copy() as copy:
        manifest = copy / "crates/hub-server/Cargo.toml"
        text = manifest.read_text()
        if text.count(SERVER_PROTOCOL_FEATURES) != 1 or "[features]" in text:
            raise GateFailure(f"control no longer targets the server's {PROTOCOL} features")
        text = text.replace(
            SERVER_PROTOCOL_FEATURES, 'features = ["client-crypto", "host-verify", "test-faults"]')
        manifest.write_text(text + '\n[features]\ndefault = ["test-faults"]\ntest-faults = []\n')
        violations = production_violations(server_production_tree(copy))
    expected = [f"{SERVER} feature test-faults is enabled in production",
                f"{PROTOCOL} feature test-faults is enabled in production"]
    if violations != expected:
        raise GateFailure(f"production feature guard missed an injected test-faults feature: {violations}")
    print("PASS: production feature guard detected injected server and protocol test-faults features", flush=True)


def sqlite_isolation_control() -> None:
    """Prove the guard notices SQLite reaching the server: the migration
    tool's own pin, added to the server's dependencies."""
    with workspace_copy() as copy:
        manifest = copy / "crates/hub-server/Cargo.toml"
        text = manifest.read_text()
        if text.count("\n[dependencies]\n") != 1:
            raise GateFailure("control no longer targets the server's dependencies")
        manifest.write_text(text.replace("\n[dependencies]\n", f"\n[dependencies]\n{SERVER_SQLITE_DEPENDENCY}\n"))
        # The copy's lock gains the edge; every package is already pinned.
        violations = production_violations(server_production_tree(copy, ("--offline",)))
    expected = [f"SQLite package {name} is in the production graph" for name in ("rusqlite", "libsqlite3-sys")]
    if violations != expected:
        raise GateFailure(f"production graph guard missed an injected rusqlite: {violations}")
    print("PASS: production graph guard detected an injected rusqlite", flush=True)


# Embedded no_std / allocator-free build

PROBE_MANIFEST = """\
[package]
name = "newt-hub-embedded-probe"
version = "0.0.0"
edition = "2024"
publish = false

[lib]
crate-type = ["staticlib"]
path = "lib.rs"

[dependencies]
newt-hub-protocol = {{ path = "{protocol}", default-features = false }}

[features]
client-crypto = ["newt-hub-protocol/client-crypto"]
sdk-crypto = ["newt-hub-protocol/sdk-crypto"]

[workspace]
"""

# A staticlib has no global allocator, so rustc rejects the link if any crate
# in the protocol's graph depends on `alloc`; the target has no `std` at all.
PROBE_SOURCE = """\
#![no_std]
pub use newt_hub_protocol;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
"""


def embedded_probe(workspace: Path, features: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    """Link the protocol crate into a firmware-shaped image for the reader's target."""
    with tempfile.TemporaryDirectory(prefix="newt-hub-probe-") as name:
        probe = Path(name)
        protocol = (workspace / "crates/hub-protocol").as_posix()
        (probe / "Cargo.toml").write_text(PROBE_MANIFEST.format(protocol=protocol))
        (probe / "lib.rs").write_text(PROBE_SOURCE)
        # The probe is its own root, so `--locked` cannot hold; starting from
        # the workspace lockfile keeps every shared dependency at its pin.
        shutil.copyfile(workspace / "Cargo.lock", probe / "Cargo.lock")
        pin_toolchain(probe)
        command = [
            *CARGO, "build", "--offline", "--target", EMBEDDED_TARGET,
            "--target-dir", str(ROOT / "target/embedded-probe"),
        ]
        if features:
            command += ["--features", ",".join(features)]
        print("$", " ".join(command), f"(probe of {protocol})", flush=True)
        return capture(*command, cwd=probe)


def check_embedded() -> None:
    for features in EMBEDDED_FEATURE_SETS:
        result = embedded_probe(ROOT, features)
        label = ",".join(features) or "no default features"
        if result.returncode != 0:
            raise GateFailure(f"embedded {EMBEDDED_TARGET} build ({label}) failed\n{result.stdout}")
        print(f"PASS: {PROTOCOL} ({label}) links on {EMBEDDED_TARGET} without std or alloc", flush=True)


def embedded_controls() -> None:
    """Prove the probe rejects a protocol crate that pulls in alloc or std."""
    for crate, expected in (("alloc", ALLOCATOR_ERROR), ("std", STD_ERROR)):
        with workspace_copy() as copy:
            with (copy / "crates/hub-protocol/src/lib.rs").open("a") as lib:
                lib.write(f"\nextern crate {crate};\n")
            result = embedded_probe(copy, ())
        if result.returncode == 0 or expected not in result.stdout:
            raise GateFailure(f"embedded probe accepted an injected `extern crate {crate}`\n{result.stdout}")
        print(f"PASS: embedded probe rejected an injected `extern crate {crate}`", flush=True)


# Suites


def quick() -> None:
    check_version_consistency(ROOT)
    print("PASS: Commitizen, Cargo and Dockerfile versions match", flush=True)
    run(sys.executable, ROOT / "tools/test_check.py")
    run(sys.executable, ROOT / "tools/rust_health.py")
    run(*CARGO, "fmt", "--all", "--check")
    run(*CARGO, "clippy", *LOCKED, "--workspace", "--all-targets", "--all-features", "--", "-D", "warnings")
    # Clippy runs the full compiler check, so one pass per set covers both.
    for features in PROTOCOL_FEATURE_SETS:
        run(*CARGO, "clippy", *LOCKED, "-p", PROTOCOL, "--all-targets", *features, "--", "-D", "warnings")
    check_embedded()
    embedded_controls()
    check_production_features()
    production_features_control()
    sqlite_isolation_control()


def tests() -> None:
    run(sys.executable, ROOT / "tools/rust_health_test.py")
    run(*CARGO, "test", *LOCKED, "--workspace", "--all-features")


def controls() -> None:
    started = time.monotonic()
    for script in CONTROL_SCRIPTS:
        with timed(script):
            run(sys.executable, ROOT / script)
    print(f"mutation controls: full suite took {time.monotonic() - started:.0f}s", flush=True)


def build_backup_image() -> None:
    run("docker", "build", "--build-arg", "HUB_IMAGE_STAGE=backup", "--tag", BACKUP_IMAGE, ".")


def backup_test_command(case: str = "all", script: Path | None = None) -> tuple[str, ...]:
    mounts = [
        f"{ROOT / 'tools/test-backup.sh'}:/test-backup.sh:ro",
        f"{ROOT / 'tools/dev-tls.sh'}:/dev-tls.sh:ro",
    ]
    if script is not None:
        mounts.append(f"{script}:/usr/local/bin/backup.sh:ro")
    return (
        "docker", "run", "--rm", "--network", "none", "--user", "postgres",
        *(arg for mount in mounts for arg in ("-v", mount)),
        "--entrypoint", "/bin/bash", BACKUP_IMAGE, "/test-backup.sh", case,
    )


def build_sqlite_tools_image() -> None:
    """Build the SQLite Hub image's tools, without the Hub, to test the cutover snapshot.

    The last SQLite builds were the runtime stage's Debian base with Debian's
    sqlite3, curl and util-linux and the pinned age the backup image carries.
    """
    base = re.search(
        r"^FROM (debian:bookworm-slim@sha256:[0-9a-f]{64}) AS runtime$",
        (ROOT / "Dockerfile").read_text(), re.MULTILINE,
    )
    if not base:
        raise GateFailure("Dockerfile: runtime stage base image not found")
    dockerfile = (
        f"FROM {base[1]}\n"
        "RUN apt-get update && apt-get install -y --no-install-recommends"
        " ca-certificates curl sqlite3 util-linux && rm -rf /var/lib/apt/lists/*\n"
        f"COPY --from={BACKUP_IMAGE} /usr/local/bin/age /usr/local/bin/age-keygen /usr/local/bin/\n"
    )
    print("$ docker build --tag", SQLITE_TOOLS_IMAGE, "- (SQLite Hub tools)", flush=True)
    subprocess.run(("docker", "build", "--tag", SQLITE_TOOLS_IMAGE, "-"), input=dockerfile, text=True, check=True)


def cutover_snapshot_test_command(case: str = "all", script: Path | None = None) -> tuple[str, ...]:
    helper = script or ROOT / "deploy/sqlite-cutover-snapshot.sh"
    return (
        "docker", "run", "--rm", "--network", "none",
        "-v", f"{ROOT / 'tools/test-cutover-snapshot.sh'}:/test-cutover-snapshot.sh:ro",
        "-v", f"{helper}:/sqlite-cutover-snapshot.sh:ro",
        "--entrypoint", "/bin/bash", SQLITE_TOOLS_IMAGE, "/test-cutover-snapshot.sh", case,
    )


def container() -> None:
    run(sys.executable, ROOT / "tools/test_railway_iac.py")
    run("docker", "build", "--target", "verify", "--tag", "newt-hub:verify", ".")
    # test-compose.sh seeds and probes through the newt-hub:verify image.
    run("tools/test-compose.sh")
    run("docker", "build", "--tag", "newt-hub:runtime", ".")
    check_runtime_image("newt-hub:runtime")
    run(
        "docker", "run", "--rm", "--network", "none", "--tmpfs", "/data",
        "-v", f"{ROOT / 'tools/test-start-hub.sh'}:/test-start-hub.sh:ro",
        "--entrypoint", "/bin/bash", "newt-hub:runtime", "/test-start-hub.sh",
    )
    check_entrypoint_signals("newt-hub:runtime")
    run("docker", "build", "--build-arg", "HUB_IMAGE_STAGE=cutover", "--tag", "newt-hub:cutover", ".")
    check_cutover_image("newt-hub:cutover")
    build_backup_image()
    schedule = capture("docker", "image", "inspect", "--format", "{{json .Config.Cmd}}", BACKUP_IMAGE)
    if schedule.returncode != 0 or schedule.stdout.strip() != '["schedule"]':
        raise GateFailure(f"Railway backup image does not default to schedule:\n{schedule.stdout}")
    run(*backup_test_command())
    build_sqlite_tools_image()
    run(*cutover_snapshot_test_command())
    run("docker", "build", "--tag", "newt-hub-db:ci", "deploy/db")
    run("bash", "tools/test-railway-db.sh")
    run("docker", "build", "--tag", "newt-hub-tunnel:ci", "deploy/tunnel")
    check_tunnel_image("newt-hub-tunnel:ci")


SUITES = {"quick": quick, "tests": tests, "controls": controls, "container": container}

TIMINGS: list[tuple[str, float]] = []


@contextmanager
def timed(label: str) -> Iterator[None]:
    started = time.monotonic()
    try:
        yield
    finally:
        TIMINGS.append((label, time.monotonic() - started))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--suite", choices=(*SUITES, "all"), default="all")
    suite = parser.parse_args(argv).suite
    names = list(SUITES) if suite == "all" else [suite]
    try:
        for name in names:
            print(f"== {name}", flush=True)
            with timed(f"suite {name}"):
                SUITES[name]()
    except (GateFailure, subprocess.CalledProcessError) as error:
        print(f"FAIL: {error}", file=sys.stderr, flush=True)
        return 1
    finally:
        for label, seconds in TIMINGS:
            print(f"{seconds:8.0f}s  {label}", flush=True)
    print(f"PASS: {suite}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
