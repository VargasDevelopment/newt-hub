#!/usr/bin/env python3
"""Unit tests for the pure parts of tools/check.py.

The live negative controls (an injected test-faults feature, and injected
`extern crate alloc`/`std` in the embedded probe) run in `check.py --suite quick`.
"""

from pathlib import Path
import sys
import tempfile
import tomllib
import unittest

# Keep the gate read-only: no __pycache__ beside the tools.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402

PROTOCOL_LINE = "newt-hub-protocol v0.0.0 (/src/crates/hub-protocol)|{}"
SERVER_LINE = "newt-hub-server v0.0.0 (/src/crates/hub-server)|"


def tree(*lines: str) -> str:
    return "\n".join((SERVER_LINE, *lines, "tokio v1.54.1|net,rt-multi-thread")) + "\n"


class VersionConsistency(unittest.TestCase):
    def test_each_version_source_must_agree(self) -> None:
        sources = {
            ".cz.toml": '[tool.commitizen]\nversion = "{}"\n',
            "crates/hub-protocol/Cargo.toml": '[package]\nversion = "{}"\n',
            "crates/hub-server/Cargo.toml": '[package]\nversion = "{}"\n',
            "Dockerfile": "ARG HUB_VERSION={}\n",
        }
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            for name, template in sources.items():
                path = workspace / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(template.format("1.2.3"))

            self.assertEqual(check.check_version_consistency(workspace), "1.2.3")
            for name, template in sources.items():
                with self.subTest(source=name):
                    path = workspace / name
                    path.write_text(template.format("1.2.4"))
                    with self.assertRaisesRegex(check.GateFailure, "version mismatch:") as failure:
                        check.check_version_consistency(workspace)
                    self.assertIn(f"{name}: 1.2.4", str(failure.exception))
                    path.write_text(template.format("1.2.3"))


class ProductionViolations(unittest.TestCase):
    def test_the_shipped_feature_set_is_clean(self) -> None:
        self.assertEqual(check.production_violations(tree(PROTOCOL_LINE.format("client-crypto,default,host-verify"))), [])

    def test_each_test_only_feature_is_reported(self) -> None:
        for feature in ("sdk-crypto", "test-faults", "reviewed-ca-date-exception", "crypto-vectors"):
            with self.subTest(feature):
                violations = check.production_violations(tree(PROTOCOL_LINE.format(f"client-crypto,{feature}")))
                self.assertEqual(violations, [f"newt-hub-protocol feature {feature} is enabled in production"])

    def test_a_server_feature_is_reported(self) -> None:
        server = SERVER_LINE + "default,test-faults"
        violations = check.production_violations(
            "\n".join((server, PROTOCOL_LINE.format("client-crypto,default,host-verify"))))
        self.assertEqual(violations, ["newt-hub-server feature test-faults is enabled in production"])

    def test_the_differential_hpke_crate_is_reported(self) -> None:
        violations = check.production_violations(tree(PROTOCOL_LINE.format("client-crypto"), "hpke v0.15.1|aes,x25519"))
        self.assertEqual(violations, ["test-only package hpke is in the production graph"])

    def test_sqlite_is_reported(self) -> None:
        violations = check.production_violations(
            tree(PROTOCOL_LINE.format("client-crypto"), "rusqlite v0.41.1|bundled", "libsqlite3-sys v0.39.1|bundled"))
        self.assertEqual(violations, ["SQLite package rusqlite is in the production graph",
                                      "SQLite package libsqlite3-sys is in the production graph"])

    def test_a_tree_without_the_protocol_fails_closed(self) -> None:
        self.assertEqual(check.production_violations(""), ["newt-hub-protocol is missing from the production graph"])


class Coverage(unittest.TestCase):
    def test_the_matrix_builds_every_declared_protocol_feature(self) -> None:
        manifest = tomllib.loads((check.ROOT / "crates/hub-protocol/Cargo.toml").read_text())
        declared = set(manifest["features"]) - {"default"}
        built = {args[2] for args in check.PROTOCOL_FEATURE_SETS if len(args) == 3}
        self.assertEqual(built, declared)
        self.assertIn(("--no-default-features",), check.PROTOCOL_FEATURE_SETS)
        self.assertIn(("--all-features",), check.PROTOCOL_FEATURE_SETS)


if __name__ == "__main__":
    unittest.main()
