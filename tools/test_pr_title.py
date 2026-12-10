#!/usr/bin/env python3
"""Focused unit tests for tools/pr_title.py, its lockfile, and its workflow."""

import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import unittest
from unittest import mock

try:
    import yaml
except ImportError:
    yaml = None

# Keep tests read-only: no __pycache__ beside the tools.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import pr_title  # noqa: E402

HAS_COMMITIZEN = importlib.util.find_spec("commitizen") is not None

_PIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9._+-]+$")
_HASH_RE = re.compile(r"^--hash=sha256:[0-9a-f]{64}$")
_SHA_ACTION_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def _logical_requirements(text: str) -> list[str]:
    entries: list[str] = []
    parts: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not parts and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            parts.append(stripped[:-1].strip())
        else:
            parts.append(stripped)
            entries.append(" ".join(parts))
            parts = []
    if parts:
        raise AssertionError("dangling line continuation at end of lockfile")
    return entries


class LockfileIntegrityTests(unittest.TestCase):
    def test_every_package_has_exact_pin_and_sha256_hashes(self) -> None:
        entries = _logical_requirements(pr_title.LOCKFILE.read_text(encoding="utf-8"))
        self.assertTrue(entries)
        seen_names: set[str] = set()
        for entry in entries:
            with self.subTest(entry=entry.split()[0]):
                tokens = entry.split()
                spec, options = tokens[0], tokens[1:]
                self.assertRegex(spec, _PIN_RE)
                name = re.sub(r"[-_.]+", "-", spec.partition("==")[0]).lower()
                self.assertNotIn(name, seen_names)
                seen_names.add(name)
                self.assertTrue(options, f"missing --hash=sha256: for {spec}")
                for option in options:
                    self.assertRegex(option, _HASH_RE)
        self.assertIn("commitizen", seen_names)


class TitleShapeAndEnvTests(unittest.TestCase):
    def test_rejects_empty_multiline_control_format_and_padded_titles(self) -> None:
        bad_titles = [
            "",
            "   ",
            "feat(server): valid line\nsecond line",
            "feat(server): valid line\n\nsecond paragraph",
            "feat(server): valid line\rsecond line",
            "feat(server): valid line\u2028second line",
            "feat(server): null\x00byte",
            "feat(server): escape\x1b[31mred",
            "feat(server): c1\u0090control",
            "feat(server): bidi\u202eoverride",
            " feat(server): leading space",
            "feat(server): trailing space ",
        ]
        for title in bad_titles:
            with self.subTest(title=title):
                with self.assertRaises(ValueError):
                    pr_title.check_title_shape(title)

    def test_main_reads_env_and_passes_injection_shaped_title_without_shell(self) -> None:
        injection_title = 'feat(server): quote $(touch /tmp/should-not-run) `id` ; "x" \'y\''
        with mock.patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run_mock:
            self.assertEqual(pr_title.main(env={"PR_TITLE": injection_title}), 0)

        run_mock.assert_called_once()
        command = run_mock.call_args.args[0]
        kwargs = run_mock.call_args.kwargs
        self.assertFalse(kwargs.get("shell", False))
        self.assertEqual(kwargs.get("stdin"), subprocess.DEVNULL)
        self.assertIn("--allowed-prefixes", command)
        self.assertEqual(command[-1], f"--message={injection_title}")

    def test_main_fails_cleanly_when_env_missing_or_malformed(self) -> None:
        self.assertEqual(pr_title.main(env={}), 1)
        self.assertEqual(pr_title.main(env={"PR_TITLE": ""}), 1)
        self.assertEqual(pr_title.main(env={"PR_TITLE": "feat: line1\nline2"}), 1)


@unittest.skipUnless(HAS_COMMITIZEN, "pinned Commitizen venv not active in this interpreter")
class LiveCommitizenTests(unittest.TestCase):
    def test_valid_conventional_commit_titles_pass(self) -> None:
        valid_titles = [
            "ci: validate pull request titles",
            "ci: validate pull request titles with pinned Commitizen",
            "feat(server): add --version flag",
            "fix(protocol)!: enforce nonce length bound",
            "docs: update security policy",
            'fix(ci): handle $(id) `uname` ; "quotes" literally',
        ]
        for title in valid_titles:
            with self.subTest(title=title):
                self.assertEqual(pr_title.main(env={"PR_TITLE": title}), 0)

    def test_invalid_titles_fail_cleanly(self) -> None:
        invalid_titles = [
            "Update README",
            "",
            "   ",
            "feat(server): add flag\n\nwith body",
            "feat(server): add flag\nsecond line",
            "feat(server): c1\u0090control",
            "feat(server): bidi\u202eoverride",
            "--help",
            "--version",
            "$(id)",
            "Merge pull request #1 from example/branch",
            "fixup! feat(server): add --version flag",
            "FEAT: uppercase type",
        ]
        for title in invalid_titles:
            with self.subTest(title=title):
                self.assertEqual(pr_title.main(env={"PR_TITLE": title}), 1)


class WorkflowSafetyTests(unittest.TestCase):
    @unittest.skipIf(yaml is None, "PyYAML not installed in this interpreter")
    def test_workflow_parses_and_enforces_minimal_permissions_pins_and_env_passing(self) -> None:
        workflow_text = (pr_title.ROOT / ".github/workflows/pr-title.yml").read_text(encoding="utf-8")
        workflow = yaml.safe_load(workflow_text)
        self.assertIsInstance(workflow, dict)

        # YAML 1.1 parses bare `on:` as boolean True.
        triggers = workflow.get("on", workflow.get(True))
        self.assertIsInstance(triggers, dict)
        pr_trigger = triggers["pull_request"]
        self.assertEqual(pr_trigger["branches"], ["main"])
        self.assertEqual(set(pr_trigger["types"]), {"opened", "synchronize", "reopened", "edited"})

        self.assertEqual(workflow.get("permissions"), {"contents": "read"})
        jobs = workflow["jobs"]
        self.assertEqual(list(jobs.keys()), ["pr-title"])
        job = jobs["pr-title"]
        self.assertEqual(job["name"], "pr-title")
        self.assertEqual(job["runs-on"], "ubuntu-24.04")
        self.assertNotIn("permissions", job)

        steps = job["steps"]
        uses_steps = [step["uses"] for step in steps if "uses" in step]
        self.assertTrue(uses_steps)
        for action in uses_steps:
            self.assertRegex(action, _SHA_ACTION_RE)

        # Never interpolate GitHub expressions into any `run:` block.
        run_blocks = [step["run"] for step in steps if "run" in step]
        self.assertTrue(run_blocks)
        for script in run_blocks:
            self.assertNotIn("${{", script)

        install_runs = [s for s in run_blocks if "commitizen-requirements.txt" in s]
        self.assertEqual(len(install_runs), 1)
        for flag in ("--require-hashes", "--no-deps", "--only-binary=:all:"):
            self.assertIn(flag, install_runs[0])

        title_expr = "${{ github.event.pull_request.title }}"
        title_env_steps = [
            step for step in steps
            if isinstance(step.get("env"), dict) and step["env"].get("PR_TITLE") == title_expr
        ]
        self.assertEqual(len(title_env_steps), 1)
        self.assertEqual(workflow_text.count(title_expr), 1)


if __name__ == "__main__":
    unittest.main()
