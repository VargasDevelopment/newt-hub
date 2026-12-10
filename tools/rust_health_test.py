#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Focused self-tests and meta negative controls for tools/rust_health.py.

One clean fixture passes every check. Each negative fixture fails ONLY its own
check, and the meta negative control removes that check and requires the
fixture to pass, proving every check is independently active.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
import contextlib
import copy
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rust_health  # noqa: E402
from rust_health import (  # noqa: E402
    BASELINE,
    BASELINE_LIST_KEYS,
    CHECKS,
    ROOT,
    Baseline,
    _raised,
    baseline_from,
    main,
    measure,
    run_checks,
    size_warnings,
    write_baseline,
)

Mutation = Callable[[Path], None]


def manifest(name: str, *dependencies: str) -> str:
    lines = [
        f'[package]\nname = "fx-{name}"\nversion = "0.0.0"\nedition = "2024"\n\n[dependencies]'
    ]
    return '\n'.join([*lines, *(f'fx-{dep} = {{ path = "../{dep}" }}' for dep in dependencies)]) + '\n'


PROTO_LIB = '''#![no_std]
#![deny(unsafe_code)]
//! Text is not code: unsafe { x.unwrap() } alloc::vec::Vec and todo!() in docs.
mod sdk;
#[cfg(any(test, feature = "crypto-vectors"))]
pub mod vectors;

use core::{alloc::Layout, fmt};

pub fn layout_size() -> usize {
    let _ = fmt::Error;
    let _quoted = "panic!(\\"unsafe {}\\") .unwrap() extern crate alloc; #[ignore]";
    let _raw = r#"todo!() " .expect( alloc::string::String"#;
    let _brace = '{';
    Layout::new::<u8>().size()
}

#[cfg(test)]
mod helpers;

#[cfg(test)]
mod tests {
    #[test]
    fn parses() {
        super::layout_size();
        Some(1u8).unwrap();
        panic!("only in tests");
    }
}
'''

SDK_RS = '''// SAFETY: C shim matches signature.
unsafe extern "C" {
    fn c_value() -> u8;
}

pub fn value() -> u8 {
    // SAFETY: c_value has no preconditions.
    unsafe { c_value() }
}
'''

VECTORS_RS = '''pub fn check() -> u8 {
    Some(1u8).unwrap()
}
'''

SRV_LIB = '''#![forbid(unsafe_code)]

#[allow(dead_code)]
fn seeded_allowed() {}

pub fn serve() -> u8 {
    Some(1u8).unwrap()
}
'''

SRV_MAIN = '''#![forbid(unsafe_code)]

fn main() {}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "child process helper"]
    fn child_helper() {}
}
'''

SRV_EXAMPLE = '''fn main() {
    Some(1u8).expect("example only");
}
'''

INTEGRATION_TEST = '''#[test]
#[ignore = "timing benchmark"]
fn slow_bench() {}
'''

LOCK_BASE = '''version = 4

[[package]]
name = "fx-proto"
version = "0.0.0"

[[package]]
name = "fx-srv"
version = "0.0.0"

[[package]]
name = "pinned-dep"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
'''

FIXTURE = {
    'Cargo.toml': '[workspace]\nmembers = ["crates/proto", "crates/srv"]\n',
    'Cargo.lock': LOCK_BASE,
    'crates/proto/Cargo.toml': manifest('proto'),
    'crates/proto/src/lib.rs': PROTO_LIB,
    'crates/proto/src/sdk.rs': SDK_RS,
    'crates/proto/src/vectors.rs': VECTORS_RS,
    'crates/proto/src/helpers.rs': 'pub fn helper() -> u8 { None.unwrap() }\n',
    'crates/srv/Cargo.toml': manifest('srv', 'proto'),
    'crates/srv/src/lib.rs': SRV_LIB,
    'crates/srv/src/main.rs': SRV_MAIN,
    'crates/srv/examples/tool/main.rs': SRV_EXAMPLE,
    'crates/srv/tests/integration.rs': INTEGRATION_TEST,
}

POLICY = Baseline(
    line_limit=500,
    unsafe_allowed_files=['crates/proto/src/sdk.rs'],
    test_support_paths=['crates/proto/src/vectors.rs'],
    no_alloc_crates=['crates/proto'],
    allowed_crate_edges=['crates/srv -> crates/proto'],
    external_packages=[],
    ignored_tests=[],
    files={},
    non_production_files={},
)


def write(path: str, text: str) -> Mutation:
    def apply(root: Path) -> None:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    return apply


def append(path: str, text: str) -> Mutation:
    return lambda root: (root / path).write_text((root / path).read_text() + text)


def replace(path: str, old: str, new: str) -> Mutation:
    def apply(root: Path) -> None:
        text = (root / path).read_text()
        assert old in text, f'{old!r} not found in {path}'
        (root / path).write_text(text.replace(old, new, 1))

    return apply


DOCUMENTED_READ = (
    'pub fn read(p: *const u8) -> u8 {\n'
    '    // SAFETY: callers pass a valid pointer.\n'
    '    unsafe { *p }\n'
    '}\n'
)
NEW_UNWRAP = append('crates/srv/src/lib.rs', 'pub fn first(v: &[u8]) -> u8 { *v.first().unwrap() }\n')

NEGATIVE: dict[str, tuple[str, Mutation]] = {
    'more unsafe in allowed sdk file': ('unsafe', append('crates/proto/src/sdk.rs', DOCUMENTED_READ)),
    'unsafe in existing file outside sdk': ('unsafe_boundary', append('crates/proto/src/lib.rs', DOCUMENTED_READ)),
    'unsafe in new file outside sdk': ('unsafe_boundary', write('crates/proto/src/raw.rs', DOCUMENTED_READ)),
    'unsafe in example outside sdk': ('unsafe_boundary', append('crates/srv/examples/tool/main.rs', DOCUMENTED_READ)),
    'unsafe inside #[cfg(test)] outside sdk': (
        'unsafe_boundary',
        append('crates/proto/src/lib.rs', '\n#[cfg(test)]\nmod sneak {\n    ' + DOCUMENTED_READ + '}\n'),
    ),
    'unsafe inside test-only module outside sdk': (
        'unsafe_boundary',
        append('crates/proto/src/helpers.rs', DOCUMENTED_READ),
    ),
    'undocumented unsafe in sdk': (
        'unsafe_undocumented',
        replace('crates/proto/src/sdk.rs', '// SAFETY: c_value has no preconditions.\n', ''),
    ),
    'missing forbid(unsafe_code) in srv lib': (
        'forbid_unsafe',
        replace('crates/srv/src/lib.rs', '#![forbid(unsafe_code)]\n', ''),
    ),
    'missing forbid(unsafe_code) in srv main': (
        'forbid_unsafe',
        replace('crates/srv/src/main.rs', '#![forbid(unsafe_code)]\n', ''),
    ),
    'conditional cfg_attr forbid(unsafe_code) is rejected': (
        'forbid_unsafe',
        replace('crates/srv/src/lib.rs', '#![forbid(unsafe_code)]', '#![cfg_attr(all(), forbid(unsafe_code))]'),
    ),
    'nested module forbid(unsafe_code) is rejected': (
        'forbid_unsafe',
        replace('crates/srv/src/lib.rs', '#![forbid(unsafe_code)]', 'mod inner { #![forbid(unsafe_code)] }'),
    ),
    'new #[allow( in production': (
        'suppressions',
        append('crates/proto/src/lib.rs', '#[allow(dead_code)]\nfn unused() {}\n'),
    ),
    'second lint added to existing #[allow(...)]': (
        'suppressions',
        replace('crates/srv/src/lib.rs', '#[allow(dead_code)]', '#[allow(dead_code, clippy::all)]'),
    ),
    'outer #[allow(...)] promoted to crate-wide #![allow(...)]': (
        'suppressions',
        replace('crates/srv/src/lib.rs', '#[allow(dead_code)]', '#![allow(dead_code)]'),
    ),
    'new cfg_attr-wrapped allow in production': (
        'suppressions',
        append('crates/proto/src/lib.rs', '#[cfg_attr(all(), allow(dead_code))]\nfn unused() {}\n'),
    ),
    'new #[expect( in production': (
        'suppressions',
        append('crates/srv/src/lib.rs', '#[expect(dead_code)]\nfn unused() {}\n'),
    ),
    'new cfg_attr-wrapped expect in production': (
        'suppressions',
        append('crates/srv/src/lib.rs', '#[cfg_attr(all(), expect(dead_code))]\nfn unused() {}\n'),
    ),
    'new #[allow( in example': (
        'suppressions',
        append('crates/srv/examples/tool/main.rs', '#[allow(dead_code)]\nfn unused() {}\n'),
    ),
    'new unwrap in production': ('panic_surface', NEW_UNWRAP),
    'new unwrap_err in production': (
        'panic_surface',
        append('crates/srv/src/lib.rs', 'pub fn err(v: Result<(), u8>) -> u8 { v.unwrap_err() }\n'),
    ),
    'path-call Option::unwrap in production': (
        'panic_surface',
        append('crates/proto/src/lib.rs', 'pub fn boom(v: Option<u8>) -> u8 { Option::unwrap(v) }\n'),
    ),
    'new expect in production': (
        'panic_surface',
        append('crates/proto/src/lib.rs', 'pub fn boom() -> u8 { Some(1).expect("boom") }\n'),
    ),
    'new expect_err in production': (
        'panic_surface',
        append('crates/proto/src/lib.rs', 'pub fn err(v: Result<(), u8>) -> u8 { v.expect_err("boom") }\n'),
    ),
    'path-call Result::expect in production': (
        'panic_surface',
        append('crates/proto/src/lib.rs', 'pub fn boom(v: Result<u8, ()>) -> u8 { Result::expect(v, "boom") }\n'),
    ),
    'new panic! in production': (
        'panic_surface',
        append('crates/srv/src/lib.rs', 'pub fn boom() { panic!("boom") }\n'),
    ),
    'new unreachable! in production': (
        'panic_surface',
        append('crates/proto/src/lib.rs', 'pub fn dead() -> ! { unreachable!() }\n'),
    ),
    'new unwrap in non-production vectors': (
        'panic_surface',
        append('crates/proto/src/vectors.rs', 'pub fn extra() -> u8 { Some(2).unwrap() }\n'),
    ),
    'todo! in production': ('banned', append('crates/srv/src/lib.rs', 'pub fn later() { todo!() }\n')),
    'unimplemented! in example': (
        'banned',
        append('crates/srv/examples/tool/main.rs', 'fn later() { unimplemented!() }\n'),
    ),
    'extern crate alloc in no_alloc crate': (
        'no_alloc',
        append('crates/proto/src/lib.rs', 'extern crate alloc;\n'),
    ),
    'alloc:: path in no_alloc crate': (
        'no_alloc',
        append('crates/proto/src/lib.rs', 'use alloc::vec::Vec;\n'),
    ),
    'root ::alloc:: path in no_alloc crate': (
        'no_alloc',
        append('crates/proto/src/lib.rs', 'type Buf = ::alloc::vec::Vec<u8>;\n'),
    ),
    'use ::alloc:: path in no_alloc crate': (
        'no_alloc',
        append('crates/proto/src/lib.rs', 'use ::alloc::vec::Vec;\n'),
    ),
    'return-type ::alloc:: path in no_alloc crate': (
        'no_alloc',
        append('crates/proto/src/lib.rs', 'pub fn v() -> ::alloc::vec::Vec<u8> { loop {} }\n'),
    ),
    'unauthorized crate edge': (
        'crate_edges',
        append('crates/proto/Cargo.toml', 'fx-srv = { path = "../srv" }\n'),
    ),
    'unauthorized external package in Cargo.lock': (
        'externals',
        append(
            'Cargo.lock',
            '\n[[package]]\nname = "unreviewed"\nversion = "0.1.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
        ),
    ),
    'unreasoned bare #[ignore]': (
        'ignored_test_reasons',
        replace('crates/srv/tests/integration.rs', '#[ignore = "timing benchmark"]', '#[ignore]'),
    ),
    'unreasoned cfg_attr-wrapped ignore': (
        'ignored_test_reasons',
        replace('crates/srv/tests/integration.rs', '#[ignore = "timing benchmark"]', '#[cfg_attr(all(), ignore)]'),
    ),
    'blank #[ignore = "  "] reason': (
        'ignored_test_reasons',
        replace('crates/srv/tests/integration.rs', '#[ignore = "timing benchmark"]', '#[ignore = "   "]'),
    ),
    'new reasoned #[ignore] in tests/': (
        'ignored_tests',
        append('crates/srv/tests/integration.rs', '\n#[test]\n#[ignore = "new skip"]\nfn skipped() {}\n'),
    ),
    'new cfg_attr-wrapped reasoned ignore': (
        'ignored_tests',
        append(
            'crates/srv/tests/integration.rs',
            '\n#[test]\n#[cfg_attr(not(feature = "x"), ignore = "new skip")]\nfn skipped() {}\n',
        ),
    ),
    'new reasoned #[ignore] in src/': (
        'ignored_tests',
        append('crates/srv/src/lib.rs', '\n#[cfg(test)]\nmod t {\n    #[test]\n    #[ignore = "skip"]\n    fn s() {}\n}\n'),
    ),
    'duplicate ignored test name in same file': (
        'ignored_tests',
        append(
            'crates/srv/tests/integration.rs',
            '\nmod dup {\n    #[test]\n    #[ignore = "duplicate"]\n    fn slow_bench() {}\n}\n',
        ),
    ),
    'stale test_support_paths entry': (
        'policy_paths',
        lambda root: (root / 'crates/proto/src/vectors.rs').unlink(),
    ),
}


class RustHealthTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix='rust-health-'))
        self.addCleanup(shutil.rmtree, self.directory)
        self.clean = self.directory / 'clean'
        for path, text in FIXTURE.items():
            target = self.clean / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text)
        self.baseline = baseline_from(measure(self.clean), POLICY, record_initial_sizes=True)

    def fixture(self, *mutations: Mutation) -> Path:
        root = Path(tempfile.mkdtemp(dir=self.directory))
        shutil.copytree(self.clean, root, dirs_exist_ok=True)
        for mutate in mutations:
            mutate(root)
        return root

    def test_clean_fixture_passes_and_separates_buckets(self) -> None:
        tree = measure(self.clean)
        self.assertEqual(run_checks(tree, self.baseline), {})
        # Docs, strings, core::alloc::Layout, #[cfg(test)] blocks and test-only files count nothing.
        self.assertEqual(tree.sources['crates/proto/src/lib.rs'].metrics, Counter())
        self.assertEqual(tree.test_only, ['crates/proto/src/helpers.rs'])
        self.assertNotIn('crates/srv/tests/integration.rs', tree.sources)
        self.assertEqual(
            self.baseline['files']['crates/proto/src/sdk.rs'],
            {'unsafe_block': 1, 'unsafe_extern': 1},
        )
        # Non-production bucket tracks vectors.rs and examples/ separately from production.
        self.assertNotIn('crates/proto/src/vectors.rs', self.baseline['files'])
        self.assertNotIn('crates/srv/examples/tool/main.rs', self.baseline['files'])
        self.assertEqual(self.baseline['non_production_files']['crates/proto/src/vectors.rs'], {'unwrap': 1})
        self.assertEqual(self.baseline['non_production_files']['crates/srv/examples/tool/main.rs'], {'expect': 1})
        self.assertEqual(
            self.baseline['ignored_tests'],
            [
                'crates/srv/src/main.rs::child_helper',
                'crates/srv/tests/integration.rs::slow_bench',
            ],
        )

    def test_every_registered_check_has_a_negative_fixture(self) -> None:
        covered = {check for check, _ in NEGATIVE.values()}
        self.assertEqual(covered, set(CHECKS))

    def test_baseline_schema_fields_are_covered_by_raised_guard(self) -> None:
        accounted = set(BASELINE_LIST_KEYS) | {'line_limit', 'files', 'non_production_files'}
        self.assertEqual(accounted, set(Baseline.__annotations__))

    def test_each_negative_fixture_fails_only_its_own_check(self) -> None:
        for name, (check, mutate) in NEGATIVE.items():
            with self.subTest(name):
                self.assertEqual(list(run_checks(measure(self.fixture(mutate)), self.baseline)), [check])

    def test_meta_negative_control_disabling_each_check_passes_its_fixture(self) -> None:
        for name, (check, mutate) in NEGATIVE.items():
            with self.subTest(name):
                remaining = {key: value for key, value in CHECKS.items() if key != check}
                self.assertEqual(run_checks(measure(self.fixture(mutate)), self.baseline, remaining), {})

    def test_misplaced_bucket_entry_fails_policy_paths(self) -> None:
        tree = measure(self.clean)
        wrong = copy.deepcopy(self.baseline)
        wrong['files']['crates/srv/examples/tool/main.rs'] = wrong['non_production_files'].pop(
            'crates/srv/examples/tool/main.rs'
        )
        self.assertIn('policy_paths', run_checks(tree, wrong))

    def test_test_only_scope_reaches_descendants_but_production_wins(self) -> None:
        root = self.fixture()
        helpers = root / 'crates/proto/src/helpers.rs'
        helpers.write_text('#[path = "nested.rs"] mod nested;\n')
        (helpers.parent / 'nested.rs').write_text('pub fn test_only() { None.unwrap(); }\n')
        tree = measure(root)
        self.assertNotIn('crates/proto/src/nested.rs', tree.sources)
        self.assertIn('crates/proto/src/nested.rs', tree.test_only)
        append('crates/proto/src/lib.rs', '\nmod nested;\n')(root)
        tree = measure(root)
        self.assertIn('crates/proto/src/nested.rs', tree.sources)
        self.assertEqual(list(run_checks(tree, self.baseline)), ['panic_surface'])

    def test_unreferenced_module_cycle_remains_production(self) -> None:
        root = self.fixture(
            write('crates/proto/src/left.rs', '#[path = "right.rs"] mod right;\n'),
            write('crates/proto/src/right.rs', '#[path = "left.rs"] mod left;\nfn fail() { None.unwrap(); }\n'),
        )
        tree = measure(root)
        self.assertIn('crates/proto/src/right.rs', tree.sources)
        self.assertEqual(list(run_checks(tree, self.baseline)), ['panic_surface'])

    def test_src_tests_subdir_without_cfg_test_is_not_skipped(self) -> None:
        root = self.fixture(
            write('crates/srv/src/tests/evil.rs', 'pub fn boom() { None.unwrap(); }\n'),
        )
        tree = measure(root)
        self.assertIn('crates/srv/src/tests/evil.rs', tree.sources)
        self.assertEqual(list(run_checks(tree, self.baseline)), ['panic_surface'])

    def test_inline_module_nesting_prevents_test_only_hiding(self) -> None:
        root = self.fixture(
            write('crates/srv/src/outer/inner.rs', 'pub fn boom() { todo!(); }\n'),
            append(
                'crates/srv/src/lib.rs',
                '\npub mod outer { pub mod inner; }\n#[cfg(test)]\n#[path = "outer/inner.rs"]\nmod t;\n',
            ),
        )
        tree = measure(root)
        self.assertIn('crates/srv/src/outer/inner.rs', tree.sources)
        self.assertNotIn('crates/srv/src/outer/inner.rs', tree.test_only)
        self.assertEqual(list(run_checks(tree, self.baseline)), ['banned'])

    def test_workspace_member_outside_crates_dir_is_audited(self) -> None:
        root = self.fixture(
            replace('Cargo.toml', '["crates/proto", "crates/srv"]', '["crates/proto", "crates/srv", "xtask"]'),
            write('xtask/Cargo.toml', manifest('xtask')),
            write('xtask/src/main.rs', 'fn main() { todo!(); }\n'),
        )
        tree = measure(root)
        self.assertIn('xtask/src/main.rs', tree.sources)
        self.assertEqual(sorted(run_checks(tree, self.baseline)), ['banned', 'forbid_unsafe'])

    def test_advisory_size_warning_never_fails_and_only_warns_on_growth(self) -> None:
        root = self.fixture(write('crates/srv/src/big.rs', '// line\n' * 501))
        tree = measure(root)
        self.assertEqual(run_checks(tree, self.baseline), {})
        self.assertEqual([path for path, _ in size_warnings(tree, self.baseline)], ['crates/srv/src/big.rs'])
        path = root / 'baseline.json'
        write_baseline(path, self.baseline)
        for actions, prefix in (('', 'WARN '), ('true', '::warning file=crates/srv/src/big.rs::')):
            with self.subTest(actions=actions):
                output = io.StringIO()
                with patch.dict('os.environ', GITHUB_ACTIONS=actions), contextlib.redirect_stdout(output):
                    self.assertEqual(main(['--root', str(root), '--baseline', str(path)]), 0)
                self.assertIn(f'{prefix}crates/srv/src/big.rs: 501 lines, over the 500-line guide', output.getvalue())
        # Recorded oversized file stays quiet until it grows.
        recorded = copy.deepcopy(self.baseline)
        recorded['files']['crates/srv/src/big.rs'] = {'lines': 501}
        self.assertEqual(size_warnings(tree, recorded), [])
        append('crates/srv/src/big.rs', '// one more\n')(root)
        self.assertEqual([p for p, _ in size_warnings(measure(root), recorded)], ['crates/srv/src/big.rs'])

    def test_update_only_lowers_recorded_sizes(self) -> None:
        recorded = copy.deepcopy(self.baseline)
        recorded['files']['crates/srv/src/big.rs'] = {'lines': 520}
        for lines, expected in ((510, 510), (530, 520), (400, None)):
            with self.subTest(lines=lines):
                tree = measure(self.fixture(write('crates/srv/src/big.rs', '// line\n' * lines)))
                self.assertEqual(baseline_from(tree, recorded)['files']['crates/srv/src/big.rs'].get('lines'), expected)
        # A newly oversized file gets no recorded size, so it keeps warning.
        tree = measure(self.fixture(write('crates/srv/src/big.rs', '// line\n' * 530)))
        self.assertNotIn('lines', baseline_from(tree, self.baseline)['files']['crates/srv/src/big.rs'])

    def test_default_run_is_read_only_and_update_only_tightens(self) -> None:
        improved = replace('crates/srv/src/lib.rs', 'Some(1u8).unwrap()', '1')
        root = self.fixture(improved)
        path = root / 'baseline.json'
        write_baseline(path, self.baseline)
        before = path.read_bytes()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['--root', str(root), '--baseline', str(path)]), 0)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(main(['--root', str(root), '--baseline', str(path), '--update']), 0)
        tightened_data = json.loads(path.read_text())
        self.assertEqual(tightened_data['files']['crates/srv/src/lib.rs'], {'allow': 1})
        tightened = path.read_bytes()
        # Regression refuses --update and leaves baseline byte-for-byte unchanged.
        NEW_UNWRAP(root)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['--root', str(root), '--baseline', str(path), '--update']), 1)
        self.assertEqual(path.read_bytes(), tightened)

    def test_raised_guard_rejects_every_kind_of_silent_baseline_growth(self) -> None:
        cases: list[tuple[str, Callable[[Baseline], None]]] = [
            ('existing file metric raised', lambda b: b['files']['crates/srv/src/lib.rs'].update(unwrap=2)),
            ('new file with offender', lambda b: b['files'].__setitem__('crates/srv/src/new.rs', {'unwrap': 1})),
            ('non-production metric raised', lambda b: b['non_production_files']['crates/proto/src/vectors.rs'].update(unwrap=2)),
            ('recorded lines raised', lambda b: b['files']['crates/srv/src/lib.rs'].update(lines=600)),
            ('added external package', lambda b: b['external_packages'].append('extra 1.0.0 registry')),
            ('added ignored test', lambda b: b['ignored_tests'].append('crates/srv/tests/integration.rs::extra')),
            ('added crate edge', lambda b: b['allowed_crate_edges'].append('crates/proto -> crates/srv')),
            ('added unsafe allowed file', lambda b: b['unsafe_allowed_files'].append('crates/proto/src/lib.rs')),
            ('raised line_limit', lambda b: b.__setitem__('line_limit', 600)),
        ]
        for label, mutate_baseline in cases:
            with self.subTest(label):
                grown = copy.deepcopy(self.baseline)
                mutate_baseline(grown)
                self.assertTrue(_raised(self.baseline, grown), f'expected _raised to flag {label}')

        # Defensive check: even if run_checks were bypassed, main --update refuses to write raised ceilings.
        root = self.fixture(NEW_UNWRAP)
        path = root / 'baseline.json'
        write_baseline(path, self.baseline)
        before = path.read_bytes()
        with patch.object(rust_health, 'run_checks', return_value={}):
            with self.assertRaises(ValueError):
                main(['--root', str(root), '--baseline', str(path), '--update'])
        self.assertEqual(path.read_bytes(), before)

    def test_live_repo_baseline_passes(self) -> None:
        baseline: Baseline = json.loads(BASELINE.read_text())
        self.assertEqual(run_checks(measure(ROOT), baseline), {})


if __name__ == '__main__':
    unittest.main()
