#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only code-health ratchet and architectural invariants for Newt Hub.

Production Rust is every .rs file under each workspace member's src/ outside
#[cfg(test)] items, test-only modules (propagated from #[cfg(test)] mod
declarations), and explicit feature-gated test-support files listed in
`test_support_paths`. Examples (examples/) and `test_support_paths` are tracked
in a separate `non_production_files` bucket so production counts stay honest
while non-production regressions are still caught. Integration tests under
tests/ are audited for #[ignore] inventory only (crates/hub-protocol/tests/
device.rs uses host-only inline assembly to inspect dead-stack zeroization).

Checks:
- unsafe / unsafe_boundary / unsafe_undocumented: `unsafe` is audited on the
  full code view of every file under each member's src/ and examples/ (including
  #[cfg(test)] blocks and test-only modules), allowed only in
  `unsafe_allowed_files` (crates/hub-protocol/src/crypto/sdk.rs) with per-kind
  ceilings and zero undocumented sites.
- forbid_unsafe: every crate root (lib.rs, main.rs, [[bin]], src/bin/*.rs) of a
  crate without `unsafe_allowed_files` must declare an unconditional crate-level
  (depth 0) `#![forbid(unsafe_code)]`.
- suppressions: per-file ceilings on outer and inner allow(...)/expect(...)
  lint entries (including cfg_attr-wrapped forms; each lint in a comma list
  counts individually, excluding `reason = ...`).
- panic_surface: per-file ceilings on unwrap, expect (method and path calls),
  panic! and unreachable!.
- banned: todo! and unimplemented! hard-fail at zero.
- no_alloc: bans `extern crate alloc`, `use alloc` and `alloc::` in `src/` of
  `no_alloc_crates` (crates/hub-protocol). Host-only protocol modules allocate
  through gated `extern crate std`; the embedded probe in check.py guarantees
  allocator-free builds on the embedded target.
- crate_edges: Cargo path dependency edges are locked to `allowed_crate_edges`.
- externals: the external package set in Cargo.lock is pinned to `external_packages`.
- ignored_test_reasons / ignored_tests: every #[ignore] (including cfg_attr)
  across the workspace must carry a non-empty string reason and match
  `ignored_tests`.
- policy_paths: listed policy paths/crates must exist and baseline file entries
  must live in the right production vs non-production bucket.
- size (advisory): a file over `line_limit` (500) and over its recorded size
  prints a warning; it never fails. `--update` only lowers a recorded size.

--update rewrites the baseline from a passing tree and can only tighten
ceilings downward, drop deleted files and remove eliminated offenders.

Run: python3 tools/rust_health.py [--update]. Stdlib only; no cargo.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import time
import tomllib
from typing import TypedDict

sys.dont_write_bytecode = True  # read-only: no __pycache__ beside the tool
from rust_source import (  # noqa: E402
    Lexed,
    alloc_offsets,
    attributes,
    ignored_tests,
    lex_file,
    matching,
    module_declarations,
    split_top_level,
    without,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BASELINE = HERE / 'rust-health-baseline.json'

UNSAFE_KINDS = (
    'unsafe_block',
    'unsafe_fn',
    'unsafe_impl',
    'unsafe_trait',
    'unsafe_extern',
    'unsafe_attr',
    'unsafe_other',
)
UNDOCUMENTED = 'unsafe_undocumented'
ALLOW = 'allow'
INNER_ALLOW = 'inner_allow'
EXPECT_LINT = 'expect_lint'
INNER_EXPECT_LINT = 'inner_expect_lint'
SUPPRESSIONS = (ALLOW, INNER_ALLOW, EXPECT_LINT, INNER_EXPECT_LINT)
PANICS = {
    'unwrap': re.compile(r'\.\s*unwrap(?:_err)?\s*\(\s*\)|::\s*unwrap(?:_err)?\s*\('),
    'expect': re.compile(r'(?:\.|::)\s*expect(?:_err)?\s*\('),
    'panic': re.compile(r'\bpanic\s*!'),
    'unreachable': re.compile(r'\bunreachable\s*!'),
}
BANNED = 'banned'
ALLOC = 'alloc'
TOKENS = {
    BANNED: re.compile(r'\b(?:todo|unimplemented)\s*!'),
    **PANICS,
}
RATCHETED_METRICS = (*UNSAFE_KINDS, *SUPPRESSIONS, *PANICS)

BASELINE_LIST_KEYS = (
    'unsafe_allowed_files',
    'test_support_paths',
    'no_alloc_crates',
    'allowed_crate_edges',
    'external_packages',
    'ignored_tests',
)


class Baseline(TypedDict):
    line_limit: int
    unsafe_allowed_files: list[str]
    test_support_paths: list[str]
    no_alloc_crates: list[str]
    allowed_crate_edges: list[str]
    external_packages: list[str]
    ignored_tests: list[str]
    files: dict[str, dict[str, int]]
    non_production_files: dict[str, dict[str, int]]


@dataclass(frozen=True)
class Source:
    path: str  # repo-relative POSIX path
    crate: str  # workspace member path (e.g. crates/hub-protocol)
    lines: int
    metrics: Counter[str]
    where: dict[str, list[int]]  # metric -> 1-based line numbers


@dataclass(frozen=True)
class UnsafeAudit:
    path: str
    kinds: Counter[str]
    where: dict[str, list[int]]
    undocumented: list[int]


@dataclass(frozen=True)
class IgnoredTest:
    path: str
    line: int
    name: str | None
    reason: str | None

    @property
    def key(self) -> str | None:
        return f'{self.path}::{self.name}' if self.name else None


@dataclass(frozen=True)
class Workspace:
    members: list[str]
    edges: set[str]  # "crates/a -> crates/b"
    externals: set[str]
    crate_root_paths: list[Path]


@dataclass(frozen=True)
class Tree:
    members: list[str]
    sources: dict[str, Source]
    unsafe_sites: dict[str, UnsafeAudit]  # every non-tests/ file in workspace, full code view
    test_only: list[str]
    edges: set[str]
    externals: set[str]
    crate_roots: dict[str, bool]  # root path -> has unconditional crate-level #![forbid(unsafe_code)]
    ignored: list[IgnoredTest]


# ---- measurement ----

_UNSAFE = re.compile(r'\bunsafe\b')
_SAFETY = re.compile(r'SAFETY:|#\s*Safety\b')
_FORBID_UNSAFE = re.compile(r'^\s*\([^)\]]*\bunsafe_code\b')
_REASON_ARG = re.compile(r'^\s*reason\s*=')


def crate_of(path: str, members: Iterable[str] = ()) -> str:
    posix = PurePosixPath(path)
    for member in sorted(members, key=len, reverse=True):
        if path == member or path.startswith(member + '/'):
            return member
    parts = posix.parts
    return '/'.join(parts[:2]) if len(parts) >= 2 and parts[0] == 'crates' else parts[0]


def _member_subpath(path: str, members: Iterable[str] = ()) -> tuple[str, ...]:
    crate = crate_of(path, members)
    return PurePosixPath(path).relative_to(crate).parts


def is_example(path: str, members: Iterable[str] = ()) -> bool:
    sub = _member_subpath(path, members)
    return bool(sub) and sub[0] == 'examples'


def is_non_production(path: str, baseline: Baseline, members: Iterable[str] = ()) -> bool:
    return is_example(path, members) or path in baseline['test_support_paths']


def _is_integration_test(path: str, members: Iterable[str]) -> bool:
    sub = _member_subpath(path, members)
    return bool(sub) and sub[0] == 'tests'


def _unsafe_kind(code: str, end: int) -> str:
    rest = code[end:end + 200].lstrip()
    if rest.startswith('{'):
        return 'unsafe_block'
    if rest.startswith('('):
        return 'unsafe_attr'
    word = re.match(r'\w+', rest)
    keyword = word.group() if word else ''
    if keyword == 'extern':  # the ABI string is blank in the code view
        return 'unsafe_fn' if re.match(r'extern\s+fn\b', rest) else 'unsafe_extern'
    return {'fn': 'unsafe_fn', 'impl': 'unsafe_impl', 'trait': 'unsafe_trait'}.get(keyword, 'unsafe_other')


def _documented(code_lines: list[str], comment_lines: list[str], line: int) -> bool:
    for index in range(line - 2, -1, -1):
        code, comment = code_lines[index].strip(), comment_lines[index]
        if _SAFETY.search(comment):
            return code == '' or code.startswith('#')
        if code.startswith('#'):
            continue
        if code or not comment.strip():
            return False
    return False


def _audit_unsafe(path: str, lexed: Lexed) -> UnsafeAudit:
    code = lexed.code
    code_lines, comment_lines = code.split('\n'), lexed.comments.split('\n')
    kinds: Counter[str] = Counter()
    where: dict[str, list[int]] = {}
    undocumented: list[int] = []
    for match in _UNSAFE.finditer(code):
        line = code.count('\n', 0, match.start()) + 1
        kind = _unsafe_kind(code, match.end())
        kinds[kind] += 1
        where.setdefault(kind, []).append(line)
        if not _documented(code_lines, comment_lines, line):
            undocumented.append(line)
    return UnsafeAudit(path, kinds, where, undocumented)


def _has_unconditional_forbid_unsafe(lexed: Lexed) -> bool:
    production = without(lexed.code, lexed.spans)
    return any(
        attr.inner
        and not attr.conditional
        and attr.depth == 0
        and attr.name == 'forbid'
        and _FORBID_UNSAFE.match(production[attr.body_start:attr.body_end]) is not None
        for attr in attributes(production)
    )


def _suppression_lint_count(code: str, body_start: int, body_end: int) -> int:
    """Count individual lints in allow(...)/expect(...), ignoring `reason = ...`."""
    open_paren = code.index('(', body_start, body_end)
    close_paren = matching(code, open_paren)
    if close_paren >= body_end:
        return 1
    lints = [
        part
        for part_start, part_end in split_top_level(code, open_paren + 1, close_paren)
        if (part := code[part_start:part_end].strip()) and not _REASON_ARG.match(part)
    ]
    return max(1, len(lints))


def _measure_file(path: str, crate: str, lexed: Lexed, unsafe_audit: UnsafeAudit) -> Source:
    production = without(lexed.code, lexed.spans)
    metrics: Counter[str] = Counter(unsafe_audit.kinds)
    where: dict[str, list[int]] = {k: list(v) for k, v in unsafe_audit.where.items()}
    if unsafe_audit.undocumented:
        metrics[UNDOCUMENTED] = len(unsafe_audit.undocumented)
        where[UNDOCUMENTED] = list(unsafe_audit.undocumented)

    def record(metric: str, offset: int, count: int = 1) -> None:
        metrics[metric] += count
        line = production.count('\n', 0, offset) + 1
        where.setdefault(metric, []).extend([line] * count)

    for attr in attributes(production):
        body = production[attr.body_start:attr.body_end].lstrip()
        if not body.startswith('('):
            continue
        if attr.name == 'allow':
            metric = INNER_ALLOW if attr.inner else ALLOW
            record(metric, attr.start, _suppression_lint_count(production, attr.body_start, attr.body_end))
        elif attr.name == 'expect':
            metric = INNER_EXPECT_LINT if attr.inner else EXPECT_LINT
            record(metric, attr.start, _suppression_lint_count(production, attr.body_start, attr.body_end))
    for metric, pattern in TOKENS.items():
        for match in pattern.finditer(production):
            record(metric, match.start())
    for offset in alloc_offsets(production):
        record(ALLOC, offset)
    return Source(path, crate, len(lexed.text.splitlines()), metrics, where)


def _walk_rust_files(directories: Iterable[Path]) -> list[Path]:
    found: set[Path] = set()
    for base in directories:
        if not base.is_dir():
            continue
        for directory, subdirectories, files in os.walk(base):
            here = Path(directory)
            for name in [*subdirectories, *files]:
                if (here / name).is_symlink():
                    raise ValueError(f'symlink in Rust sources cannot be audited: {here / name}')
            subdirectories[:] = sorted(name for name in subdirectories if name != 'target')
            found.update(here / name for name in sorted(files) if name.endswith('.rs'))
    return sorted(found)


def _member_path(root: Path, base: Path, relative: str, members: list[str]) -> str:
    target = PurePosixPath(os.path.relpath(os.path.normpath(base / relative), root)).as_posix()
    return next((member for member in members if target == member), target)


def _cargo(root: Path) -> Workspace:
    workspace = tomllib.loads((root / 'Cargo.toml').read_text())['workspace']
    members: list[str] = [PurePosixPath(member).as_posix() for member in workspace['members']]
    if any('*' in member for member in members):
        raise ValueError('workspace member globs are not supported; list members explicitly')
    shared_dependencies = workspace.get('dependencies', {})
    edges: set[str] = set()
    names: set[str] = set()
    crate_root_paths: list[Path] = []
    for member in members:
        package = root / member
        manifest = tomllib.loads((package / 'Cargo.toml').read_text())
        names.add(manifest['package']['name'])
        tables = [
            manifest.get('dependencies', {}),
            manifest.get('build-dependencies', {}),
            manifest.get('dev-dependencies', {}),
        ]
        for target in manifest.get('target', {}).values():
            tables += [
                target.get('dependencies', {}),
                target.get('build-dependencies', {}),
                target.get('dev-dependencies', {}),
            ]
        for table in tables:
            for name, specification in table.items():
                if isinstance(specification, dict) and specification.get('workspace'):
                    shared = shared_dependencies.get(name, {})
                    if isinstance(shared, dict) and 'path' in shared:
                        edges.add(f'{member} -> {_member_path(root, root, shared["path"], members)}')
                elif isinstance(specification, dict) and 'path' in specification:
                    edges.add(f'{member} -> {_member_path(root, package, specification["path"], members)}')
        declared = [
            manifest.get('lib', {}).get('path', 'src/lib.rs'),
            'src/main.rs',
            *(binary['path'] for binary in manifest.get('bin', []) if 'path' in binary),
        ]
        bin_dir = package / 'src/bin'
        if bin_dir.is_dir():
            declared += [f'src/bin/{path.name}' for path in sorted(bin_dir.glob('*.rs'))]
            declared += [f'src/bin/{path.parent.name}/main.rs' for path in sorted(bin_dir.glob('*/main.rs'))]
        crate_root_paths += [Path(os.path.normpath(package / relative)) for relative in declared]
    lock = tomllib.loads((root / 'Cargo.lock').read_text())
    externals = {
        f"{package['name']} {package['version']} {package.get('source', 'path')}"
        for package in lock.get('package', [])
        if 'source' in package or package['name'] not in names
    }
    return Workspace(members, edges, externals, crate_root_paths)


def measure(root: Path) -> Tree:
    workspace = _cargo(root)
    scan_dirs = [root / member for member in workspace.members]
    if (root / 'crates').is_dir():
        scan_dirs.append(root / 'crates')
    parsed: dict[Path, Lexed] = {}
    declarations: dict[Path, list[tuple[Path, bool]]] = {}
    unsafe_sites: dict[str, UnsafeAudit] = {}
    ignored: list[IgnoredTest] = []
    for path in _walk_rust_files(scan_dirs):
        relative = path.relative_to(root).as_posix()
        lexed = lex_file(path.read_text())
        for line, name, reason in ignored_tests(lexed):
            ignored.append(IgnoredTest(relative, line, name, reason))
        if _is_integration_test(relative, workspace.members):
            continue
        parsed[path] = lexed
        unsafe_sites[relative] = _audit_unsafe(relative, lexed)
        declarations[path] = list(module_declarations(path, lexed))
    targets = {target for rows in declarations.values() for target, _ in rows}
    reached: set[tuple[Path, bool]] = set()
    # Test-only scope propagates through child modules. A production reference
    # wins; unreferenced files (including cycles) stay conservatively production.
    for entry in sorted(set(parsed) - targets) + sorted(parsed):
        if (entry, False) in reached or (entry, True) in reached:
            continue
        pending = [(entry, False)]
        while pending:
            path, in_test = pending.pop()
            if (path, in_test) in reached:
                continue
            reached.add((path, in_test))
            pending.extend(
                (target, in_test or local_test) for target, local_test in declarations.get(path, ())
            )
    test_only = {path for path, in_test in reached if in_test and (path, False) not in reached}
    sources = {
        (relative := path.relative_to(root).as_posix()): _measure_file(
            relative, crate_of(relative, workspace.members), lexed, unsafe_sites[relative]
        )
        for path, lexed in parsed.items()
        if path not in test_only
    }
    crate_roots = {
        path.relative_to(root).as_posix(): _has_unconditional_forbid_unsafe(parsed[path])
        for path in workspace.crate_root_paths
        if path in parsed
    }
    return Tree(
        members=workspace.members,
        sources=sources,
        unsafe_sites=unsafe_sites,
        test_only=sorted(path.relative_to(root).as_posix() for path in test_only if path in parsed),
        edges=workspace.edges,
        externals=workspace.externals,
        crate_roots=crate_roots,
        ignored=ignored,
    )


# ---- checks: each returns failure messages; the registry lets tests remove one ----

def _recorded(baseline: Baseline, path: str, members: Iterable[str]) -> dict[str, int] | None:
    bucket = baseline['non_production_files'] if is_non_production(path, baseline, members) else baseline['files']
    return bucket.get(path)


def _ceilings(
    tree: Tree,
    baseline: Baseline,
    metrics: Iterable[str],
    *,
    only_paths: set[str] | None = None,
) -> list[str]:
    failures = []
    for source in tree.sources.values():
        if only_paths is not None and source.path not in only_paths:
            continue
        recorded = _recorded(baseline, source.path, tree.members)
        for metric in metrics:
            ceiling = 0 if recorded is None else recorded.get(metric, 0)
            if source.metrics[metric] > ceiling:
                failures.append(
                    f'{source.path}: {metric} {source.metrics[metric]} exceeds ceiling {ceiling} '
                    f'(lines {", ".join(map(str, source.where[metric]))})'
                )
    return failures


def check_unsafe(tree: Tree, baseline: Baseline) -> list[str]:
    return _ceilings(tree, baseline, UNSAFE_KINDS, only_paths=set(baseline['unsafe_allowed_files']))


def check_unsafe_boundary(tree: Tree, baseline: Baseline) -> list[str]:
    allowed = set(baseline['unsafe_allowed_files'])
    failures = []
    for path, audit in sorted(tree.unsafe_sites.items()):
        if path in allowed:
            continue
        lines = sorted(line for kind in UNSAFE_KINDS for line in audit.where.get(kind, ()))
        if lines:
            failures.append(
                f'{path}: unsafe is forbidden outside {", ".join(sorted(allowed))} '
                f'(lines {", ".join(map(str, lines))})'
            )
    return failures


def check_unsafe_undocumented(tree: Tree, _baseline: Baseline) -> list[str]:
    return [
        f'{audit.path}: undocumented unsafe (missing SAFETY: comment) at lines '
        f'{", ".join(map(str, audit.undocumented))}'
        for audit in tree.unsafe_sites.values()
        if audit.undocumented
    ]


def check_forbid_unsafe(tree: Tree, baseline: Baseline) -> list[str]:
    unsafe_crates = {crate_of(path, tree.members) for path in baseline['unsafe_allowed_files']}
    return [
        f'{root}: missing unconditional crate-level #![forbid(unsafe_code)] in zero-unsafe crate '
        f'{crate_of(root, tree.members)}'
        for root, has_forbid in sorted(tree.crate_roots.items())
        if crate_of(root, tree.members) not in unsafe_crates and not has_forbid
    ]


def check_banned(tree: Tree, _baseline: Baseline) -> list[str]:
    return [
        f'{source.path}: todo!/unimplemented! at lines {", ".join(map(str, source.where[BANNED]))}'
        for source in tree.sources.values()
        if source.metrics[BANNED]
    ]


def check_no_alloc(tree: Tree, baseline: Baseline) -> list[str]:
    no_alloc = set(baseline['no_alloc_crates'])
    return [
        f'{source.path}: alloc reference forbidden in {source.crate} '
        f'(lines {", ".join(map(str, source.where[ALLOC]))})'
        for source in tree.sources.values()
        if source.crate in no_alloc and not is_example(source.path, tree.members) and source.metrics[ALLOC]
    ]


def check_crate_edges(tree: Tree, baseline: Baseline) -> list[str]:
    allowed = set(baseline['allowed_crate_edges'])
    return [
        f'crate edge {edge}: not in allowed_crate_edges'
        for edge in sorted(tree.edges - allowed)
    ]


def check_externals(tree: Tree, baseline: Baseline) -> list[str]:
    return [
        f'Cargo.lock: external package {package} is not in baseline external_packages'
        for package in sorted(tree.externals - set(baseline['external_packages']))
    ]


def check_ignored_test_reasons(tree: Tree, _baseline: Baseline) -> list[str]:
    return [
        f'{item.path}:{item.line}: #[ignore] must state an explicit reason (#[ignore = "..."])'
        for item in tree.ignored
        if not item.reason
    ]


def check_ignored_tests(tree: Tree, baseline: Baseline) -> list[str]:
    allowed = set(baseline['ignored_tests'])
    counts: Counter[str] = Counter()
    failures = []
    for item in tree.ignored:
        if item.key is None:
            failures.append(f'{item.path}:{item.line}: #[ignore] is not attached to a named fn')
            continue
        counts[item.key] += 1
        if counts[item.key] > 1:
            failures.append(f'{item.path}:{item.line}: duplicate ignored test {item.key}')
        elif item.key not in allowed:
            failures.append(f'{item.path}:{item.line}: ignored test {item.key} is not in baseline')
    return failures


def check_policy_paths(tree: Tree, baseline: Baseline) -> list[str]:
    failures = []
    for key in ('unsafe_allowed_files', 'test_support_paths'):
        for path in baseline[key]:
            if path not in tree.sources:
                failures.append(f'{path}: {key} entry matches no measured file')
    members = set(tree.members)
    for crate in baseline['no_alloc_crates']:
        if crate not in members:
            failures.append(f'{crate}: no_alloc_crates entry matches no workspace member')
    for path in sorted(baseline['files']):
        if is_non_production(path, baseline, tree.members):
            failures.append(f'{path}: non-production file listed under files instead of non_production_files')
    for path in sorted(baseline['non_production_files']):
        if not is_non_production(path, baseline, tree.members):
            failures.append(f'{path}: production file listed under non_production_files instead of files')
    return failures


def size_warnings(tree: Tree, baseline: Baseline) -> list[tuple[str, str]]:
    """(path, message) for each file over the line limit and its recorded size."""
    warnings = []
    for source in tree.sources.values():
        recorded = (_recorded(baseline, source.path, tree.members) or {}).get('lines', 0)
        if source.lines > max(baseline['line_limit'], recorded):
            size = f', recorded size {recorded}' if recorded else ''
            warnings.append((
                source.path,
                f"{source.lines} lines, over the {baseline['line_limit']}-line guide"
                f'{size}; split it where a cohesive boundary makes the design simpler',
            ))
    return warnings


def print_warning(path: str, message: str) -> None:
    prefix = f'::warning file={path}::' if os.environ.get('GITHUB_ACTIONS') == 'true' else 'WARN '
    print(f'{prefix}{path}: {message}')


Check = Callable[[Tree, Baseline], list[str]]
CHECKS: dict[str, Check] = {
    'unsafe': check_unsafe,
    'unsafe_boundary': check_unsafe_boundary,
    'unsafe_undocumented': check_unsafe_undocumented,
    'forbid_unsafe': check_forbid_unsafe,
    'suppressions': lambda tree, baseline: _ceilings(tree, baseline, SUPPRESSIONS),
    'panic_surface': lambda tree, baseline: _ceilings(tree, baseline, PANICS),
    'banned': check_banned,
    'no_alloc': check_no_alloc,
    'crate_edges': check_crate_edges,
    'externals': check_externals,
    'ignored_test_reasons': check_ignored_test_reasons,
    'ignored_tests': check_ignored_tests,
    'policy_paths': check_policy_paths,
}


def run_checks(tree: Tree, baseline: Baseline, checks: dict[str, Check] = CHECKS) -> dict[str, list[str]]:
    return {name: failures for name, check in checks.items() if (failures := check(tree, baseline))}


# ---- baseline ----

def baseline_from(tree: Tree, policy: Baseline, *, record_initial_sizes: bool = False) -> Baseline:
    """Today's values under an existing policy and its recorded advisory sizes."""
    files: dict[str, dict[str, int]] = {}
    non_production_files: dict[str, dict[str, int]] = {}
    for path, source in sorted(tree.sources.items()):
        entry = {
            metric: count
            for metric, count in sorted(source.metrics.items())
            if count and metric in RATCHETED_METRICS
        }
        non_prod = is_non_production(path, policy, tree.members)
        old_bucket = policy['non_production_files'] if non_prod else policy['files']
        recorded = old_bucket.get(path, {}).get('lines')
        if source.lines > policy['line_limit']:
            if recorded:
                entry['lines'] = min(source.lines, recorded)
            elif record_initial_sizes:
                entry['lines'] = source.lines
        (non_production_files if non_prod else files)[path] = entry
    ignored_keys = sorted(item.key for item in tree.ignored if item.key is not None)
    return Baseline(
        line_limit=policy['line_limit'],
        unsafe_allowed_files=sorted(policy['unsafe_allowed_files']),
        test_support_paths=sorted(policy['test_support_paths']),
        no_alloc_crates=sorted(policy['no_alloc_crates']),
        allowed_crate_edges=sorted(policy['allowed_crate_edges']),
        external_packages=sorted(tree.externals),
        ignored_tests=ignored_keys,
        files=files,
        non_production_files=non_production_files,
    )


def _raised(old: Baseline, new: Baseline) -> list[str]:
    raised: list[str] = []
    for bucket in ('files', 'non_production_files'):
        old_bucket, new_bucket = old[bucket], new[bucket]
        for path, entry in new_bucket.items():
            if path not in old_bucket:
                for metric, value in entry.items():
                    if value > 0:
                        raised.append(f'{path}: {metric}')
                continue
            for metric, value in entry.items():
                limit = old_bucket[path].get(metric, old['line_limit'] if metric == 'lines' else 0)
                if value > limit:
                    raised.append(f'{path}: {metric}')
    for key in BASELINE_LIST_KEYS:
        raised += [f'{key}: {value}' for value in sorted(set(new[key]) - set(old[key]))]
    if new['line_limit'] > old['line_limit']:
        raised.append('line_limit')
    return raised


def write_baseline(path: Path, baseline: Baseline) -> None:
    path.write_text(json.dumps(baseline, indent=2, sort_keys=True) + '\n')


def _summary(tree: Tree, baseline: Baseline) -> str:
    prod_totals: Counter[str] = Counter()
    prod_count = 0
    non_prod_count = 0
    for path, source in tree.sources.items():
        if is_non_production(path, baseline, tree.members):
            non_prod_count += 1
        else:
            prod_count += 1
            prod_totals.update(source.metrics)
    unsafe = sum(prod_totals[kind] for kind in UNSAFE_KINDS)
    allow = prod_totals[ALLOW] + prod_totals[INNER_ALLOW]
    expect_lint = prod_totals[EXPECT_LINT] + prod_totals[INNER_EXPECT_LINT]
    panics = ', '.join(f'{name} {prod_totals[name]}' for name in PANICS)
    return (
        f'{prod_count} production + {non_prod_count} test-support/dev files '
        f'({len(tree.test_only)} test-only skipped); '
        f'unsafe {unsafe} ({prod_totals[UNDOCUMENTED]} undocumented); '
        f'allow {allow}, expect_lint {expect_lint}; {panics}; '
        f'{len(tree.edges)} crate edges; {len(tree.externals)} external packages; '
        f'{len(tree.ignored)} ignored tests'
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--update', action='store_true', help='tighten the baseline to a passing tree')
    parser.add_argument('--root', type=Path, default=ROOT, help='repository root (default: this checkout)')
    parser.add_argument('--baseline', type=Path, default=BASELINE)
    args = parser.parse_args(argv)
    started = time.monotonic()
    tree = measure(args.root)
    baseline: Baseline = json.loads(args.baseline.read_text())
    failures = [message for messages in run_checks(tree, baseline).values() for message in messages]
    if failures:
        print('FAIL rust-health:\n  ' + '\n  '.join(failures), file=sys.stderr)
        return 1
    current = baseline_from(tree, baseline)
    if args.update:
        if raised := _raised(baseline, current):  # unreachable after a pass; guards the tighten-only contract
            raise ValueError('update would raise: ' + ', '.join(raised))
        write_baseline(args.baseline, current)
    for path, message in size_warnings(tree, baseline):
        print_warning(path, message)
    print(f'PASS rust-health: {_summary(tree, baseline)} ({time.monotonic() - started:.1f}s)')
    if current != baseline and not args.update:
        print('NOTE the baseline can tighten: run with --update')
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, tomllib.TOMLDecodeError) as error:
        print(f'rust-health stopped: {error}', file=sys.stderr)
        sys.exit(2)
