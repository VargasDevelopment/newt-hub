#!/usr/bin/env python3
"""Prove enrollment tests detect missing safeguards in an isolated source copy."""
import os
from pathlib import Path
import subprocess
import shutil
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = 'crates/hub-protocol/src/hub/setup.rs'
COMMAND = ['cargo', 'test', '--locked', '--offline', '--all-features', '--test', 'enrollment']


def check(work):
    source = work / SOURCE_PATH
    original = source.read_text()
    mutations = {
        'possession': ('if !super::p256_prehash(&initial.service_key, &sha256(&proof), &signature)',
                       'if false && !super::p256_prehash(&initial.service_key, &sha256(&proof), &signature)'),
        'capacity': ('if tx.collection_count()? >= capacity',
                     'if false && tx.collection_count()? >= capacity'),
        'durability': ('save_bootstrap(tx, grant, genesis.encoded(), initial)?;',
                       '// synthetic control: enrollment not persisted'),
    }
    environment = dict(os.environ, CARGO_HOME=str(ROOT / '.cargo-home'),
                       CARGO_TARGET_DIR=str(ROOT / '.tools/enrollment-controls-target'))
    subprocess.run(COMMAND, cwd=work, env=environment, check=True)
    try:
        for name, (before, after) in mutations.items():
            if original.count(before) != 1:
                raise SystemExit(f'FAIL: {name} mutation no longer targets one safeguard')
            source.write_text(original.replace(before, after))
            result = subprocess.run(COMMAND, cwd=work, env=environment,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if result.returncode == 0 or 'test result: FAILED' not in result.stdout:
                print(result.stdout)
                raise SystemExit(f'FAIL: {name} control did not produce an assertion failure')
            print(f'PASS: {name} negative control detected', flush=True)
            source.write_text(original)
    finally:
        source.write_text(original)
    subprocess.run(COMMAND, cwd=work, env=environment, check=True)
    print('PASS: enrollment safeguards restored and passing')


def main():
    scratch = ROOT / '.tools'
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='enrollment-controls-', dir=scratch) as name:
        work = Path(name)
        shutil.copytree(ROOT / 'crates', work / 'crates')
        (work / 'tools').mkdir()
        shutil.copyfile(ROOT / 'tools/dev-tls.sh', work / 'tools/dev-tls.sh')
        for file in ('Cargo.toml', 'Cargo.lock'):
            shutil.copyfile(ROOT / file, work / file)
        check(work)


if __name__ == '__main__':
    main()
