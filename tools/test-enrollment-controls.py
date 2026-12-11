#!/usr/bin/env python3
"""Prove enrollment tests detect missing safeguards in an isolated source copy."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SETUP = 'crates/hub-protocol/src/hub/setup.rs'
RENDEZVOUS = 'crates/hub-protocol/src/hub/rendezvous.rs'
LIMITS = 'crates/hub-server/src/serve/rendezvous.rs'
HUB = 'crates/hub-protocol/src/hub.rs'
CONTROL = 'crates/hub-server/src/control.rs'
CARGO = ['cargo', 'test', '--locked', '--offline', '--all-features', '-p', 'newt-hub-server']
ENROLLMENT = ['--test', 'enrollment']
BUCKETS = ['--lib']
BASELINES = (ENROLLMENT, BUCKETS + ['serve::rendezvous::tests'])

# Each mutation must reach a named test assertion, so a compilation or setup
# failure cannot pass as evidence that the safeguard is enforced.
CONTROLS = {
    'pairing pause': (
        CONTROL, 'mode >= Mode::SyncOnly && !is_latched(directory, PAIRING_PAUSED)',
        'mode >= Mode::SyncOnly',
        ENROLLMENT, 'rendezvous::pairing_pause_is_independent_of_enrollment_and_sync',
    ),
    'possession': (
        SETUP, 'if !super::p256_prehash(&initial.service_key, &sha256(&proof), &signature)',
        'if false && !super::p256_prehash(&initial.service_key, &sha256(&proof), &signature)',
        ENROLLMENT, 'enrollment_proof_and_identity_are_required_before_any_write',
    ),
    'capacity': (
        SETUP, 'if tx.collection_count()? >= capacity',
        'if false && tx.collection_count()? >= capacity',
        ENROLLMENT, 'last_slot_is_atomic_across_connections_and_retry_survives_restart',
    ),
    'durability': (
        SETUP, 'save_bootstrap(tx, grant, genesis.encoded(), initial)?;',
        '// synthetic control: enrollment not persisted',
        ENROLLMENT, 'failed_grant_write_rolls_back_collection_and_capacity',
    ),
    'expiry': (
        RENDEZVOUS, 'row.expires > now && row.joiner.is_none()', 'row.joiner.is_none()',
        ENROLLMENT, 'rendezvous::expired_and_unknown_codes_have_the_same_refusal',
    ),
    'single use': (
        RENDEZVOUS, 'row.expires > now && row.joiner.is_none()', 'row.expires > now',
        ENROLLMENT, 'rendezvous::exactly_one_joiner_can_redeem_across_two_connections',
    ),
    'cancel code': (
        SETUP, 'tx.delete_rendezvous(&collection)?;', '// synthetic control: code stays live',
        ENROLLMENT, 'rendezvous::main_cancels_an_unredeemed_code_and_its_relay',
    ),
    'cancel relay': (
        SETUP, 'relay.expires = now;', '// synthetic control: relay stays live',
        ENROLLMENT, 'rendezvous::joining_newt_cancels_its_attempt_and_main_can_try_again',
    ),
    'address budget': (
        LIMITS, 'local > now + IP_REFILL * IP_BURST || global > now + GLOBAL_REFILL * GLOBAL_BURST',
        'global > now + GLOBAL_REFILL * GLOBAL_BURST',
        ENROLLMENT, 'rendezvous::https_limits_guesses_before_testing_the_code',
    ),
    'global budget': (
        LIMITS, 'local > now + IP_REFILL * IP_BURST || global > now + GLOBAL_REFILL * GLOBAL_BURST',
        'local > now + IP_REFILL * IP_BURST',
        BUCKETS, 'serve::rendezvous::tests::rotating_addresses_cannot_exceed_the_shared_budget',
    ),
    'promotion challenge': (
        SETUP, 'if Some(grant) != promoted {', 'if Some(grant) != promoted || true {',
        ENROLLMENT, 'rendezvous::two_public_collections_pair_independently_over_https_after_a_restart',
    ),
    'pre-commit record isolation': (
        HUB, '        (Access::Pairing(_), _) => Err(Error::Refused),',
        '''        (Access::Pairing(_), Request::RecordRead(book)) => {
            match tx.record(&grant.collection, &book)? {
                Some(record) => Ok(record.envelope),
                None => Ok(vec![0xf6]),
            }
        }
        (Access::Pairing(_), _) => Err(Error::Refused),''',
        ENROLLMENT, 'rendezvous::two_public_collections_pair_independently_over_https_after_a_restart',
    ),
}


def check(work):
    environment = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / '.tools/enrollment-controls-target'))
    # The work copy is not the checkout, so point its tests at tools/postgres.sh output.
    environment.setdefault('NEWT_HUB_PG_BIN', str(ROOT / '.tools/postgres/bin'))
    local_home = ROOT / '.cargo-home'
    if 'CARGO_HOME' not in environment and (local_home / 'registry').is_dir():
        environment['CARGO_HOME'] = str(local_home)
    for suite in BASELINES:
        subprocess.run(CARGO + suite, cwd=work, env=environment, check=True)
    for name, (path, before, after, suite, test) in CONTROLS.items():
        source = work / path
        original = source.read_text()
        if original.count(before) != 1:
            raise SystemExit(f'FAIL: {name} mutation no longer targets one safeguard')
        try:
            source.write_text(original.replace(before, after))
            result = subprocess.run(CARGO + suite + [test, '--', '--exact'], cwd=work, env=environment,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if result.returncode == 0 or f'test {test} ... FAILED' not in result.stdout:
                print(result.stdout)
                raise SystemExit(f'FAIL: {name} control did not produce the expected assertion failure')
            print(f'PASS: {name} negative control detected by {test}', flush=True)
        finally:
            source.write_text(original)
    for suite in BASELINES:
        subprocess.run(CARGO + suite, cwd=work, env=environment, check=True)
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
