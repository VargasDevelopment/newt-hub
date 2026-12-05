"""Prove the private onboarding tests notice missing protocol guards."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SETUP = "crates/hub-protocol/src/hub/setup.rs"
SERVICE = "crates/hub-protocol/src/hub.rs"
PAIRING = "crates/hub-protocol/src/hub/pairing.rs"
COMPARISON = "crates/hub-protocol/src/device/pairing.rs"
ACTIVATION = "crates/hub-protocol/src/device/activation.rs"
CUTOVER = "crates/hub-protocol/src/hub/cutover.rs"
BOOTSTRAP = "a_bootstrap_stays_pending_across_cuts_and_cannot_be_enabled_by_a_flag"
UNCERTAIN = "unconfirmed_bootstrap_writes_require_a_fresh_restore"
JOINING = "joining_keeps_the_grant_across_cuts_and_cannot_become_pending_without_resealing"
ENROLLS = "readers_pair_through_the_hub_and_the_joiner_activates_at_the_compared_checkpoint"
NO_ENROLLMENT = "expired_files_and_cancelled_attempts_leave_no_enrollment"
ONE_CONFIRMATION = "one_newt_choosing_same_does_not_release_the_other_confirmation"

CONTROLS = (
    (ACTIVATION,
     "(ForgetRole::SoleAuthority { warned_and_offered_transfer: true }, _) => return Ok(KeyChange(())),",
     "(ForgetRole::SoleAuthority { warned_and_offered_transfer: true } | ForgetRole::AcknowledgedPrivateForget, _) => return Ok(KeyChange(())),",
     "private_confirmation_authorizes_forget_but_never_setup_over_a_live_key"),
    (ACTIVATION, "pub fn forget(&mut self, radio: &mut impl Radio, role: ForgetRole) -> Result<ForgetReport, Refusal> {\n        if !radio.fenced() {",
     "pub fn forget(&mut self, radio: &mut impl Radio, role: ForgetRole) -> Result<ForgetReport, Refusal> {\n        if false && !radio.fenced() {",
     "private_confirmation_authorizes_forget_but_never_setup_over_a_live_key"),
    (CUTOVER, "if !self.authority\n            || intent.field(2)?.bytes()? != self.scope",
     "if intent.field(2)?.bytes()? != self.scope", "only_the_main_newt_can_freeze_a_removal"),
    (CUTOVER, "|| staged.digest != fixed(digest)?", "",
     "removal_rejects_a_changed_later_replacement_without_publishing_earlier_books"),
    (SETUP, "|| invite.collection != tx.setup_collection()?", "",
     "a_first_file_cannot_claim_a_collection_initialized_in_the_meantime"),
    (SETUP, "|| now >= invite.expires", "", NO_ENROLLMENT),
    (SETUP, "tx.set_invite(None)?;", "", NO_ENROLLMENT),
    (SETUP, "relay.expires = now;", "",
     "a_declined_join_revokes_the_old_grant_and_allows_a_new_file"),
    (SERVICE, "setup::check_hello(&pending, message)?;", "let _ = pending;", ENROLLS),
    (SERVICE, "|| (!authority && tx.setup_managed(&grant.collection)?)", "", ENROLLS),
    (SERVICE, "&& promotion.is_none()", "&& false && promotion.is_none()", NO_ENROLLMENT),
    (COMPARISON, "if commitment(start, b, output)? != self.commitment {",
     "if false && commitment(start, b, output)? != self.commitment {",
     "a_relay_that_substitutes_a_message_in_either_direction_is_caught"),
    (COMPARISON, "if sha256(transcript) != self.transcript {",
     "if false && sha256(transcript) != self.transcript {",
     "a_comparison_cannot_confirm_a_changed_transcript_or_the_opposite_role"),
    (PAIRING, "if !attempt.confirmed {", "if false && !attempt.confirmed {", ONE_CONFIRMATION),
    (PAIRING, "if attempt.steps[6].is_none() {",
     "if false && attempt.steps[6].is_none() {", ONE_CONFIRMATION),
    (ACTIVATION, " && purpose == status.purpose()", "", BOOTSTRAP),
    (ACTIVATION, "credentials.grant != *grant || credentials.checkpoint.collection != *confirmed",
     "credentials.checkpoint.collection != *confirmed", BOOTSTRAP),
    (ACTIVATION, " || credentials.checkpoint.collection != *confirmed", "", BOOTSTRAP),
    (ACTIVATION, "Status::Pending { .. } | Status::Bootstrap | Status::Joining) && outcome == Outcome::NotSaved",
     "Status::Pending { .. } | Status::Joining) && outcome == Outcome::NotSaved", UNCERTAIN),
    (ACTIVATION, "Status::Pending { .. } | Status::Bootstrap | Status::Joining) && outcome == Outcome::NotSaved",
     "Status::Pending { .. } | Status::Bootstrap) && outcome == Outcome::NotSaved",
     "joining_must_confirm_its_local_write_before_redeeming"),
    (ACTIVATION, "Status::Joining => credentials.keys.is_none() && at == BEFORE_JOIN,",
     "Status::Joining => credentials.keys.is_none(),", JOINING),
    (ACTIVATION, "credentials.grant != *grant || credentials.checkpoint != BEFORE_JOIN",
     "credentials.checkpoint != BEFORE_JOIN", JOINING),
    (ACTIVATION, "if credentials.grant != *previous {", "if false {",
     "a_join_replacement_changes_only_the_grant_in_the_joining_domain"),
    (ACTIVATION, "if &saved == attempt =>", "if &saved == attempt || true =>",
     "an_expired_pending_enrollment_can_be_restarted_with_a_new_grant"),
)


def check(work, source_path, guard, replacement, test):
    path = work / source_path
    original = path.read_text()
    if original.count(guard) != 1:
        raise RuntimeError(f"{source_path}: expected one occurrence of {guard}")
    path.write_text(original.replace(guard, replacement))
    try:
        command = [
            "cargo", "test", "--offline", "--locked", "-p", "newt-hub-protocol",
            "--features", "client-crypto,host-verify", "--test",
            {ACTIVATION: "device", CUTOVER: "hub"}.get(source_path, "pairing"),
            test, "--", "--exact",
        ]
        result = subprocess.run(
            command, cwd=work, env=dict(os.environ, CARGO_HOME=str(ROOT / ".cargo-home")),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if result.returncode != 101 or f"test {test} ... FAILED" not in result.stdout:
            raise RuntimeError(f"{test} did not fail with {guard} bypassed\n{result.stdout}")
        print(f"PASS: {test} detected the missing guard {guard}", flush=True)
    finally:
        path.write_text(original)


def main():
    scratch = ROOT / ".tools"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="setup-controls-", dir=scratch) as name:
        work = Path(name)
        shutil.copytree(ROOT / "crates", work / "crates")
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / file, work / file)
        for control in CONTROLS:
            check(work, *control)


if __name__ == "__main__":
    main()
