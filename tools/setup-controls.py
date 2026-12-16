"""Prove the private onboarding tests notice missing protocol guards, and the
migration, backup and cutover snapshot tools' tests their missing checks."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from check import (
    backup_test_command, build_backup_image, build_sqlite_tools_image, cutover_snapshot_test_command,
)


ROOT = Path(__file__).resolve().parents[1]
SETUP = "crates/hub-protocol/src/hub/setup.rs"
SERVICE = "crates/hub-protocol/src/hub.rs"
PAIRING = "crates/hub-protocol/src/hub/pairing.rs"
COMPARISON = "crates/hub-protocol/src/device/pairing.rs"
ACTIVATION = "crates/hub-protocol/src/device/activation.rs"
CUTOVER = "crates/hub-protocol/src/hub/cutover.rs"
ABORT = "abort_clears_only_its_fence_and_keeps_the_removed_device_retired"
BOOTSTRAP = "a_bootstrap_stays_pending_across_cuts_and_cannot_be_enabled_by_a_flag"
UNCERTAIN = "unconfirmed_bootstrap_writes_require_a_fresh_restore"
JOINING = "joining_keeps_the_grant_across_cuts_and_cannot_become_pending_without_resealing"
ENROLLS = "readers_pair_through_the_hub_and_the_joiner_activates_at_the_compared_checkpoint"
NO_ENROLLMENT = "expired_files_and_cancelled_attempts_leave_no_enrollment"
ONE_CONFIRMATION = "one_newt_choosing_same_does_not_release_the_other_confirmation"

EPOCH = "an_epoch_wrap_reseals_only_the_surviving_identity_and_survives_cuts"
MIGRATION = "removal_replaces_a_frozen_place_and_publishes_only_surviving_wraps"
CLIENT = "crates/hub-protocol/src/client.rs"
PURGE_CORE = "crates/hub-protocol/src/hub/purge.rs"
STORAGE = "crates/hub-protocol/src/hub/storage.rs"
PURGED = "purge_deletes_only_a_wholly_retired_collection_and_denies_its_ids_for_good"
NOT_SAVED = "Status::Pending { .. } | Status::Bootstrap | Status::Joining\n        ) && outcome == Outcome::NotSaved"

CONTROLS = (
    ("purge", PURGE_CORE, "if !stored.fenced || ", "if ", PURGED),
    ("purge", PURGE_CORE, " || tx.cutover(collection)?.is_some()", "", PURGED),
    ("purge", PURGE_CORE, "if !tx.retired(collection, device)? {", "if false {", PURGED),
    ("purge", PURGE_CORE, "for device in head.device_ids() {",
     "for device in head.device_ids().take(1) {", PURGED),
    ("purge", PURGE_CORE, "verify_chain(collection, &stored)",
     "verify_chain(collection, &stored).or_else(|_| verify_chain(collection, "
     "&super::Collection { successors: std::vec::Vec::new(), ..stored.clone() }))", PURGED),
    ("purge", STORAGE, ".any(|grant| !self.grants.contains_key(grant))", ".any(|_| false)", PURGED),
    ("purge", STORAGE, "self.purged.insert(Purged::collection(&id));",
     "self.purged.clear();\n        self.purged.insert(Purged::collection(&id));", PURGED),
    ("purge", PURGE_CORE, "true => Err(PurgeError::Inconsistent),", "true => Ok(false),", PURGED),
    ("purge", STORAGE, "if self.purged.contains(&Purged::collection(&id)) {", "if false {", PURGED),
    ("purge", STORAGE, "if self.purged.contains(&Purged::grant(&id))\n            || ", "if ", PURGED),
    ("purge", STORAGE, "\n            || self.purged.contains(&Purged::collection(&grant.collection))",
     "", PURGED),
    ("client", "crates/hub-protocol/src/client/cutover.rs",
     "out.array(4)?;\n        out.uint(Form::CutoverAbort as u64)?;\n        out.uint(1)?;",
     "out.array(3)?;\n        out.uint(Form::CutoverAbort as u64)?;",
     "the_abort_signature_pins_its_tag_and_version"),
    ("hub", CUTOVER,
     "if active.fence != *fence\n            || !head\n                .permits_cutover(&digest, signature)\n"
     "                .map_err(|_| Error::Refused)?",
     "if active.fence != *fence", ABORT),
    ("hub", CUTOVER, "active.fence != *fence\n            || ", "", ABORT),
    ("hub", CUTOVER, "super::setup::end_pairing(tx, self.scope, self.now, None)?;", "",
     "aborting_cutover_cannot_reopen_a_rendezvous"),
    ("hub", "crates/hub-protocol/src/hub/storage.rs", "self.cutovers.remove(&collection);",
     "self.cutovers.remove(&collection); self.retired.retain(|(scope, _)| *scope != collection);", ABORT),
    ("hub", "crates/hub-protocol/src/hub/roster_cache.rs",
     "&& hit.get().successors == stored.successors", "",
     "a_published_successor_replaces_the_cached_roster"),
    ("hub", "crates/hub-protocol/src/hub/roster_cache.rs",
     "&& hit.get().successors == stored.successors", "",
     "a_changed_stored_signature_cannot_reuse_a_cached_roster"),
    ("hub", SERVICE, "    let access = access(tx, rosters, grant, now)?;",
     "    if matches!(signed.request, Request::SetupReconcile) { return encode(34, |out| out.bytes(&grant.collection)); }\n"
     "    let access = access(tx, rosters, grant, now)?;",
     "a_challenge_and_valid_proof_do_not_authorize_a_grant_missing_from_the_roster"),
    ("hub", "crates/hub-protocol/src/client/cutover.rs",
     "return if digest == old.digest {\n                    Ok(())\n                } else {\n"
     "                    Err(Error::Refused)\n                };",
     "return Ok(());",
     "a_cutover_over_the_devices_capacity_leaves_the_hub_unfenced"),
    ("hub", "crates/hub-protocol/src/client/cutover.rs",
     "signed.head()? != adopted.head\n        || ", "", MIGRATION),
    ("hub", "crates/hub-protocol/src/client/cutover.rs",
     "&self.intent != intent || sha256(self.core()?.encoded()) != *core",
     "sha256(self.core()?.encoded()) != *core", "a_saved_removal_retry_requires_the_exact_intent_parent_signer_and_wraps"),
    ("hub", "crates/hub-protocol/src/client/cutover.rs",
     "&self.intent != intent || sha256(self.core()?.encoded()) != *core",
     "&self.intent != intent", "a_saved_removal_retry_requires_the_exact_intent_parent_signer_and_wraps"),
    ("client", CLIENT, "MAX_ORIGIN + ID + HASH + 2 + HASH;",
     "MAX_ORIGIN + ID + HASH + 1 + HASH;",
     "the_largest_forms_fit_their_constants_exactly"),
    ("client", CLIENT, "ecdsa::sign::<P>(secret, digest, entropy)",
     "ecdsa::sign::<P>(secret, &[0; 32], entropy)",
     "a_body_is_served_once_and_its_receipt_answers_only_it"),
    ("client", "crates/hub-protocol/src/client/cutover.rs",
     " || sha256(record.open(key, bucket)?) != *locator", "",
     "a_replacement_must_open_to_the_original_locator_under_the_issued_key"),
    ("device", "crates/hub-protocol/src/device/seal.rs",
     "fields.field(1)?.bytes()? != intent || fields.field(2)?.bytes()? != core",
     "fields.field(2)?.bytes()? != core", "a_cutover_key_reopens_only_for_the_exact_saved_intent"),
    ("device", "crates/hub-protocol/src/device/seal.rs",
     "fields.field(1)?.bytes()? != intent || fields.field(2)?.bytes()? != core",
     "fields.field(1)?.bytes()? != intent", "a_cutover_key_reopens_only_for_the_exact_saved_intent"),
    ("hub", CUTOVER, "sources.len() > limit", "sources.len() > crate::wire::MAX_ROTATION_ROWS",
     "a_cutover_over_the_devices_capacity_leaves_the_hub_unfenced"),

    ("device", COMPARISON, "old.id.ct_eq(&new.id[..]) & !old.content.ct_eq(&new.content[..])",
     "!old.content.ct_eq(&new.content[..])", EPOCH),
    ("device", COMPARISON, "old.id.ct_eq(&new.id[..]) & !old.content.ct_eq(&new.content[..])",
     "old.id.ct_eq(&new.id[..])", EPOCH),
    ("device", COMPARISON, "EnrollmentWrap::verify(roster, roster, &credentials.device, wrap)?",
     "EnrollmentWrap(super::codec().decode(Form::Wrap, wrap)?)", EPOCH),
    ("device", ACTIVATION,
     """        if let Some(refusal) = self.gate(radio) {
            return refusal.into();
        }
        self.seal_and_commit(status, |key, sealed, output, plain| {
            reseal(
                (status, Purpose::Credentials),""",
     """        let _ = radio;
        self.seal_and_commit(status, |key, sealed, output, plain| {
            reseal(
                (status, Purpose::Credentials),""", EPOCH),
    ("hub", CLIENT, "            || adopted(version) != Some(target)\n", "", MIGRATION),
    ("hub", CLIENT, "if self.digest() != proof.digest {", "if false && self.digest() != proof.digest {", MIGRATION),

    ("device", ACTIVATION,
     "} => (KeyChange(()), self.journal.commit_forget(&[VERSION, OFF])),",
     "} => (KeyChange(()), self.journal.commit_off(&[VERSION, OFF])),",
     "private_forget_supersedes_a_newer_outer_record"),
    ("hub", SETUP, "if tx.retired(&collection, &id)? {",
     "if false && tx.retired(&collection, &id)? {",
     "removal_replaces_a_frozen_place_and_publishes_only_surviving_wraps"),
    ("device", ACTIVATION,
     "(\n                ForgetRole::SoleAuthority {\n                    warned_and_offered_transfer: true,\n"
     "                },\n                _,\n            ) => return Ok(KeyChange(())),",
     "(ForgetRole::SoleAuthority { warned_and_offered_transfer: true } | ForgetRole::AcknowledgedPrivateForget, _) => return Ok(KeyChange(())),",
     "private_confirmation_authorizes_forget_but_never_setup_over_a_live_key"),
    ("device", ACTIVATION, ") -> Result<ForgetReport, Refusal> {\n        if !radio.fenced() {",
     ") -> Result<ForgetReport, Refusal> {\n        if false && !radio.fenced() {",
     "private_confirmation_authorizes_forget_but_never_setup_over_a_live_key"),
    ("hub", CUTOVER, "if !self.authority\n            || intent.field(2)?.bytes()? != self.scope",
     "if intent.field(2)?.bytes()? != self.scope", "only_the_main_newt_can_freeze_a_removal"),
    ("hub", CUTOVER, "if expected != manifest.encoded() {", "if expected != manifest.encoded() && false {",
     "removal_rejects_a_changed_later_replacement_without_publishing_earlier_books"),
    ("pairing", SETUP, "|| invite.collection != tx.setup_collection()?", "",
     "a_first_file_cannot_claim_a_collection_initialized_in_the_meantime"),
    ("pairing", SETUP, "|| now >= invite.expires", "", NO_ENROLLMENT),
    ("pairing", SETUP, "tx.set_invite(None)?;", "", NO_ENROLLMENT),
    ("pairing", SETUP, "relay.expires = now;", "",
     "a_declined_join_revokes_the_old_grant_and_allows_a_new_file"),
    ("pairing", SERVICE, "setup::check_hello(&join.descriptor, message)?;", "let _ = join;", ENROLLS),
    ("pairing", SERVICE, "&& (tx.setup_managed(&grant.collection)?",
     "&& (false", ENROLLS),
    ("hub", SERVICE, "Some(setup::ActivePairing::Code(_))",
     "Some(setup::ActivePairing::Code(_)) if false", "aborting_cutover_cannot_reopen_a_rendezvous"),
    ("pairing", SERVICE, "if promotion.is_none() && !tx.has_setup_join(&self.scope, descriptor)? {",
     "if false && promotion.is_none() && !tx.has_setup_join(&self.scope, descriptor)? {",
     "an_unpaired_device_add_is_refused_on_a_setup_managed_collection"),
    ("pairing", SETUP, "tx.record_setup_join(collection, descriptor.into())?;", "",
     "an_expired_pending_join_still_lets_main_land_the_resent_add_without_activating_the_joiner"),
    ("pairing", SETUP, "let evidence = relay.messages.get(10).ok_or(Error::Refused)?;",
     "if relay.messages.get(10).is_none() { let device = codec().decode(Form::Device, &join.descriptor)?; return Ok(Some(Promotion { grant: join.grant, device: fixed(device.named(Name::Id)?)? })); } let evidence = &relay.messages[10];",
     NO_ENROLLMENT),
    ("pairing", SETUP, "&join.collection == collection && join.expires > now",
     "&join.collection == collection",
     "an_expired_pending_join_still_lets_main_land_the_resent_add_without_activating_the_joiner"),
    ("pairing", SETUP, "    let Some(join) = join_for(tx, &at.collection, now)? else {",
     """    if let Some(join) = tx.pending_join()?.filter(|join| join.collection == at.collection && join.expires <= now) {
        let device = codec().decode(Form::Device, &join.descriptor)?;
        return Ok(Some(Promotion { grant: join.grant, device: fixed(device.named(Name::Id)?)? }));
    }
    let Some(join) = join_for(tx, &at.collection, now)? else {""",
     "an_expired_pending_join_still_lets_main_land_the_resent_add_without_activating_the_joiner"),
    ("pairing", COMPARISON, "if commitment(start, b, output)? != self.commitment {",
     "if false && commitment(start, b, output)? != self.commitment {",
     "a_relay_that_substitutes_a_message_in_either_direction_is_caught"),
    ("pairing", COMPARISON, "if sha256(transcript) != self.transcript {",
     "if false && sha256(transcript) != self.transcript {",
     "a_comparison_cannot_confirm_a_changed_transcript_or_the_opposite_role"),
    ("pairing", PAIRING, "if !attempt.confirmed {", "if false && !attempt.confirmed {", ONE_CONFIRMATION),
    ("pairing", PAIRING, "if attempt.steps[6].is_none() {",
     "if false && attempt.steps[6].is_none() {", ONE_CONFIRMATION),
    ("device", ACTIVATION, " && purpose == status.purpose()", "", BOOTSTRAP),
    ("device", ACTIVATION,
     "credentials.grant != *grant\n                            || credentials.checkpoint.collection != *confirmed",
     "credentials.checkpoint.collection != *confirmed", BOOTSTRAP),
    ("device", ACTIVATION, " || credentials.checkpoint.collection != *confirmed", "", BOOTSTRAP),
    ("device", ACTIVATION, NOT_SAVED,
     "Status::Pending { .. } | Status::Joining) && outcome == Outcome::NotSaved", UNCERTAIN),
    ("device", ACTIVATION, NOT_SAVED,
     "Status::Pending { .. } | Status::Bootstrap) && outcome == Outcome::NotSaved",
     "joining_must_confirm_its_local_write_before_redeeming"),
    ("device", ACTIVATION, "Status::Joining => credentials.keys.is_none() && at == BEFORE_JOIN,",
     "Status::Joining => credentials.keys.is_none(),", JOINING),
    ("device", ACTIVATION, "credentials.grant != *grant || credentials.checkpoint != BEFORE_JOIN",
     "credentials.checkpoint != BEFORE_JOIN", JOINING),
    ("device", ACTIVATION, "if credentials.grant != *previous {", "if false {",
     "a_join_replacement_changes_only_the_grant_in_the_joining_domain"),
    ("device", ACTIVATION, "if &saved == attempt =>", "if &saved == attempt || true =>",
     "an_expired_pending_enrollment_can_be_restarted_with_a_new_grant"),
    ("hub", SERVICE, "&& tx.retired(&grant.collection, &device)?\n    {",
     "&& false && tx.retired(&grant.collection, &device)? {",
     "operator_retire_denies_challenge_and_signed_calls_without_fencing_the_collection"),
    ("hub", CUTOVER, "retire(tx, collection, device)?;\n            Ok(!already)",
     "let _ = (tx, collection, device);\n            Ok(!already)",
     "operator_retire_denies_challenge_and_signed_calls_without_fencing_the_collection"),
    ("hub", CUTOVER, "if !already && head.device_service(&device).is_none() {",
     "if false && !already && head.device_service(&device).is_none() {",
     "operator_retire_denies_challenge_and_signed_calls_without_fencing_the_collection"),
    ("hub", CUTOVER, "if let Some((_, true)) = head.device_service(&device) {",
     "if false && matches!(head.device_service(&device), Some((_, true))) {",
     "operator_retire_denies_challenge_and_signed_calls_without_fencing_the_collection"),
    ("hub", SERVICE,
     "if (is_authority || head.device_service(device).is_none())\n"
     "                        && tx.retired(&self.scope, device)?",
     "if tx.retired(&self.scope, device)?",
     "retiring_a_device_allows_honest_add_and_authority_transfer_while_keeping_it_denied"),
    ("hub", SERVICE,
     "if (is_authority || head.device_service(device).is_none())\n"
     "                        && tx.retired(&self.scope, device)?",
     "if is_authority && tx.retired(&self.scope, device)?",
     "readding_a_dropped_retired_device_is_still_refused"),
    ("hub", SERVICE,
     "if (is_authority || head.device_service(device).is_none())\n"
     "                        && tx.retired(&self.scope, device)?",
     "if head.device_service(device).is_none() && tx.retired(&self.scope, device)?",
     "authority_transfer_to_a_retired_device_is_refused"),
    ("pairing", SERVICE,
     "if is_authority && !tx.has_device_grant(&self.scope, device, &service_key)? {",
     "if false && is_authority && !tx.has_device_grant(&self.scope, device, &service_key)? {",
     "transfer_to_an_unactivated_joiner_is_refused"),
)

MERKLE = "crates/hub-protocol/src/merkle.rs"
BATCHES = "crates/hub-protocol/src/hub/merkle.rs"
ATOMIC = "invalid_batch_and_root_leave_live_places_intact_and_abort_releases_staging"
PG = "crates/hub-server/src/pg.rs"
PG_SCHEMA = "crates/hub-server/src/pg/schema.rs"
PG_TX = "crates/hub-server/src/pg/tx.rs"
PG_PURGE = "crates/hub-server/src/pg/tx/purge.rs"
CONTROL = "crates/hub-server/src/control.rs"
# The purge's lock and latch check; other control commands repeat each line.
LATCH_CHECK = ("    lock.lock()?;\n    if is_latched(directory, RESTORED_CLOSED) {\n"
               "        return Err(io::Error::new(\n            io::ErrorKind::PermissionDenied,\n"
               '            "the control directory is latched closed by a restore",')
PARITY = "postgres_and_memory_stores_agree"
PURGE_CLI = "purge_collection_deletes_one_retired_collection_and_refuses_it_everywhere"
PURGE_LOCKS = "locks::purge_collection_waits_for_writers_and_never_commits_part_of_a_purge"
PURGE_SPARES = "spares::purge_collection_spares_other_singletons_and_shared_device_ids"
PG_REFUSED = "startup::foreign_newer_drifted_altered_rebound_or_latched_databases_are_refused_unchanged"
RESTORE = "restored_live_snapshot_stays_latched_closed_while_unlatched_copy_proves_rollback_hazard"
MERKLE_CONTROLS = (
    ("merkle", MERKLE, "actual == Some(self.hash)", "actual.is_some()",
     "odd_tail_range_matches_independent_vectors"),
    ("merkle", MERKLE, "self.last >= *row.book()", "false",
     "odd_tail_range_matches_independent_vectors"),
    ("merkle", MERKLE, "l.checked_add(1) == Some(r) && ", "let _ = (l, r); ",
     "absence_requires_adjacent_rows_or_authenticated_endpoints"),
)

SUITE2_CONTROLS = (
    ("suite2", "crates/hub-protocol/src/roster.rs",
     "if next.min_suite < self.min_suite || next.suite < next.min_suite {",
     "if false || next.suite < next.min_suite {",
     "suite2_lifecycle_and_monotonic_min_suite_across_all_kinds_1_to_8"),
    ("suite2", "crates/hub-protocol/src/roster/transition.rs",
     "if old.keys() == device.keys() {",
     "if old.signing == device.signing && old.service == device.service {",
     "kind_8_suite_upgrade_rotation_from_v1_to_v2_and_negative_controls"),
    ("suite2", "crates/hub-protocol/src/roster/transition.rs",
     "if wrap_suite != issuing.suite\n            || wrap_suite < self.min_suite\n            || wrap_suite < issuing.min_suite",
     "if false",
     "suite2_lifecycle_and_monotonic_min_suite_across_all_kinds_1_to_8"),
    ("suite2", "crates/hub-protocol/src/wire/suite.rs",
     "if a.max_common(b) != Some(selected) {",
     "if false && a.max_common(b) != Some(selected) {",
     "agile_pair_start_and_joiner_bootstrap_downgrade_resistance"),
    ("suite2", "crates/hub-protocol/src/device/pairing_suite2.rs",
     "|| at_pin.min_suite() < selected_suite\n        || enrolled.min_suite() < selected_suite",
     "|| false",
     "agile_pair_start_and_joiner_bootstrap_downgrade_resistance"),
    ("suite2", "crates/hub-protocol/src/device/pairing_suite2.rs",
     "if !bool::from(actual_pk_hash.ct_eq(header_pk_hash)) {",
     "if false && !bool::from(actual_pk_hash.ct_eq(header_pk_hash)) {",
     "verified_roster_stays_compact_and_extracts_keys_from_parent_cbor"),
    ("suite2", "crates/hub-protocol/src/cbor.rs",
     "LOW_ORDER.iter().any(|point| point == key)",
     "false",
     "official_ietf_xwing_kats_and_negative_controls"),
    ("client", "crates/hub-protocol/src/client/roster.rs",
     "if has_more && left == 0 {",
     "if false && has_more && left == 0 {",
     "paginated_roster_read_enforces_bounds_and_rejects_malformed_pages"),
    ("client", "crates/hub-protocol/src/cbor.rs",
     "if depth == 0 {\n            return Err(Error::Bound);\n        }",
     "let _ = depth;",
     "paginated_roster_read_enforces_bounds_and_rejects_malformed_pages"),
)

SERVER_CONTROLS = (
    ("--test=suite2", "crates/hub-protocol/src/roster.rs",
     "if next.min_suite < self.min_suite || next.suite < next.min_suite {",
     "if false || next.suite < next.min_suite {",
     "suite1_to_suite2_atomic_upgrade_and_downgrade_refusals"),
    ("--test=suite2", "crates/hub-protocol/src/hub/request.rs",
     "Some(NonZeroUsize::new(count(input, MAX_ROSTER_PAGE)?).ok_or(Error::Invalid)?)",
     "NonZeroUsize::new(input.uint()? as usize)",
     "suite2_genesis_pairing_relay_and_paginated_roster_read"),
    ("--test=suite2", "crates/hub-protocol/src/hub/roster.rs",
     "if wrap_key.len() != suite.wrap_key_len() {",
     "if false && wrap_key.len() != suite.wrap_key_len() {",
     "suite2_genesis_pairing_relay_and_paginated_roster_read"),
    ("--test=suite2", CUTOVER,
     "const MAX_CORE_WORK: usize = 16 * 1024;",
     "const MAX_CORE_WORK: usize = 2048;",
     "suite2_eight_device_plus_recovery_removal_over_https"),
    ("--test=suite2", SETUP,
     "|| previous.min_suite() < selected_suite\n        || next.min_suite() < selected_suite",
     "|| false",
     "suite2_genesis_pairing_relay_and_paginated_roster_read"),
    ("--test=suite2", "crates/hub-protocol/src/roster/remove.rs",
     "for single_only in [true, false] {",
     "for single_only in [true] {",
     "suite2_eight_device_plus_recovery_removal_over_https"),
    ("--test=merkle", CUTOVER, "if super::merkle::manifest_root(entries.clone())? != claimed {",
     "if super::merkle::manifest_root(entries.clone())? != claimed && false {", ATOMIC),
    ("--test=merkle", CUTOVER, "self.verify_carried_sources(tx, &at, &sources)?;", "",
     "a_second_rotation_requires_the_prior_replacement_even_if_inventory_and_root_agree"),
    ("--test=merkle", CUTOVER, "retire(tx, self.scope, target)?;", "let _ = target;", ATOMIC),
    ("--test=merkle", CUTOVER, "active.fence == fence.fence", "true", ATOMIC),
    ("--test=merkle", BATCHES, "records.push((book, record));",
     "tx.stage_record(self.scope, book, record.clone())?; records.push((book, record));", ATOMIC),
    ("--lib", SERVICE, "failed_proof(signed.grant);", "let _ = failed_proof;",
     "serve::tests::a_failed_proof_spends_a_grant_token_without_writing"),
    ("--test=https", SERVICE,
     "if matches!(grant.scope, Scope::Pairing { expires, .. } if expires <= now) {",
     "if false && matches!(grant.scope, Scope::Pairing { expires, .. } if expires <= now) {",
     "an_expired_pairing_grant_gets_403_at_challenge"),
    ("--lib", SERVICE, "if !admit(id) {", "if !admit(id) && false {",
     "serve::tests::challenge_limit_preserves_the_live_nonce_and_other_grants"),
    ("--lib", "crates/hub-server/src/control.rs",
     "    lock.lock()?;\n    let (store, origin) = PgStorage::open_existing",
     "    drop(lock);\n    let (store, origin) = PgStorage::open_existing",
     "control::tests::retire_waits_for_the_active_operation"),
    ("--test=https", "crates/hub-server/src/control.rs",
     "if expected_origin.is_some_and(|expected| expected != origin) {", "if false {",
     "local_control_retire_denies_a_stolen_device_without_fencing_the_collection"),
    ("--test=retire_collection", "crates/hub-server/src/control.rs",
     "if expected_origin.is_some_and(|expected| expected != origin) {", "if false {",
     "retire_collection_contains_stolen_main_without_interrupting_other_collections"),
    # The retire tools open an existing database and never initialize one.
    ("--test=https", PG, "let origin = schema::startup(&mut client, None, Startup::Existing)?.origin;",
     'let origin = schema::startup(&mut client, Some("https://hub-a.example.com"), Startup::Migrate)?.origin;',
     "local_control_retire_denies_a_stolen_device_without_fencing_the_collection"),
    ("--test=https", "crates/hub-server/src/setup.rs",
     "PgStorage::serve(database, origin, Limits::default())",
     "PgStorage::open(database, origin, Limits::default())",
     "a_second_instance_waits_for_the_first_to_release_the_database"),
    ("--test=https", "crates/hub-server/src/setup.rs",
     "PgStorage::open_existing(&config.database, Limits::default())",
     "PgStorage::open(&config.database, &config.origin, Limits::default())"
     ".map(|store| (store, config.origin.clone()))",
     "a_setup_file_needs_a_database_bound_to_its_origin"),
    ("--test=https", "crates/hub-server/src/setup.rs",
     "if origin != config.origin {", "if false {",
     "a_setup_file_needs_a_database_bound_to_its_origin"),
    ("--test=logging", "crates/hub-server/src/config.rs",
     '.ok_or_else(|| format!("{DATABASE_URL} is not a PostgreSQL connection string"))',
     '.ok_or_else(|| format!("{DATABASE_URL} is not a PostgreSQL connection string: {value:?}"))',
     "database_failures_never_echo_the_connection_string"),
    ("--test=logging", "crates/hub-server/src/config.rs",
     '_ => return Err("unknown flag".into()),',
     '_ => return Err(format!("unknown flag {flag}")),',
     "database_failures_never_echo_the_connection_string"),
    ("--test=restore_safety", "crates/hub-server/src/control.rs",
     "        if is_latched(directory, RESTORED_CLOSED) {\n            return Self::Closed;",
     "        if false {\n            return Self::Closed;", RESTORE),
    ("--test=restore_safety", PG_SCHEMA, "if restored && !matches!(mode, Startup::Inspect) {",
     "if false {", RESTORE),
    ("--test=https", "crates/hub-server/src/serve.rs",
     "ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))",
     "ServerConfig::builder_with_provider(Arc::new({\n"
     "        let mut provider = aws_lc_rs::default_provider();\n"
     "        provider.kx_groups.retain(|group| group.name() != tokio_rustls::rustls::NamedGroup::X25519MLKEM768);\n"
     "        provider\n"
     "    }))",
     "https_negotiates_x25519mlkem768_and_interoperates_with_classical_tls"),
    ("--test=postgres", PG_TX,
     "FROM pg_advisory_xact_lock($1)\",", "FROM (SELECT $1::bigint) unlocked\",",
     "transactions_on_two_connections_run_one_at_a_time"),
    ("--test=postgres", PG_TX, "isolation_level(IsolationLevel::ReadCommitted)",
     "isolation_level(IsolationLevel::RepeatableRead)",
     "transactions_on_two_connections_run_one_at_a_time"),
    ("--test=postgres", PG, "-c synchronous_commit=on ", "",
     "startup::role_defaults_do_not_change_the_hub_session"),
    ("--test=postgres", PG, "-c default_transaction_read_only=off ", "",
     "startup::role_defaults_do_not_change_the_hub_session"),
    ("--test=postgres", PG, "-c quote_all_identifiers=off ", "",
     "startup::role_defaults_do_not_change_the_hub_session"),
    ("--test=postgres", PG, "-c lock_timeout={} ", "-c work_mem={} ",
     "faults::a_held_write_lock_times_out_after_five_seconds"),
    ("--test=postgres", PG_TX, "    if fault.is_some() {", "    if false {",
     "a_failed_statement_poisons_the_transaction"),
    ("--test=postgres", PG_TX, "i64::try_from(value).map_err(|_| self.refuse(Fault::Unavailable))",
     "i64::try_from(value).map_err(|_| Error::Storage)",
     "a_failed_statement_poisons_the_transaction"),
    ("--test=postgres", PG_TX,
     "-> Result<Option<Record>> {\n        self.live()?;\n        if self",
     "-> Result<Option<Record>> {\n        if self",
     "a_failed_statement_poisons_the_transaction"),
    ("--test=postgres", PG_SCHEMA,
     ") own WHERE oid >= 16384", ") own WHERE oid >= 16384 AND false", PG_REFUSED),
    ("--test=postgres", PG_TX, "if durable != Some(true) {", "if false {",
     "startup::a_server_without_durable_commits_is_refused"),
    ("--test=postgres", PG_TX, "if inserted == 0 {", "if false {",
     "postgres_and_memory_stores_agree"),
    ("--test=postgres", PG_TX,
     "-> Result<Option<Record>> {\n        self.save_records()?;",
     "-> Result<Option<Record>> {", "postgres_and_memory_stores_agree"),
    ("--test=postgres", PG, 'if row.try_get::<_, &str>(index)? != "on" {',
     'if false && row.try_get::<_, &str>(index)? != "on" {',
     "startup::a_server_without_durable_commits_is_refused"),
    ("--test=postgres", PG, "if !held {", "if false && !held {",
     "startup::a_second_instance_is_refused_while_the_first_serves"),
    ("--test=postgres", PG, "if self.retry_at.is_some_and(|at| now < at) {", "if false {",
     "faults::an_outage_fails_fast_and_recovers"),
    ("--test=postgres", PG_SCHEMA,
     "if version > LATEST || (!migrate && version != LATEST) {", "if false {", PG_REFUSED),
    ("--test=postgres", PG_SCHEMA, "if sha256(file.as_bytes())[..] != recorded[..] {",
     "if false {", PG_REFUSED),
    ("--test=postgres", PG_SCHEMA, "if let Some(difference) = difference(EXPECTED, &actual) {",
     "if let Some(difference) = None::<String> {", PG_REFUSED),
    ("--test=postgres", PG_SCHEMA, "if restored && !matches!(mode, Startup::Inspect) {",
     "if false {", PG_REFUSED),
    ("--test=postgres", PG_SCHEMA,
     "if expected.is_some_and(|expected| expected != origin) {", "if false {", PG_REFUSED),
    ("--test=postgres", STORAGE, "if !consistent || ", "if ", PARITY),
    ("--test=postgres", PG_TX, "if self.purged(Purged::collection(&id))? {", "if false {", PARITY),
    ("--test=postgres", PG_TX, "if self.purged(Purged::grant(&id))? || ", "if ", PARITY),
    ("--test=postgres", PG_TX, " || self.purged(Purged::collection(&grant.collection))?", "",
     PARITY),
    ("--test=postgres", STORAGE, ".all(|grant| self.grants.contains_key(grant))", ".all(|_| true)",
     PARITY),
    ("--test=postgres", STORAGE, "*scope == id && !rows.is_empty()", "*scope == id", PARITY),
    ("--test=postgres", STORAGE, "self.challenges.retain(|grant, _| !grants.contains(grant));",
     "self.challenges.clear();", PARITY),
    ("--test=postgres", STORAGE, ".all(|(key, receipt)| owned(&receipt.collection, &key.grant))",
     ".all(|_| true)", PARITY),
    ("--test=postgres", STORAGE, ".is_none_or(|join| owned(&join.collection, &join.grant))",
     ".is_none_or(|_| true)", PARITY),
    ("--test=postgres", STORAGE, ".is_none_or(|joiner| owned(&row.collection, &joiner.grant))",
     ".is_none_or(|_| true)", PARITY),
    ("--test=postgres", STORAGE, "(*scope == id) == grants.contains(grant)",
     "!(*scope != id && grants.contains(grant))", PARITY),
    ("--test=postgres", STORAGE, "(*scope == id) == grants.contains(grant)",
     "!(*scope == id && !grants.contains(grant))", PARITY),
    ("--test=postgres", PG_PURGE,
     "WHERE id = $1)\n    OR EXISTS (SELECT 1 FROM challenges\n"
     "        WHERE NOT EXISTS (SELECT 1 FROM grants WHERE grants.id = challenges.grant_id))\n",
     "WHERE id = $1)\n", PARITY),
    ("--test=postgres", PG_PURGE,
     "    OR EXISTS (SELECT 1 FROM receipts\n        WHERE (collection = $1) <> (grant_id = ANY($2)))\n",
     "", PARITY),
    ("--test=postgres", PG_PURGE,
     "WHERE (collection = $1) <> (grant_id = ANY($2)))\n    OR EXISTS (SELECT 1 FROM pending_join",
     "WHERE collection <> $1 AND grant_id = ANY($2))\n    OR EXISTS (SELECT 1 FROM pending_join",
     PARITY),
    ("--test=postgres", PG_PURGE,
     "    OR EXISTS (SELECT 1 FROM pending_join WHERE (collection = $1) <> (grant_id = ANY($2)))\n",
     "", PARITY),
    ("--test=postgres", PG_PURGE,
     "\n    OR EXISTS (SELECT 1 FROM pairing_rendezvous\n"
     "        WHERE grant_id IS NOT NULL AND (collection = $1) <> (grant_id = ANY($2)))",
     "", PARITY),
    ("--test=postgres", PG_PURGE,
     "SELECT EXISTS (SELECT 1 FROM challenges\n"
     "        WHERE NOT EXISTS (SELECT 1 FROM grants WHERE grants.id = challenges.grant_id))\n"
     "    OR EXISTS (SELECT 1 FROM receipts",
     "SELECT EXISTS (SELECT 1 FROM receipts", PARITY),
    ("--test=postgres", PG_PURGE, "if tx.exists(CROSSED, &[&id, &grant_ids])? {", "if false {", PARITY),
    ("--test=purge_collection", SETUP, "if tx.purged(Purged::collection(&collection))? || ", "if ",
     PURGE_CLI),
    ("--test=purge_collection", SETUP, " || tx.purged(Purged::grant(&grant))? {", " {", PURGE_CLI),
    ("--test=purge_collection", PG_PURGE, '"DELETE FROM setup_invite WHERE collection = $1"',
     '"DELETE FROM setup_invite WHERE collection = $1 OR true"', PURGE_SPARES),
    ("--test=purge_collection", PG_PURGE,
     '"INSERT INTO purged_ids (kind, digest) SELECT * FROM unnest($1::text[], $2::bytea[])"',
     '"WITH cleared AS (DELETE FROM purged_ids) '
     'INSERT INTO purged_ids (kind, digest) SELECT * FROM unnest($1::text[], $2::bytea[])"',
     PURGE_SPARES),
    ("--test=purge_collection", PG_PURGE, '"DELETE FROM pending_join WHERE collection = $1"',
     '"DELETE FROM pending_join WHERE collection = $1 OR true"', PURGE_SPARES),
    ("--test=purge_collection", PG_PURGE, '"DELETE FROM manifest_rows WHERE collection = $1"',
     '"DELETE FROM manifest_rows WHERE false AND collection = $1"', PURGE_CLI),
    ("--test=purge_collection", PG_PURGE, '"DELETE FROM records WHERE collection = $1"',
     '"DELETE FROM records WHERE collection = $1 OR true"', PURGE_CLI),
    ("--test=purge_collection", PG_PURGE, '"DELETE FROM challenges WHERE grant_id = ANY($1)"',
     '"DELETE FROM challenges WHERE false AND grant_id = ANY($1)"', PURGE_CLI),
    ("--test=purge_collection", CONTROL,
     'if parse_hex::<32>(confirm, "--confirm-collection")? != collection {',
     'if parse_hex::<32>(confirm, "--confirm-collection")? == [0; 32] {', PURGE_CLI),
    ("--test=purge_collection", CONTROL, "if !valid_origin(expected_origin) {", "if false {", PURGE_CLI),
    ("--test=purge_collection", CONTROL, LATCH_CHECK, LATCH_CHECK.replace(
        "if is_latched(directory, RESTORED_CLOSED) {", "if false {"), PURGE_CLI),
    ("--test=purge_collection", CONTROL, LATCH_CHECK, LATCH_CHECK.replace("    lock.lock()?;\n", ""),
     PURGE_LOCKS),
    ("--test=purge_collection", CONTROL,
     '.map_err(|_| io::Error::other("storage error"))?;\n    match outcome {',
     ".unwrap_or(Ok(true));\n    match outcome {", PURGE_LOCKS),
)

# A retry sees a leftover row of the purged collection in each of these.
SERVER_CONTROLS += tuple(
    ("--test=postgres", PG_PURGE, f"\n    OR EXISTS (SELECT 1 FROM {table} WHERE collection = $1)", "",
     PARITY)
    for table in ("wraps", "relays", "records", "receipts", "setup_invite", "pending_join",
                  "setup_managed", "setup_joins", "cutovers", "retired_devices", "staged_records",
                  "manifest_rows", "pairing_rendezvous")
) + tuple(
    ("--test=purge_collection", PG_PURGE, f"\n    OR EXISTS (SELECT 1 FROM {table} WHERE collection = $1)", "",
     PURGE_CLI)
    for table in ("grants", "successors", "relay_messages")
) + (
    ("--test=purge_collection", PG_PURGE, "SELECT EXISTS (SELECT 1 FROM collections WHERE id = $1)",
     "SELECT EXISTS (SELECT 1 FROM collections WHERE false)", PURGE_CLI),
    ("--test=purge_collection", PURGE_CORE,
     "    if tx.holds(collection)? {\n        return Err(PurgeError::Inconsistent);\n    }\n    Ok(true)",
     "    Ok(true)", PURGE_LOCKS),
    ("--test=purge_collection", PURGE_CORE, "Err(Error::Refused) => return Err(PurgeError::Inconsistent),",
     "Err(Error::Refused) => return Ok(false),", PURGE_LOCKS),
    ("--test=purge_collection", CONTROL, "        Ok(_) => {}\n",
     "        Ok(_) => {\n            control_locked(directory, &lock, \"open\")?;\n        }\n", PURGE_SPARES),
    ("--test=postgres", PG_PURGE,
     "pub(super) fn purge(tx: &mut PgTx<'_>, collection: &Hash) -> Result<()> {\n    tx.save_records()?;\n",
     "pub(super) fn purge(tx: &mut PgTx<'_>, collection: &Hash) -> Result<()> {\n", PARITY),
    ("--test=postgres", PG_PURGE, "    tx.staged = None;\n", "", PARITY),
    ("--test=purge_collection", CONTROL, "IsolationLevel::ReadCommitted",
     "IsolationLevel::RepeatableRead", PURGE_LOCKS),
)

# A purge delete that reaches past its collection removes the bystander's
# rows from the snapshot.
SERVER_CONTROLS += tuple(
    ("--test=purge_collection", PG_PURGE, f'"DELETE FROM {table} WHERE {column} = {param}"',
     f'"DELETE FROM {table} WHERE {column} = {param} OR true"', PURGE_SPARES)
    for table, column, param in [("challenges", "grant_id", "ANY($1)")] + [
        (table, "collection", "$1") for table in (
            "receipts", "pairing_rendezvous", "setup_joins", "setup_managed", "relay_messages",
            "relays", "staged_records", "manifest_rows", "cutovers", "records", "wraps",
            "successors", "retired_devices")]
)

MIGRATE = "crates/hub-migrate/src/commands.rs"
MIGRATE_CONTROLS = (
    ("--lib", MIGRATE, "    expected.require_equal(&Manifest::of(&copied)?)?;\n", "",
     "commands::tests::a_copy_that_differs_from_its_source_rolls_back"),
    ("--test=migrate", "crates/hub-migrate/src/audit.rs",
     "            return Err(Error::Records(id, audit.records));", "",
     "a_refused_copy_leaves_postgresql_unchanged"),
    ("--test=migrate", MIGRATE, "    expected.require_equal(&Manifest::of(&dump)?)?;", "",
     "verify_finds_one_changed_byte_in_any_table"),
    ("--test=migrate", "crates/hub-migrate/src/sqlite.rs",
     "Ok(_) => return Err(Error::Journal(sidecar)),", "Ok(_) => {}",
     "preflight_refuses_a_database_it_cannot_move"),
    ("--test=migrate", MIGRATE, 'if !dump.rows("cutovers").is_empty() {', "if false {",
     "preflight_refuses_a_database_it_cannot_move"),
    ("--test=migrate", MIGRATE, "return Err(Error::Restored(marker));", "drop(marker);",
     "preflight_refuses_a_database_it_cannot_move"),
    ("--test=migrate", "crates/hub-migrate/src/sqlite.rs",
     "if schema(&connection)? != schema(&pinned)? {", "if false {",
     "preflight_refuses_a_database_it_cannot_move"),
    ("--test=migrate", "crates/hub-protocol/src/hub/audit.rs",
     "        head.verify_wrap(issuing, &recipient, &wrap)\n"
     "            .map_err(|_| AuditError::Wrap(recipient))?;\n",
     "        let _ = (issuing, wrap);\n", "a_refused_copy_leaves_postgresql_unchanged"),
    ("--test=migrate", "crates/hub-migrate/src/files.rs",
     "        .chain(SIDECARS.map(|suffix| suffixed(path, suffix)))\n", "",
     "reverse_never_replaces_a_file"),
    ("--test=migrate", MIGRATE,
     "    audit::collections(dump, max_records, |id| hub::audit(&mut Rows(dump), id))",
     "    Ok(Vec::new())", "preflight_refuses_a_database_it_cannot_move"),
    ("--test=migrate", MIGRATE, "    quiescent(&source.dump, now)?;\n    let expected", "    let expected",
     "verify_and_reverse_refuse_what_a_copy_would"),
    ("--test=migrate", MIGRATE, "    quiescent(&dump, now)?;\n", "",
     "verify_and_reverse_refuse_what_a_copy_would"),
    ("--test=migrate", "crates/hub-migrate/src/sqlite.rs",
     "        if stamp(&self.path)? != self.stamp {", "        if false {",
     "a_changed_source_is_refused"),
    ("--test=migrate", "crates/hub-migrate/src/store.rs",
     "    if purged {\n        return Err(Error::Purged);\n    }\n", "",
     "a_purge_marker_refuses_every_read_of_postgresql"),
)


def cargo_env():
    env = dict(os.environ)
    local_home = ROOT / ".cargo-home"
    if (local_home / "registry" / "src").exists() or (local_home / "registry" / "cache").exists():
        env["CARGO_HOME"] = str(local_home)
    # The work copy is not the checkout, so point its tests at tools/postgres.sh output.
    env.setdefault("NEWT_HUB_PG_BIN", str(ROOT / ".tools" / "postgres" / "bin"))
    return env


def check(work, test_binary, source_path, guard, replacement, test):
    path = work / source_path
    original = path.read_text()
    if original.count(guard) != 1:
        raise RuntimeError(f"{source_path}: expected one occurrence of {guard}")
    path.write_text(original.replace(guard, replacement))
    try:
        command = [
            "cargo", "test", "--offline", "--locked", "-p", "newt-hub-protocol",
            "--features", "client-crypto,host-verify", "--test",
            test_binary,
            test, "--", "--exact",
        ]
        result = subprocess.run(
            command, cwd=work, env=cargo_env(),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if result.returncode != 101 or f"test {test} ... FAILED" not in result.stdout:
            raise RuntimeError(f"{test} did not fail with {guard} bypassed\n{result.stdout}")
        print(f"PASS: {test} detected the missing guard {guard}", flush=True)
    finally:
        path.write_text(original)


def check_server(work, target_arg, source_path, guard, replacement, test, package="newt-hub-server"):
    path = work / source_path
    original = path.read_text()
    if original.count(guard) != 1:
        raise RuntimeError(f"{source_path}: expected one occurrence of {guard}")
    path.write_text(original.replace(guard, replacement))
    try:
        command = [
            "cargo", "test", "--offline", "--locked", "-p", package,
            target_arg, test, "--", "--exact",
        ]
        result = subprocess.run(
            command, cwd=work, env=cargo_env(),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if result.returncode != 101 or f"test {test} ... FAILED" not in result.stdout:
            raise RuntimeError(f"{test} did not fail with {guard} bypassed\n{result.stdout}")
        print(f"PASS: {test} detected the missing guard {guard}", flush=True)
    finally:
        path.write_text(original)


# (test, guard, replacement): each test must fail once its guard is bypassed.
BACKUP_CONTROLS = (
    ("backup_drill_refuses_swapped_sha256", '[[ ${checksum%% *} == "$expected_sha256" ]] || exit 1', "true"),
    ("live_restore_writes_latch", "INSERT INTO public.restore_latch (singleton, object, ciphertext_sha256)\n"
     "VALUES (true, :'object', decode(:'sha256', 'hex'));", "SELECT 1;"),
    ("r2_refuses_overwrite", "--header 'If-None-Match: *'", "--header 'X-Test: no-condition'"),
    ("dir_refuses_overwrite", 'ln -T -- "$staged" "$destination"', 'ln -fT -- "$staged" "$destination"'),
    ("live_marker_refuses_overwrite", 'ln -T -- "$marker" "$latch"', 'ln -fT -- "$marker" "$latch"'),
    ("backup_refuses_incomplete_table_list", '    check_tables "$work/toc"', '    true'),
    ("backup_refuses_latched_source", "THEN 'latched' WHEN EXISTS", "THEN 'full' WHEN EXISTS"),
    ("backup_keeps_purge_markers", "\n            OR EXISTS (SELECT 1 FROM public.purged_ids)", ""),
    ("drill_refuses_ciphertext_at_limit", 'max_snapshot_bytes=$((64 * 1024 * 1024))',
     'max_snapshot_bytes=$((65 * 1024 * 1024))'),
    ("backup_receipt_survives_stamp_failure", 'if [[ $published == created ]]; then',
     'if [[ $published == created && $status == 0 ]]; then'),
)
CUTOVER_SNAPSHOT_CONTROLS = (
    ("test_configuration", "age1pq1* ]] && r2_configured", "age1pq1* ]]"),
    ("test_configuration", "-f $identity ]] && r2_configured", "-f $identity ]]"),
    ("snapshot_requires_offline_fence", "[[ -e /data/control/offline && -e /run/hub/offline ]] || exit 1", "true"),
    ("snapshot_refuses_unverified_source",
     """[[ $checks == $'ok\\n1313363266\\n8\\n'"$HUB_ORIGIN" ]] || exit 1""", "true"),
    ("snapshot_refuses_unverified_source", '-readonly "$database"', '"$database"'),
    ("snapshot_refuses_unverified_source",
     "[[ $checkpoint == '0|0|0' && ! -s $database-wal && ! -s $database-journal ]] || exit 1", "true"),
    ("snapshot_refuses_unexpected_files",
     "[[ -f $database && ! -L $database && ! -s $database-journal ]] || exit 1", "true"),
    ("snapshot_refuses_other_databases", "PRAGMA application_id;", "SELECT 1313363266;"),
    ("snapshot_refuses_other_databases", "PRAGMA user_version;", "SELECT 8;"),
    ("snapshot_checks_integrity", "PRAGMA integrity_check;", "SELECT char(111, 107);"),
    ("snapshot_refuses_oversized_source", "max_snapshot_bytes=$((64 * 1024 * 1024))",
     "max_snapshot_bytes=$((65 * 1024 * 1024))"),
    ("snapshot_propagates_hash_failure", "shopt -s inherit_errexit\n", "\n"),
    ("snapshot_refuses_overwrite", "--header 'If-None-Match: *'", "--header 'X-Test: no-condition'"),
    ("snapshot_verifies_readback", '[[ $(sha256 "$work/readback.age") == "$digest" ]] || exit 1', "true"),
    ("verify_refuses_wrong_ciphertext", '[[ $(sha256 "$work/snapshot.age") == "$expected_sha256" ]] || exit 1', "true"),
    ("verify_proves_source_parity", '[[ $(sha256 "$work/hub.sqlite") == "$source_sha256" ]] || exit 1', "true"),
)


def check_script_controls(work, source, controls, command):
    """Run each shell test against `source`, then against a copy missing its guard."""
    original = (ROOT / source).read_text()
    script = work / Path(source).name
    script.touch(mode=0o755)
    for test, guard, replacement in controls:
        if original.count(guard) != 1:
            raise RuntimeError(f"{source}: expected one occurrence of {guard}")
        subprocess.run(command(test), cwd=ROOT, check=True)
        script.write_text(original.replace(guard, replacement))
        result = subprocess.run(
            command(test, script), cwd=ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        if result.returncode != 1 or f"FAIL: {test}" not in result.stdout:
            raise RuntimeError(f"{test} did not detect its missing guard\n{result.stdout}")
        print(f"PASS: {test} detected its missing guard", flush=True)


def main():
    # A control passes when its test fails, so the server's and the migration
    # tool's tests, which all run on PostgreSQL, must pass unchanged first: a
    # missing binary or broken fixture fails them all.
    baseline = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "-p", "newt-hub-server", "-p", "newt-hub-migrate"],
        cwd=ROOT, env=cargo_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if baseline.returncode != 0:
        raise SystemExit(f"the server tests fail unchanged\n{baseline.stdout}")
    scratch = ROOT / ".tools"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="setup-controls-", dir=scratch) as name:
        work = Path(name)
        shutil.copytree(ROOT / "crates", work / "crates")
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / file, work / file)
        (work / "tools").mkdir()
        shutil.copy2(ROOT / "tools" / "dev-tls.sh", work / "tools" / "dev-tls.sh")
        for control in (*CONTROLS, *MERKLE_CONTROLS, *SUITE2_CONTROLS):
            check(work, *control)
        for control in SERVER_CONTROLS:
            check_server(work, *control)
        for control in MIGRATE_CONTROLS:
            check_server(work, *control, package="newt-hub-migrate")
        build_backup_image()
        check_script_controls(work, "deploy/backup.sh", BACKUP_CONTROLS, backup_test_command)
        build_sqlite_tools_image()
        check_script_controls(
            work, "deploy/sqlite-cutover-snapshot.sh", CUTOVER_SNAPSHOT_CONTROLS, cutover_snapshot_test_command,
        )


if __name__ == "__main__":
    main()
