"""Prove the private onboarding tests notice missing protocol guards."""

import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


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
NOT_SAVED = "Status::Pending { .. } | Status::Bootstrap | Status::Joining\n        ) && outcome == Outcome::NotSaved"

CONTROLS = (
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
PG_REFUSED = "startup::foreign_newer_drifted_altered_rebound_or_latched_databases_are_refused_unchanged"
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
    ("--test=downgrade", "crates/hub-server/src/sqlite/downgrade.rs",
     'let mut genesis_stmt = connection.prepare("SELECT genesis FROM collections")?;',
     'let mut genesis_stmt = connection.prepare("SELECT genesis FROM collections WHERE 0")?;',
     "refuses_suite2_genesis_successor_and_wrap_without_modifying_database"),
    ("--test=downgrade", "crates/hub-server/src/sqlite/downgrade.rs",
     'let mut succ_stmt = connection.prepare("SELECT bytes FROM successors")?;',
     'let mut succ_stmt = connection.prepare("SELECT bytes FROM successors WHERE 0")?;',
     "refuses_suite2_genesis_successor_and_wrap_without_modifying_database"),
    ("--test=downgrade", "crates/hub-server/src/sqlite/downgrade.rs",
     'let mut wrap_stmt = connection.prepare("SELECT bytes FROM wraps")?;',
     'let mut wrap_stmt = connection.prepare("SELECT bytes FROM wraps WHERE 0")?;',
     "refuses_suite2_genesis_successor_and_wrap_without_modifying_database"),
    ("--test=downgrade", "crates/hub-server/src/sqlite/downgrade.rs",
     '"SELECT EXISTS(SELECT 1 FROM relay_messages WHERE length(message) > ?1)"',
     '"SELECT 0 WHERE ?1 >= 0"',
     "refuses_suite2_genesis_successor_and_wrap_without_modifying_database"),
    ("--test=suite2", "crates/hub-protocol/src/roster/remove.rs",
     "for single_only in [true, false] {",
     "for single_only in [true] {",
     "suite2_eight_device_plus_recovery_removal_over_https"),
    ("--test=downgrade", "crates/hub-server/src/sqlite/downgrade.rs",
     'let mut hello_stmt =\n        connection.prepare("SELECT message FROM relay_messages WHERE step IN (0, 1)")?;',
     'let mut hello_stmt =\n        connection.prepare("SELECT message FROM relay_messages WHERE 0")?;',
     "refuses_suite2_genesis_successor_and_wrap_without_modifying_database"),
    ("--test=downgrade", "crates/hub-server/src/sqlite/downgrade.rs",
     'let mut pair_start_stmt =\n        connection.prepare("SELECT message FROM relay_messages WHERE step = 2")?;',
     'let mut pair_start_stmt =\n        connection.prepare("SELECT message FROM relay_messages WHERE 0")?;',
     "refuses_suite2_genesis_successor_and_wrap_without_modifying_database"),
    ("--test=downgrade", "crates/hub-server/src/sqlite/downgrade.rs",
     'let mut evidence_stmt =\n        connection.prepare("SELECT message FROM relay_messages WHERE step = 10")?;',
     'let mut evidence_stmt =\n        connection.prepare("SELECT message FROM relay_messages WHERE 0")?;',
     "refuses_suite2_genesis_successor_and_wrap_without_modifying_database"),
    ("--test=downgrade", "crates/hub-server/src/sqlite/downgrade.rs",
     'let mut cutover_stmt = connection.prepare("SELECT collection, core FROM cutovers")?;',
     'let mut cutover_stmt = connection.prepare("SELECT collection, core FROM cutovers WHERE 0")?;',
     "refuses_suite2_genesis_successor_and_wrap_without_modifying_database"),
    ("--test=downgrade", "crates/hub-server/src/sqlite/downgrade.rs",
     'return Err("invalid or unsupported stored join descriptor".into());',
     'continue;',
     "refuses_suite2_genesis_successor_and_wrap_without_modifying_database"),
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
     "    let lock = open_directory(directory)?;\n    lock.lock()?;\n    let result = retire_locked",
     "    let lock = open_directory(directory)?;\n    let result = retire_locked",
     "control::tests::retire_waits_for_the_active_operation"),
    ("--test=sqlite", "crates/hub-server/src/sqlite.rs",
     "if version != SCHEMA_VERSION {",
     "if false && version != SCHEMA_VERSION {",
     "refused_retire_makes_no_logical_change_to_v4_or_current_wal_databases"),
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
    ("--test=postgres", PG_SCHEMA, "if restored {", "if false {", PG_REFUSED),
    ("--test=postgres", PG_SCHEMA,
     "if expected.is_some_and(|expected| expected != origin) {", "if false {", PG_REFUSED),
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


def check_server(work, target_arg, source_path, guard, replacement, test):
    path = work / source_path
    original = path.read_text()
    if original.count(guard) != 1:
        raise RuntimeError(f"{source_path}: expected one occurrence of {guard}")
    path.write_text(original.replace(guard, replacement))
    try:
        command = [
            "cargo", "test", "--offline", "--locked", "-p", "newt-hub-server",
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


def check_backup_sha256_control(work):
    script = work / "deploy" / "backup.sh"
    original = script.read_text()
    guard = '[[ ${checksum%% *} == "$expected_sha256" ]] || exit 1'
    if original.count(guard) != 1:
        raise RuntimeError(f"deploy/backup.sh: expected one occurrence of {guard}")

    sandbox = work / "backup-control"
    bindir = sandbox / "bin"
    bindir.mkdir(parents=True)

    # Stand-in curl and age let us test a validly encrypted swapped DB offline.
    fake_curl = bindir / "curl"
    fake_curl.write_text(
        "#!/bin/bash\n"
        "set -eu\n"
        "IFS= read -r auth\n"
        '[[ $auth == \'user = "SyntheticKey:SyntheticSecret"\' ]]\n'
        "while (( $# )); do\n"
        '    case "$1" in\n'
        "        --output) output=$2; shift ;;\n"
        "        --header)\n"
        '            case "$2" in \'x-amz-content-sha256: \'*) checksum=$2 ;; esac\n'
        "            shift ;;\n"
        "    esac\n"
        "    shift\n"
        "done\n"
        '[[ -v checksum ]] || exit 22\n'
        'cp "$TEST_R2_OBJECT" "$output"\n'
    )
    fake_age = bindir / "age"
    fake_age.write_text(
        "#!/bin/bash\n"
        "set -eu\n"
        "out=\n"
        "while (( $# )); do\n"
        '    case "$1" in\n'
        "        -d) ;;\n"
        "        -i) shift ;;\n"
        "        -o) out=$2; shift ;;\n"
        "        *) src=$1 ;;\n"
        "    esac\n"
        "    shift\n"
        "done\n"
        'cp "$src" "$out"\n'
    )
    for binary in (fake_curl, fake_age):
        binary.chmod(binary.stat().st_mode | stat.S_IXUSR)

    def make_db(path, marker):
        subprocess.run(
            [
                "sqlite3", "-batch", "-bail", str(path),
                'PRAGMA application_id=1313363266; '
                'CREATE TABLE hub (origin TEXT); '
                'INSERT INTO hub VALUES ("https://hub.example.com"); '
                'CREATE TABLE marker (value TEXT); '
                f'INSERT INTO marker VALUES ("{marker}");',
            ],
            check=True,
        )

    good_db = sandbox / "good.age"
    swapped_db = sandbox / "swapped.age"
    make_db(good_db, "good-snapshot")
    make_db(swapped_db, "swapped-snapshot")
    good_sha = hashlib.sha256(good_db.read_bytes()).hexdigest()
    identity = sandbox / "identity"
    identity.write_text("mock-identity\n")

    base_env = dict(
        os.environ,
        PATH=f"{bindir}:{os.environ['PATH']}",
        HUB_ORIGIN="https://hub.example.com",
        HUB_R2_ACCOUNT="0123456789abcdef0123456789abcdef",
        HUB_R2_BUCKET="test-bucket",
        HUB_R2_ACCESS_KEY_ID="SyntheticKey",
        HUB_R2_SECRET_ACCESS_KEY="SyntheticSecret",
    )
    object_key = "backups/live/2026-12-05.sqlite.age"

    def run_drill(r2_file, output_name, expected_sha):
        out = sandbox / output_name
        env = dict(base_env, TEST_R2_OBJECT=str(r2_file))
        res = subprocess.run(
            ["bash", str(script), "drill", object_key, str(identity), str(out), expected_sha],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        return res, out

    # Positive baseline: matching digest succeeds, swapped valid snapshot refuses.
    res_ok, out_ok = run_drill(good_db, "ok.sqlite", good_sha)
    if res_ok.returncode != 0 or not out_ok.exists():
        raise RuntimeError(f"backup drill baseline failed\n{res_ok.stdout}")
    res_refused, out_refused = run_drill(swapped_db, "refused.sqlite", good_sha)
    if res_refused.returncode == 0 or out_refused.exists():
        raise RuntimeError(f"backup drill accepted swapped object\n{res_refused.stdout}")

    # Negative control: removing the sha256 guard lets the swapped DB pass.
    script.write_text(original.replace(guard, "true"))
    try:
        res_bypassed, out_bypassed = run_drill(swapped_db, "bypassed.sqlite", good_sha)
        if res_bypassed.returncode != 0 or not out_bypassed.exists():
            raise RuntimeError(
                f"backup drill did not accept swapped object when guard was bypassed\n{res_bypassed.stdout}"
            )
        print(f"PASS: backup_drill_refuses_swapped_sha256 detected the missing guard {guard}", flush=True)
    finally:
        script.write_text(original)


def main():
    # A control passes when its test fails, so the PostgreSQL tests must pass
    # unchanged first: a missing binary or broken fixture fails them all.
    baseline = subprocess.run(
        ["cargo", "test", "--offline", "--locked", "-p", "newt-hub-server", "--test", "postgres"],
        cwd=ROOT, env=cargo_env(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if baseline.returncode != 0:
        raise SystemExit(f"the PostgreSQL tests fail unchanged\n{baseline.stdout}")
    scratch = ROOT / ".tools"
    scratch.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="setup-controls-", dir=scratch) as name:
        work = Path(name)
        shutil.copytree(ROOT / "crates", work / "crates")
        shutil.copytree(ROOT / "deploy", work / "deploy")
        for file in ("Cargo.toml", "Cargo.lock"):
            shutil.copyfile(ROOT / file, work / file)
        (work / "tools").mkdir()
        shutil.copy2(ROOT / "tools" / "dev-tls.sh", work / "tools" / "dev-tls.sh")
        for control in (*CONTROLS, *MERKLE_CONTROLS, *SUITE2_CONTROLS):
            check(work, *control)
        for control in SERVER_CONTROLS:
            check_server(work, *control)
        check_backup_sha256_control(work)


if __name__ == "__main__":
    main()
