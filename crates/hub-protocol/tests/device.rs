#![cfg(feature = "client-crypto")]
//! TEST-S7-01/02 host evidence for the device journal, local sealing and
//! credentials. The fakes keep a durable "disk" that outlives each
//! `Activation`, so a power cut is a dropped machine restored from disk.

use std::{cell::RefCell, rc::Rc};

use newt_hub_protocol::{
    crypto::{NetworkEntropy, TryCryptoRng, TryRng},
    device::{
        activation::{
            ACTIVATION_BYTES, Activation, ApprovedTrust, BEFORE_JOIN, ForgetRole, Journal,
            JournalLoad, KeyChange, KeyRead, Outcome, Radio, Refusal, Restored, Saved, SealingKey,
            Status, Unopened, boot_status, open_journal,
        },
        credentials::{CollectionKeys, DeviceCredentials, DeviceSecrets, MAX_PAYLOAD, Trust},
        seal::{self, MAX_PLAINTEXT, MAX_RECORD, Purpose},
    },
    roster::Checkpoint,
};
use zeroize::Zeroizing;

/// A counter stream: distinct draws, reproducible runs.
struct Counter(u8);

impl TryRng for Counter {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("byte draws only")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("byte draws only")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for byte in dst {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}
impl TryCryptoRng for Counter {}

fn entropy() -> NetworkEntropy<Counter> {
    NetworkEntropy::from_ready_source(Counter(0x40))
}

const ORIGIN: &str = "https://hub.example.com:8443";
const COLLECTION: [u8; 32] = [0xc1; 32];

fn checkpoint(version: u64) -> Checkpoint {
    Checkpoint {
        collection: COLLECTION,
        head: [version as u8; 32],
        version,
        epoch: 0,
    }
}

fn credentials(trust: Trust) -> DeviceCredentials {
    let secrets = DeviceSecrets {
        signing: Zeroizing::new([1; 32]),
        service: Zeroizing::new([2; 32]),
        wrap: Zeroizing::new([3; 32]),
    };
    DeviceCredentials::new(ORIGIN, trust, [4; 16], [5; 16], secrets, checkpoint(1)).unwrap()
}

fn keys() -> CollectionKeys {
    CollectionKeys {
        id: Zeroizing::new([6; 32]),
        content: Zeroizing::new([7; 32]),
    }
}

// ---- Fakes -------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// The card refuses the write; the old record stands.
    Refuse,
    /// The write is cached but the sync fails: read-back is not durable.
    Unsynced,
    /// Power is cut after the write became durable, before verification.
    CutLanded,
    /// Power is cut before the write reached the card.
    CutLost,
}

#[derive(Default)]
struct Disk {
    journal: Option<Vec<u8>>,
    outer_newer: bool,
    unreadable: bool,
    writes: usize,
    key: Option<[u8; 32]>,
    other_nvs: Vec<(&'static str, [u8; 32])>,
    nvs_full: bool,
    erase_fails: bool,
    /// The next key write lands, or not, without a confirmed read-back.
    key_unconfirmed: Option<bool>,
    key_reads: usize,
    key_fail_at: Option<usize>,
    key_unreadable: bool,
    key_writes: usize,
}

type Shared = Rc<RefCell<Disk>>;

struct Card(Shared, Fault);

impl Journal for Card {
    fn load(&mut self, output: &mut [u8]) -> JournalLoad {
        let disk = self.0.borrow();
        if disk.unreadable {
            return JournalLoad::Failed;
        }
        if disk.outer_newer {
            return JournalLoad::Newer;
        }
        match &disk.journal {
            None => JournalLoad::Empty,
            Some(bytes) if bytes.len() > output.len() => JournalLoad::Corrupt,
            Some(bytes) => {
                output[..bytes.len()].copy_from_slice(bytes);
                JournalLoad::Loaded(bytes.len())
            }
        }
    }
    fn commit_off(&mut self, bytes: &[u8]) -> Saved {
        // This fake models a single durable outcome.
        self.commit(bytes)
    }

    fn commit_forget(&mut self, bytes: &[u8]) -> Saved {
        let saved = self.commit(bytes);
        if saved == Saved::Saved {
            self.0.borrow_mut().outer_newer = false;
        }
        saved
    }

    fn commit(&mut self, bytes: &[u8]) -> Saved {
        let mut disk = self.0.borrow_mut();
        let fault = std::mem::replace(&mut self.1, Fault::None);
        if fault == Fault::Refuse {
            return Saved::NotSaved;
        }
        disk.writes += 1;
        match fault {
            Fault::None => {
                disk.journal = Some(bytes.to_vec());
                Saved::Saved
            }
            Fault::CutLanded => {
                disk.journal = Some(bytes.to_vec());
                Saved::Unconfirmed
            }
            _ => Saved::Unconfirmed,
        }
    }
}

struct Nvs(Shared);

impl SealingKey for Nvs {
    fn read(&mut self, key: &mut [u8; 32]) -> KeyRead {
        let mut disk = self.0.borrow_mut();
        disk.key_reads += 1;
        if disk.key_unreadable || disk.key_fail_at == Some(disk.key_reads) {
            return KeyRead::Failed;
        }
        match disk.key {
            Some(stored) => {
                *key = stored;
                KeyRead::Present
            }
            None => KeyRead::Missing,
        }
    }
    fn create(&mut self, _permit: KeyChange, key: &[u8; 32]) -> Saved {
        let mut disk = self.0.borrow_mut();
        if disk.nvs_full {
            return Saved::NotSaved;
        }
        disk.key_writes += 1;
        if let Some(lands) = disk.key_unconfirmed.take() {
            disk.key = lands.then_some(*key);
            return Saved::Unconfirmed;
        }
        disk.key = Some(*key);
        Saved::Saved
    }
    fn erase(&mut self, _permit: KeyChange) -> Saved {
        let mut disk = self.0.borrow_mut();
        disk.key_writes += 1;
        if disk.erase_fails {
            return Saved::NotSaved;
        }
        if let Some(lands) = disk.key_unconfirmed.take() {
            disk.key = disk.key.filter(|_| !lands);
            return Saved::Unconfirmed;
        }
        disk.key = None;
        Saved::Saved
    }
}

struct Wifi {
    on: bool,
}

impl Radio for Wifi {
    fn fenced(&mut self) -> bool {
        !self.on
    }
}

/// Wi-Fi is down, so the flash fence is clear.
fn radio_off() -> Wifi {
    Wifi { on: false }
}

fn boot(disk: &Shared, fault: Fault) -> (Activation<Card, Nvs>, Restored) {
    Activation::restore(Card(disk.clone(), fault), Nvs(disk.clone()))
}

/// Restore with a fault armed for the next journal write.
fn armed(disk: &Shared, fault: Fault) -> Activation<Card, Nvs> {
    boot(disk, fault).0
}

const ATTEMPT: [u8; 32] = [0xa1; 32];
const CORE: [u8; 32] = [0xc0; 32];
const WARNED: ForgetRole = ForgetRole::SoleAuthority {
    warned_and_offered_transfer: true,
};

fn pending(disk: &Shared) -> Activation<Card, Nvs> {
    let mut device = armed(disk, Fault::None);
    let outcome = device.begin_pending(
        &mut radio_off(),
        &mut entropy(),
        &credentials(Trust::Ca),
        ATTEMPT,
        ForgetRole::Member,
    );
    assert_eq!(outcome, Outcome::Saved);
    device
}

#[test]
fn borrowed_plaintext_scratch_is_wiped_after_sealing_and_opening() {
    for (fault, expected) in [
        (Fault::None, Outcome::Saved),
        (Fault::Unsynced, Outcome::Unconfirmed),
    ] {
        let disk = Shared::default();
        let mut scratch = [0xa5; ACTIVATION_BYTES];
        {
            let (mut device, _) =
                Activation::restore_in(Card(disk.clone(), fault), Nvs(disk.clone()), &mut scratch);
            assert_eq!(
                device.begin_pending(
                    &mut radio_off(),
                    &mut entropy(),
                    &credentials(Trust::Ca),
                    ATTEMPT,
                    ForgetRole::Member
                ),
                expected,
            );
        }
        let plain = ACTIVATION_BYTES - MAX_RECORD;
        assert!(
            scratch[plain..].iter().all(|&byte| byte == 0),
            "sealing left data in the plaintext scratch"
        );

        if expected == Outcome::Saved {
            scratch.fill(0xa5);
            {
                let (mut device, _) = Activation::restore_in(
                    Card(disk.clone(), Fault::None),
                    Nvs(disk),
                    &mut scratch,
                );
                assert!(device.open().is_ok());
            }
            assert!(
                scratch[plain..].iter().all(|&byte| byte == 0),
                "opening left data in the plaintext scratch"
            );
        }
    }
}

#[test]
fn borrowed_plaintext_is_wiped_when_resealed_or_rejected() {
    let disk = Shared::default();
    drop(pending(&disk));
    let plain = ACTIVATION_BYTES - MAX_RECORD;
    let mut scratch = [0xa5; ACTIVATION_BYTES];
    {
        let (mut device, _) = Activation::restore_in(
            Card(disk.clone(), Fault::None),
            Nvs(disk.clone()),
            &mut scratch,
        );
        assert_eq!(
            device.activate(
                &mut radio_off(),
                &mut entropy(),
                ATTEMPT,
                CORE,
                checkpoint(2),
                keys()
            ),
            Outcome::Saved
        );
    }
    assert!(
        scratch[plain..].iter().all(|&byte| byte == 0),
        "activate left plaintext"
    );

    scratch.fill(0xa5);
    {
        let (mut device, _) = Activation::restore_in(
            Card(disk.clone(), Fault::None),
            Nvs(disk.clone()),
            &mut scratch,
        );
        assert_eq!(
            device.replace_trust(
                &mut radio_off(),
                &mut entropy(),
                ApprovedTrust(Trust::Pin([8; 32]))
            ),
            Outcome::Saved
        );
    }
    assert!(
        scratch[plain..].iter().all(|&byte| byte == 0),
        "replace trust left plaintext"
    );

    scratch.fill(0xa5);
    disk.borrow_mut().key = Some([0xff; 32]);
    {
        let (mut device, _) =
            Activation::restore_in(Card(disk.clone(), Fault::None), Nvs(disk), &mut scratch);
        assert_eq!(
            device.replace_trust(&mut radio_off(), &mut entropy(), ApprovedTrust(Trust::Ca)),
            Outcome::Refused(Refusal::Sealed)
        );
    }
    assert!(
        scratch[plain..].iter().all(|&byte| byte == 0),
        "rejected credentials left plaintext"
    );
}

fn active(disk: &Shared) -> Activation<Card, Nvs> {
    let mut device = pending(disk);
    let outcome = device.activate(
        &mut radio_off(),
        &mut entropy(),
        ATTEMPT,
        CORE,
        checkpoint(2),
        keys(),
    );
    assert_eq!(outcome, Outcome::Saved);
    device
}

// ---- Local sealing and credentials --------------------------------------

#[test]
fn a_sealed_record_opens_only_under_its_key_purpose_and_collection() {
    let key = [9; 32];
    let mut plain = *b"credential bytes";
    let mut out = [0; MAX_RECORD];
    let record = seal::seal(
        &mut entropy(),
        &key,
        &COLLECTION,
        Purpose::Credentials,
        &mut plain,
        &mut out,
    )
    .unwrap()
    .to_vec();
    assert_eq!(seal::collection(&record).unwrap(), COLLECTION);
    let mut opened = record.clone();
    let plain = seal::open(&key, &COLLECTION, Purpose::Credentials, &mut opened).unwrap();
    assert_eq!(plain, b"credential bytes");

    assert!(
        seal::open(
            &[8; 32],
            &COLLECTION,
            Purpose::Credentials,
            &mut record.clone()
        )
        .is_err()
    );
    assert!(seal::open(&key, &[0; 32], Purpose::Credentials, &mut record.clone()).is_err());
    assert!(seal::open(&key, &COLLECTION, Purpose::CutoverKey, &mut record.clone()).is_err());
    // Every ciphertext and tag byte is authenticated.
    for at in record.len() - 34..record.len() {
        let mut changed = record.clone();
        changed[at] ^= 1;
        assert!(seal::open(&key, &COLLECTION, Purpose::Credentials, &mut changed).is_err());
    }
}

#[test]
fn pending_credentials_carry_no_keys_and_never_decode_as_active() {
    let mut buffer = [0; MAX_PAYLOAD];
    let pending = credentials(Trust::Ca);
    let bytes = pending.encode(&mut buffer).unwrap().to_vec();
    assert!(
        DeviceCredentials::decode(&bytes, false)
            .unwrap()
            .keys
            .is_none()
    );
    assert!(DeviceCredentials::decode(&bytes, true).is_err());

    let mut active = credentials(Trust::Pin([0x5e; 32]));
    active.keys = Some(keys());
    let bytes = active.encode(&mut buffer).unwrap().to_vec();
    let decoded = DeviceCredentials::decode(&bytes, true).unwrap();
    assert_eq!(*decoded.keys.unwrap().content, [7; 32]);
    assert_eq!(decoded.trust, Trust::Pin([0x5e; 32]));
    assert!(DeviceCredentials::decode(&bytes, false).is_err());
}

#[test]
fn the_largest_credentials_fit_the_local_bound() {
    // 253-byte DNS name with an explicit five-digit port: a 267-byte origin.
    let label = "a".repeat(63);
    let host = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    let origin = format!("https://{host}:65535");
    assert_eq!(origin.len(), 267);
    let secrets = DeviceSecrets {
        signing: Zeroizing::new([1; 32]),
        service: Zeroizing::new([2; 32]),
        wrap: Zeroizing::new([3; 32]),
    };
    let at = Checkpoint {
        collection: COLLECTION,
        head: [1; 32],
        version: u64::MAX,
        epoch: u64::MAX,
    };
    let mut credentials =
        DeviceCredentials::new(&origin, Trust::Pin([1; 32]), [4; 16], [5; 16], secrets, at)
            .unwrap();
    credentials.keys = Some(keys());
    let mut buffer = [0; MAX_PAYLOAD];
    let len = credentials.encode(&mut buffer).unwrap().len();
    assert!(len <= MAX_PAYLOAD, "{len}");

    // MAX_RECORD is exact: a full plaintext fills it.
    let mut record = [0; MAX_RECORD];
    let full = seal::seal(
        &mut entropy(),
        &[9; 32],
        &COLLECTION,
        Purpose::Credentials,
        &mut [0; MAX_PLAINTEXT],
        &mut record,
    );
    assert_eq!(full.unwrap().len(), MAX_RECORD);
}

#[test]
fn ca_trust_needs_a_dns_origin() {
    let secrets = || DeviceSecrets {
        signing: Zeroizing::new([1; 32]),
        service: Zeroizing::new([2; 32]),
        wrap: Zeroizing::new([3; 32]),
    };
    let ip = "https://192.0.2.7:8443";
    assert!(
        DeviceCredentials::new(ip, Trust::Ca, [4; 16], [5; 16], secrets(), checkpoint(1)).is_err()
    );
    assert!(
        DeviceCredentials::new(
            ip,
            Trust::Pin([1; 32]),
            [4; 16],
            [5; 16],
            secrets(),
            checkpoint(1)
        )
        .is_ok()
    );
}

// ---- Durable restore -----------------------------------------------------

#[test]
fn missing_corrupt_or_unreadable_journals_are_off() {
    let disk = Shared::default();
    let (device, restored) = boot(&disk, Fault::None);
    assert_eq!(
        (device.status(), restored),
        (Status::Off, Restored::Missing)
    );

    for garbage in [vec![1], vec![1, 2], vec![1, 9], vec![1, 0, 0], vec![]] {
        disk.borrow_mut().journal = Some(garbage);
        let (device, restored) = boot(&disk, Fault::None);
        assert_eq!(
            (device.status(), restored),
            (Status::Off, Restored::Corrupt)
        );
        assert!(!boot_status(&mut Card(disk.clone(), Fault::None)).may_connect());
    }

    for newer in [vec![2, 0], vec![0, 0], vec![2]] {
        disk.borrow_mut().journal = Some(newer);
        let (device, restored) = boot(&disk, Fault::None);
        assert_eq!(
            (device.status(), restored),
            (Status::Newer, Restored::Newer)
        );
        let status = boot_status(&mut Card(disk.clone(), Fault::None));
        assert_eq!(status, Status::Newer);
        assert!(!status.may_connect());
    }

    disk.borrow_mut().unreadable = true;
    let (device, restored) = boot(&disk, Fault::None);
    assert_eq!(
        (device.status(), restored),
        (Status::Off, Restored::Unreadable)
    );
    assert_eq!(disk.borrow().key_reads, 0, "restore loads no key");
}

#[test]
fn unreadable_active_allows_only_forget_and_verified_forget_reopens_setup() {
    let disk = Shared::default();
    drop(active(&disk));
    let old = disk.borrow().journal.clone();
    disk.borrow_mut().unreadable = true;
    let (mut device, restored) = boot(&disk, Fault::None);
    assert_eq!(restored, Restored::Unreadable);
    assert!(!device.status().may_connect());
    let pending = credentials(Trust::Ca);
    let mut entropy = entropy();
    assert_eq!(device.open().err(), Some(Refusal::Uncertain));
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy,
            &pending,
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Refused(Refusal::Uncertain)
    );
    assert_eq!(
        device.forget(&mut radio_off(), ForgetRole::Member),
        Err(Refusal::WarnSoleAuthority)
    );
    assert_eq!(disk.borrow().journal, old);
    disk.borrow_mut().unreadable = false;
    let warned = ForgetRole::SoleAuthority {
        warned_and_offered_transfer: true,
    };
    assert!(device.forget(&mut radio_off(), warned).unwrap().verified());
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy,
            &pending,
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Saved
    );
}

#[test]
fn the_boot_open_matches_a_restored_open() {
    let disk = Shared::default();
    let open =
        |disk: &Shared| open_journal(&mut Card(disk.clone(), Fault::None), &mut Nvs(disk.clone()));
    assert_eq!(
        open(&disk).err(),
        Some(Unopened::Restored(Restored::Missing))
    );
    disk.borrow_mut().journal = Some(vec![1, 2]);
    assert_eq!(
        open(&disk).err(),
        Some(Unopened::Restored(Restored::Corrupt))
    );

    pending(&disk);
    assert!(open(&disk).unwrap().keys.is_none());
    let mut device = active(&disk);
    let (booted, restored) = (open(&disk).unwrap(), device.open().unwrap());
    assert_eq!(
        (booted.grant, booted.device, booted.trust),
        (restored.grant, restored.device, restored.trust)
    );
    assert_eq!(booted.origin.as_str(), restored.origin.as_str());
    assert_eq!(
        *booted.keys.unwrap().content,
        *restored.keys.unwrap().content
    );

    let sealed = disk.borrow().journal.clone().unwrap();
    disk.borrow_mut().journal.as_mut().unwrap()[sealed.len() - 20] ^= 1;
    assert_eq!(open(&disk).err(), Some(Unopened::Refused(Refusal::Sealed)));
    disk.borrow_mut().journal = Some(sealed);
    disk.borrow_mut().key = None;
    assert_eq!(open(&disk).err(), Some(Unopened::Refused(Refusal::Key)));
    disk.borrow_mut().unreadable = true;
    assert_eq!(
        open(&disk).err(),
        Some(Unopened::Restored(Restored::Unreadable))
    );
}

#[test]
fn a_cold_restore_takes_the_durable_status_over_a_stale_copy() {
    let disk = Shared::default();
    let stale = active(&disk);
    assert!(stale.status().may_connect());
    // Another session turned sync off durably; `stale` stands in for any
    // volatile copy that survived (RTC, globals).
    assert_eq!(
        armed(&disk, Fault::None).set_enabled(&mut radio_off(), false),
        Outcome::Saved
    );
    assert_eq!(stale.status(), Status::Active { enabled: true });
    let (cold, _) = boot(&disk, Fault::None);
    assert_eq!(cold.status(), Status::Active { enabled: false });
    assert!(!boot_status(&mut Card(disk.clone(), Fault::None)).may_connect());
}

#[test]
fn a_failed_save_keeps_the_previous_state() {
    let disk = Shared::default();
    let device = active(&disk);
    drop(device);
    let before = disk.borrow().journal.clone();
    let mut device = armed(&disk, Fault::Refuse);
    assert_eq!(
        device.set_enabled(&mut radio_off(), false),
        Outcome::NotSaved
    );
    assert_eq!(device.status(), Status::Active { enabled: true });
    assert_eq!(disk.borrow().journal, before);
    // The next attempt is not blocked.
    assert_eq!(device.set_enabled(&mut radio_off(), false), Outcome::Saved);
}

#[test]
fn unsynced_read_back_is_unconfirmed_and_blocks_progress() {
    let disk = Shared::default();
    let mut device = armed(&disk, Fault::Unsynced);
    let outcome = device.begin_pending(
        &mut radio_off(),
        &mut entropy(),
        &credentials(Trust::Ca),
        ATTEMPT,
        ForgetRole::Member,
    );
    assert_eq!(outcome, Outcome::Unconfirmed);
    // Not pending: no step may let the authority commit these keys.
    assert_eq!(device.status(), Status::Off);
    let outcome = device.begin_pending(
        &mut radio_off(),
        &mut entropy(),
        &credentials(Trust::Ca),
        ATTEMPT,
        ForgetRole::Member,
    );
    assert_eq!(outcome, Outcome::Refused(Refusal::Uncertain));
    // The cached write never became durable.
    assert_eq!(boot(&disk, Fault::None).0.status(), Status::Off);
}

#[test]
fn an_unconfirmed_save_blocks_the_idempotent_answers_too() {
    // A lost Off leaves Active in memory; asking for either says so, rather
    // than calling a status Saved that the card may not hold.
    let disk = Shared::default();
    drop(active(&disk));
    let mut device = armed(&disk, Fault::CutLanded);
    assert_eq!(
        device.set_enabled(&mut radio_off(), false),
        Outcome::Unconfirmed
    );
    for enabled in [true, false] {
        let outcome = device.set_enabled(&mut radio_off(), enabled);
        assert_eq!(
            outcome,
            Outcome::Refused(Refusal::Uncertain),
            "set_enabled({enabled})"
        );
    }
    let Status::Active { enabled: false } = boot(&disk, Fault::None).0.status() else {
        panic!("the card holds Off, so an earlier Saved for on was wrong");
    };

    // Pending with a candidate, then an unconfirmed activation.
    let disk = Shared::default();
    let mut device = pending(&disk);
    assert_eq!(
        device.record_candidate(&mut radio_off(), ATTEMPT, CORE),
        Outcome::Saved
    );
    drop(device);
    let mut device = armed(&disk, Fault::CutLanded);
    let outcome = device.activate(
        &mut radio_off(),
        &mut entropy(),
        ATTEMPT,
        CORE,
        checkpoint(2),
        keys(),
    );
    assert_eq!(outcome, Outcome::Unconfirmed);
    let outcome = device.record_candidate(&mut radio_off(), ATTEMPT, CORE);
    assert_eq!(
        outcome,
        Outcome::Refused(Refusal::Uncertain),
        "record_candidate"
    );
    let outcome = device.begin_pending(
        &mut radio_off(),
        &mut entropy(),
        &credentials(Trust::Ca),
        ATTEMPT,
        ForgetRole::Member,
    );
    assert_eq!(
        outcome,
        Outcome::Refused(Refusal::Uncertain),
        "begin_pending"
    );
}

#[test]
fn an_unconfirmed_key_create_blocks_progress_until_a_restore() {
    for lands in [true, false] {
        let disk = Shared::default();
        let mut device = armed(&disk, Fault::None);
        disk.borrow_mut().key_unconfirmed = Some(lands);
        let begin = |device: &mut Activation<Card, Nvs>, role| {
            device.begin_pending(
                &mut radio_off(),
                &mut entropy(),
                &credentials(Trust::Ca),
                ATTEMPT,
                role,
            )
        };
        assert_eq!(begin(&mut device, ForgetRole::Member), Outcome::Unconfirmed);
        assert_eq!(
            begin(&mut device, ForgetRole::Member),
            Outcome::Refused(Refusal::Uncertain),
            "create, lands {lands}"
        );
        assert_eq!(disk.borrow().writes, 0);
        let mut retry = boot(&disk, Fault::None).0;
        if lands {
            assert_eq!(
                begin(&mut retry, ForgetRole::Member),
                Outcome::Refused(Refusal::WarnSoleAuthority)
            );
            assert_eq!(begin(&mut retry, WARNED), Outcome::Saved);
        } else {
            assert_eq!(begin(&mut retry, ForgetRole::Member), Outcome::Saved);
        }
    }
}

#[test]
fn an_unconfirmed_key_erase_blocks_progress_until_a_restore() {
    for lands in [true, false] {
        let disk = Shared::default();
        let mut device = active(&disk);
        disk.borrow_mut().key_unconfirmed = Some(lands);
        let report = device.forget(&mut radio_off(), ForgetRole::Member).unwrap();
        assert_eq!(
            (report.journal, report.key),
            (Saved::Saved, Saved::Unconfirmed)
        );
        assert_eq!(device.status(), Status::Off);
        let begin = |device: &mut Activation<Card, Nvs>| {
            device.begin_pending(
                &mut radio_off(),
                &mut entropy(),
                &credentials(Trust::Ca),
                ATTEMPT,
                ForgetRole::Member,
            )
        };
        assert_eq!(
            begin(&mut device),
            Outcome::Refused(Refusal::Uncertain),
            "erase, lands {lands}"
        );
        // Forget itself stays available, and a verified one is enough to stop.
        assert_eq!(
            device.forget(&mut radio_off(), ForgetRole::Member),
            Err(Refusal::WarnSoleAuthority)
        );
        let warned = ForgetRole::SoleAuthority {
            warned_and_offered_transfer: true,
        };
        assert!(device.forget(&mut radio_off(), warned).unwrap().verified());
        drop(device);
        assert_eq!(begin(&mut boot(&disk, Fault::None).0), Outcome::Saved);
    }
}

// ---- Activation boundaries (TEST-S7-02) ----------------------------------

#[test]
fn pending_save_needs_the_radio_fence_and_touches_nothing_without_it() {
    let disk = Shared::default();
    let mut device = armed(&disk, Fault::None);
    let outcome = device.begin_pending(
        &mut Wifi { on: true },
        &mut entropy(),
        &credentials(Trust::Ca),
        ATTEMPT,
        ForgetRole::Member,
    );
    assert_eq!(outcome, Outcome::Refused(Refusal::RadioOn));
    let disk = disk.borrow();
    assert_eq!((disk.writes, disk.key_writes, disk.key), (0, 0, None));
}

#[test]
fn a_full_nvs_refuses_and_keeps_other_owners_entries() {
    let disk = Shared::default();
    disk.borrow_mut().nvs_full = true;
    disk.borrow_mut()
        .other_nvs
        .push(("newt_wifi/key", [0x77; 32]));
    let mut device = armed(&disk, Fault::None);
    let outcome = device.begin_pending(
        &mut radio_off(),
        &mut entropy(),
        &credentials(Trust::Ca),
        ATTEMPT,
        ForgetRole::Member,
    );
    assert_eq!(outcome, Outcome::NotSaved);
    assert_eq!(device.status(), Status::Off);
    let disk = disk.borrow();
    assert_eq!(disk.other_nvs, [("newt_wifi/key", [0x77; 32])]);
    assert_eq!((disk.writes, disk.key), (0, None));
}

#[test]
fn a_cut_at_the_pending_save_restores_off_or_the_exact_pending_attempt() {
    // Cut after the key landed but before the journal write reached the card.
    let disk = Shared::default();
    let mut device = armed(&disk, Fault::CutLost);
    let outcome = device.begin_pending(
        &mut radio_off(),
        &mut entropy(),
        &credentials(Trust::Ca),
        ATTEMPT,
        ForgetRole::Member,
    );
    assert_eq!(outcome, Outcome::Unconfirmed);
    drop(device);
    let key = disk.borrow().key;
    assert!(key.is_some());
    assert_eq!(boot(&disk, Fault::None).0.status(), Status::Off);
    // A fresh Setup replaces the landed key from the interrupted attempt.
    let mut retry = armed(&disk, Fault::None);
    let mut fresh = NetworkEntropy::from_ready_source(Counter(0x80));
    assert_eq!(
        retry.begin_pending(
            &mut radio_off(),
            &mut fresh,
            &credentials(Trust::Ca),
            ATTEMPT,
            WARNED
        ),
        Outcome::Saved
    );
    assert_ne!(disk.borrow().key, key, "Setup reused the old key");
    assert_eq!(disk.borrow().key_writes, 2);

    // Cut after the journal write landed.
    let disk = Shared::default();
    let mut device = armed(&disk, Fault::CutLanded);
    let outcome = device.begin_pending(
        &mut radio_off(),
        &mut entropy(),
        &credentials(Trust::Ca),
        ATTEMPT,
        ForgetRole::Member,
    );
    assert_eq!(outcome, Outcome::Unconfirmed);
    drop(device);
    let (mut device, _) = boot(&disk, Fault::None);
    assert_eq!(
        device.status(),
        Status::Pending {
            attempt: ATTEMPT,
            candidate: None
        }
    );
    assert!(device.open().unwrap().keys.is_none());
}

#[test]
fn after_the_remote_commit_only_the_exact_attempt_activates() {
    let disk = Shared::default();
    let mut device = pending(&disk);
    assert_eq!(
        device.record_candidate(&mut radio_off(), ATTEMPT, CORE),
        Outcome::Saved
    );
    // The authority committed; power is cut before B saves anything else.
    drop(device);
    let (mut device, _) = boot(&disk, Fault::None);
    assert_eq!(
        device.status(),
        Status::Pending {
            attempt: ATTEMPT,
            candidate: Some(CORE)
        }
    );

    // A new transcript cannot reuse this pending enrollment.
    let other = [0xa2; 32];
    let refused = Outcome::Refused(Refusal::Attempt);
    let fresh = credentials(Trust::Ca);
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &fresh,
            other,
            ForgetRole::Member
        ),
        refused
    );
    let outcome = device.activate(
        &mut radio_off(),
        &mut entropy(),
        other,
        CORE,
        checkpoint(2),
        keys(),
    );
    assert_eq!(outcome, refused);
    // Nor can a different committed core.
    let outcome = device.activate(
        &mut radio_off(),
        &mut entropy(),
        ATTEMPT,
        [0xc2; 32],
        checkpoint(2),
        keys(),
    );
    assert_eq!(outcome, refused);
    assert_eq!(
        device.record_candidate(&mut radio_off(), ATTEMPT, [0xc2; 32]),
        refused
    );

    let outcome = device.activate(
        &mut radio_off(),
        &mut entropy(),
        ATTEMPT,
        CORE,
        checkpoint(2),
        keys(),
    );
    assert_eq!(outcome, Outcome::Saved);
    let (mut cold, _) = boot(&disk, Fault::None);
    let opened = cold.open().unwrap();
    assert_eq!(
        (*opened.keys.unwrap().id, opened.checkpoint),
        ([6; 32], checkpoint(2))
    );
}

#[test]
fn a_cut_at_the_active_save_reconciles_to_active() {
    for fault in [Fault::CutLost, Fault::CutLanded] {
        let disk = Shared::default();
        drop(pending(&disk));
        let mut device = armed(&disk, fault);
        // The radio has stopped; the cut follows.
        let outcome = device.activate(
            &mut radio_off(),
            &mut entropy(),
            ATTEMPT,
            CORE,
            checkpoint(2),
            keys(),
        );
        assert_eq!(outcome, Outcome::Unconfirmed);
        drop(device);
        let (mut device, _) = boot(&disk, Fault::None);
        if fault == Fault::CutLost {
            assert!(matches!(device.status(), Status::Pending { .. }));
            let outcome = device.activate(
                &mut radio_off(),
                &mut entropy(),
                ATTEMPT,
                CORE,
                checkpoint(2),
                keys(),
            );
            assert_eq!(outcome, Outcome::Saved);
        }
        assert_eq!(device.status(), Status::Active { enabled: true });
        assert!(device.open().unwrap().keys.is_some());
    }
}

#[test]
fn an_unconfirmed_activation_will_not_open_the_old_credentials() {
    let disk = Shared::default();
    drop(pending(&disk));
    let mut device = armed(&disk, Fault::CutLanded);
    assert_eq!(
        device.activate(
            &mut radio_off(),
            &mut entropy(),
            ATTEMPT,
            CORE,
            checkpoint(2),
            keys()
        ),
        Outcome::Unconfirmed,
    );
    assert_eq!(device.open().err(), Some(Refusal::Uncertain));
    let (mut restored, _) = boot(&disk, Fault::None);
    assert!(restored.open().unwrap().keys.is_some());
}

#[test]
fn uncertainty_takes_precedence_over_activation_status() {
    let disk = Shared::default();
    let mut device = armed(&disk, Fault::Unsynced);
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &credentials(Trust::Ca),
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Unconfirmed,
    );
    assert_eq!(device.status(), Status::Off);
    assert_eq!(
        device.activate(
            &mut radio_off(),
            &mut entropy(),
            ATTEMPT,
            CORE,
            checkpoint(2),
            keys()
        ),
        Outcome::Refused(Refusal::Uncertain),
    );
}

#[test]
fn uncertainty_takes_precedence_over_trust_replacement_status() {
    let disk = Shared::default();
    let mut device = armed(&disk, Fault::Unsynced);
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &credentials(Trust::Ca),
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Unconfirmed,
    );
    assert_eq!(device.status(), Status::Off);
    assert_eq!(
        device.replace_trust(&mut radio_off(), &mut entropy(), ApprovedTrust(Trust::Ca)),
        Outcome::Refused(Refusal::Uncertain),
    );
}

#[test]
fn activation_waits_for_the_radio_fence() {
    let disk = Shared::default();
    let mut device = pending(&disk);
    let writes = disk.borrow().writes;
    let outcome = device.activate(
        &mut Wifi { on: true },
        &mut entropy(),
        ATTEMPT,
        CORE,
        checkpoint(2),
        keys(),
    );
    assert_eq!(outcome, Outcome::Refused(Refusal::RadioOn));
    assert_eq!(disk.borrow().writes, writes);
}

#[test]
fn every_other_save_needs_the_radio_fence_and_touches_nothing_without_it() {
    let on = || Wifi { on: true };
    let refused = Outcome::Refused(Refusal::RadioOn);
    let disk = Shared::default();
    let mut device = pending(&disk);
    let touched = |disk: &Shared| (disk.borrow().writes, disk.borrow().key_writes);
    let before = touched(&disk);
    assert_eq!(
        device.record_candidate(&mut on(), ATTEMPT, CORE),
        refused,
        "record_candidate"
    );
    assert_eq!(touched(&disk), before);

    let disk = Shared::default();
    let mut device = active(&disk);
    let before = touched(&disk);
    assert_eq!(device.set_enabled(&mut on(), false), refused, "set_enabled");
    let approved = ApprovedTrust(Trust::Pin([8; 32]));
    assert_eq!(
        device.replace_trust(&mut on(), &mut entropy(), approved),
        refused,
        "replace_trust"
    );
    assert_eq!(
        device.forget(&mut on(), ForgetRole::Member),
        Err(Refusal::RadioOn),
        "forget"
    );
    assert_eq!(touched(&disk), before);
    assert_eq!(device.status(), Status::Active { enabled: true });
}

#[test]
fn an_approved_trust_replacement_saves_or_keeps_the_old_trust() {
    let disk = Shared::default();
    drop(active(&disk));
    let mut device = armed(&disk, Fault::Refuse);
    let pin = ApprovedTrust(Trust::Pin([0x51; 32]));
    assert_eq!(
        device.replace_trust(&mut radio_off(), &mut entropy(), pin),
        Outcome::NotSaved
    );
    assert_eq!(device.open().unwrap().trust, Trust::Ca);
    let pin = ApprovedTrust(Trust::Pin([0x51; 32]));
    assert_eq!(
        device.replace_trust(&mut radio_off(), &mut entropy(), pin),
        Outcome::Saved
    );
    assert_eq!(
        boot(&disk, Fault::None).0.open().unwrap().trust,
        Trust::Pin([0x51; 32])
    );
}

// ---- Off and Forget ------------------------------------------------------

#[test]
fn off_and_clean_boots_never_connect() {
    let disk = Shared::default();
    assert!(!boot_status(&mut Card(disk.clone(), Fault::None)).may_connect());
    let mut device = active(&disk);
    assert!(boot_status(&mut Card(disk.clone(), Fault::None)).may_connect());
    assert_eq!(device.set_enabled(&mut radio_off(), false), Outcome::Saved);
    assert!(!boot_status(&mut Card(disk.clone(), Fault::None)).may_connect());
    let key = disk.borrow().key;
    let disabled = disk.borrow().journal.clone();
    let mut restored = armed(&disk, Fault::None);
    assert_eq!(
        restored.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &credentials(Trust::Ca),
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Refused(Refusal::Status)
    );
    assert_eq!(restored.set_enabled(&mut radio_off(), true), Outcome::Saved);
    assert_eq!(disk.borrow().key, key, "re-enabling must keep the key");
    let journal = disk.borrow().journal.clone();
    let sealed = |bytes: &[u8]| {
        newt_hub_protocol::device::activation::decode_status(bytes)
            .unwrap()
            .1
            .to_vec()
    };
    assert_eq!(
        sealed(disabled.as_deref().unwrap()),
        sealed(journal.as_deref().unwrap())
    );
}

#[test]
fn setup_that_replaced_the_key_cannot_report_no_change() {
    let disk = Shared::default();
    disk.borrow_mut().key = Some([0xaa; 32]);
    let mut device = armed(&disk, Fault::Refuse);
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &credentials(Trust::Ca),
            ATTEMPT,
            WARNED
        ),
        Outcome::Unconfirmed,
        "Setup reported NotSaved after replacing the key"
    );
    assert_ne!(
        disk.borrow().key,
        Some([0xaa; 32]),
        "Setup reused the old key"
    );
    assert!(disk.borrow().journal.is_none());
}

#[test]
fn a_different_card_cannot_authorize_changing_a_live_key() {
    for card in [None, Some(vec![1, 9]), Some(vec![1, 0])] {
        for setup in [true, false] {
            let disk = Shared::default();
            drop(active(&disk));
            let old = disk.borrow().journal.clone();
            let key = disk.borrow().key;
            disk.borrow_mut().journal = card.clone();
            let mut device = armed(&disk, Fault::None);
            let mut fresh = NetworkEntropy::from_ready_source(Counter(0x80));
            let mut change = |role| {
                if setup {
                    device.begin_pending(
                        &mut radio_off(),
                        &mut fresh,
                        &credentials(Trust::Ca),
                        ATTEMPT,
                        role,
                    )
                } else {
                    device
                        .forget(&mut radio_off(), role)
                        .map_or_else(Outcome::Refused, |report| {
                            assert!(report.verified());
                            Outcome::Saved
                        })
                }
            };
            assert_eq!(
                change(ForgetRole::Member),
                Outcome::Refused(Refusal::WarnSoleAuthority),
                "changed a live key without a warning: card {card:?}, setup {setup}"
            );
            assert_eq!(
                (disk.borrow().journal.clone(), disk.borrow().key),
                (card.clone(), key)
            );
            assert_eq!(change(WARNED), Outcome::Saved);
            disk.borrow_mut().journal = old;
            assert!(armed(&disk, Fault::None).open().is_err());
        }
    }
}

#[test]
fn a_failed_key_read_does_not_authorize_a_key_change() {
    for setup in [true, false] {
        let disk = Shared::default();
        disk.borrow_mut().key_fail_at = Some(1);
        let mut device = armed(&disk, Fault::None);
        if setup {
            assert_eq!(
                device.begin_pending(
                    &mut radio_off(),
                    &mut entropy(),
                    &credentials(Trust::Ca),
                    ATTEMPT,
                    ForgetRole::Member
                ),
                Outcome::Refused(Refusal::WarnSoleAuthority),
                "failed read counted as Missing for Setup"
            );
        } else {
            assert_eq!(
                device.forget(&mut radio_off(), ForgetRole::Member),
                Err(Refusal::WarnSoleAuthority),
                "failed read counted as Missing for Forget"
            );
        }
        assert_eq!((disk.borrow().writes, disk.borrow().key_writes), (0, 0));
    }
}

enum UnverifiedRecord {
    StaleActive,
    StaleDisabled,
    StalePending,
    BadCiphertext,
    FailedKeyRead,
    UnreadableKey,
}

fn unverified_record_cannot_erase_the_key(record: UnverifiedRecord) {
    let disk = Shared::default();
    let mut first = pending(&disk);
    let stale_pending = disk.borrow().journal.clone().unwrap();
    assert_eq!(
        first.activate(
            &mut radio_off(),
            &mut entropy(),
            ATTEMPT,
            CORE,
            checkpoint(2),
            keys()
        ),
        Outcome::Saved
    );
    let stale_active = disk.borrow().journal.clone().unwrap();
    assert_eq!(first.set_enabled(&mut radio_off(), false), Outcome::Saved);
    let stale_disabled = disk.borrow_mut().journal.take().unwrap();
    let mut second = armed(&disk, Fault::None);
    let mut fresh = NetworkEntropy::from_ready_source(Counter(0x80));
    assert_eq!(
        second.begin_pending(
            &mut radio_off(),
            &mut fresh,
            &credentials(Trust::Ca),
            ATTEMPT,
            WARNED
        ),
        Outcome::Saved
    );
    assert_eq!(
        second.activate(
            &mut radio_off(),
            &mut fresh,
            ATTEMPT,
            CORE,
            checkpoint(2),
            keys()
        ),
        Outcome::Saved
    );
    let live = disk.borrow().journal.clone().unwrap();
    let key = disk.borrow().key;
    let suspect = match record {
        UnverifiedRecord::StaleActive => stale_active,
        UnverifiedRecord::StaleDisabled => stale_disabled,
        UnverifiedRecord::StalePending => stale_pending,
        UnverifiedRecord::BadCiphertext => {
            let mut bytes = live.clone();
            *bytes.last_mut().unwrap() ^= 1;
            bytes
        }
        UnverifiedRecord::FailedKeyRead | UnverifiedRecord::UnreadableKey => live.clone(),
    };
    disk.borrow_mut().journal = Some(suspect.clone());
    let (mut presented, restored) = boot(&disk, Fault::None);
    assert_eq!(restored, Restored::Loaded);
    if matches!(record, UnverifiedRecord::FailedKeyRead) {
        let next = disk.borrow().key_reads + 1;
        disk.borrow_mut().key_fail_at = Some(next);
    } else if matches!(record, UnverifiedRecord::UnreadableKey) {
        disk.borrow_mut().key_unreadable = true;
    } else {
        assert_eq!(presented.open().err(), Some(Refusal::Sealed));
    }
    assert_eq!(
        presented.forget(&mut radio_off(), ForgetRole::Member),
        Err(Refusal::WarnSoleAuthority),
        "an unverified record authorized forgetting the key"
    );
    assert_eq!(
        (disk.borrow().journal.clone(), disk.borrow().key),
        (Some(suspect), key)
    );
    disk.borrow_mut().journal = Some(live);
    disk.borrow_mut().key_unreadable = false;
    assert!(armed(&disk, Fault::None).open().is_ok());
}

#[test]
fn a_stale_disabled_card_cannot_authorize_forget() {
    unverified_record_cannot_erase_the_key(UnverifiedRecord::StaleDisabled);
}

#[test]
fn an_unreadable_key_cannot_authorize_forget() {
    unverified_record_cannot_erase_the_key(UnverifiedRecord::UnreadableKey);
}

/// Nothing is left to lose, so a member may clear a record without its key.
#[test]
fn a_missing_key_lets_a_member_forget_any_known_record() {
    for status in ["off", "pending", "active", "disabled"] {
        let disk = Shared::default();
        drop(match status {
            "off" => armed(&disk, Fault::None),
            "pending" => pending(&disk),
            "active" => active(&disk),
            _ => {
                let mut device = active(&disk);
                assert_eq!(device.set_enabled(&mut radio_off(), false), Outcome::Saved);
                device
            }
        });
        disk.borrow_mut().key = None;
        let mut device = armed(&disk, Fault::None);
        let report = device.forget(&mut radio_off(), ForgetRole::Member);
        assert!(report.is_ok_and(|report| report.verified()), "{status}");
        assert_eq!(armed(&disk, Fault::None).status(), Status::Off, "{status}");
    }
}

#[test]
fn a_refused_encode_leaves_no_secrets_behind() {
    let mut full = [0; MAX_PAYLOAD];
    let len = credentials(Trust::Ca).encode(&mut full).unwrap().len();
    for room in 0..len {
        let mut buffer = [0xee; MAX_PAYLOAD];
        assert!(
            credentials(Trust::Ca).encode(&mut buffer[..room]).is_err(),
            "{room}"
        );
        assert!(buffer[..room].iter().all(|byte| *byte == 0), "{room}");
    }
}

#[test]
fn zero_collection_keys_never_activate() {
    let disk = Shared::default();
    let mut device = pending(&disk);
    let before = disk.borrow().journal.clone();
    let zero = CollectionKeys {
        id: Zeroizing::new([0; 32]),
        content: Zeroizing::new([0; 32]),
    };
    assert_eq!(
        device.activate(
            &mut radio_off(),
            &mut entropy(),
            ATTEMPT,
            CORE,
            checkpoint(2),
            zero
        ),
        Outcome::Refused(Refusal::Sealed)
    );
    assert_eq!(disk.borrow().journal, before);
    assert!(
        device
            .open()
            .is_ok_and(|credentials| credentials.keys.is_none())
    );
}

#[test]
fn a_stale_active_card_cannot_authorize_forget() {
    unverified_record_cannot_erase_the_key(UnverifiedRecord::StaleActive);
}

#[test]
fn a_stale_pending_card_cannot_authorize_forget() {
    unverified_record_cannot_erase_the_key(UnverifiedRecord::StalePending);
}

#[test]
fn damaged_ciphertext_cannot_authorize_forget() {
    unverified_record_cannot_erase_the_key(UnverifiedRecord::BadCiphertext);
}

#[test]
fn a_failed_open_key_read_cannot_authorize_forget() {
    unverified_record_cannot_erase_the_key(UnverifiedRecord::FailedKeyRead);
}

#[test]
fn key_authority_reads_follow_the_radio_fence() {
    struct Fence(Shared, usize);
    impl Radio for Fence {
        fn fenced(&mut self) -> bool {
            assert_eq!(
                self.0.borrow().key_reads,
                self.1,
                "the key was read before the radio fence"
            );
            true
        }
    }
    let disk = Shared::default();
    let mut device = armed(&disk, Fault::None);
    let mut fence = Fence(disk.clone(), 0);
    assert_eq!(
        device.begin_pending(
            &mut fence,
            &mut entropy(),
            &credentials(Trust::Ca),
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Saved
    );
    assert_eq!(disk.borrow().key_reads, 1);
    fence.1 = 1;
    assert!(
        device
            .forget(&mut fence, ForgetRole::Member)
            .unwrap()
            .verified()
    );
    assert_eq!(disk.borrow().key_reads, 2);
}

#[test]
fn a_sealing_refusal_preserves_the_key_and_the_journal() {
    struct KeyOnly;
    impl TryRng for KeyOnly {
        type Error = core::fmt::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!()
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!()
        }
        fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
            if bytes.len() != 32 {
                return Err(core::fmt::Error);
            }
            bytes.fill(0x42);
            Ok(())
        }
    }
    impl TryCryptoRng for KeyOnly {}

    let disk = Shared::default();
    disk.borrow_mut().key = Some([0x51; 32]);
    let mut entropy = NetworkEntropy::from_ready_source(KeyOnly);
    let outcome = armed(&disk, Fault::None).begin_pending(
        &mut radio_off(),
        &mut entropy,
        &credentials(Trust::Ca),
        ATTEMPT,
        WARNED,
    );
    assert_eq!(outcome, Outcome::Refused(Refusal::Sealed));
    assert_eq!(
        (disk.borrow().key, disk.borrow().writes),
        (Some([0x51; 32]), 0),
        "key changed before sealing"
    );
}

#[test]
fn activation_checks_the_collection_and_reseal_checks_the_key_again() {
    let disk = Shared::default();
    let mut device = pending(&disk);
    let before = disk.borrow().journal.clone();
    let mut wrong = checkpoint(2);
    wrong.collection[0] ^= 1;
    assert_eq!(
        device.activate(
            &mut radio_off(),
            &mut entropy(),
            ATTEMPT,
            CORE,
            wrong,
            keys()
        ),
        Outcome::Refused(Refusal::Attempt),
        "activation accepted a different collection"
    );
    let next_seal_read = disk.borrow().key_reads + 2;
    disk.borrow_mut().key_fail_at = Some(next_seal_read);
    assert_eq!(
        device.activate(
            &mut radio_off(),
            &mut entropy(),
            ATTEMPT,
            CORE,
            checkpoint(2),
            keys()
        ),
        Outcome::Refused(Refusal::Key),
        "reseal ignored failure to re-read the key"
    );
    assert_eq!(disk.borrow().journal, before);
}

#[test]
fn a_verified_forget_leaves_an_old_card_copy_unusable() {
    let disk = Shared::default();
    let mut device = active(&disk);
    let copied = disk.borrow().journal.clone();
    let report = device.forget(&mut radio_off(), ForgetRole::Member).unwrap();
    assert!(report.verified());
    assert_eq!(device.status(), Status::Off);
    assert!(!boot_status(&mut Card(disk.clone(), Fault::None)).may_connect());

    // Someone restores the copied card record. It names an active device,
    // but nothing here can open it any more.
    disk.borrow_mut().journal = copied;
    let (mut device, _) = boot(&disk, Fault::None);
    assert!(matches!(device.status(), Status::Active { .. }));
    assert_eq!(device.open().err(), Some(Refusal::Key));
}

#[test]
fn forget_reports_a_failed_erase_and_a_failed_sync_separately() {
    let disk = Shared::default();
    let mut device = active(&disk);
    disk.borrow_mut().erase_fails = true;
    let report = device.forget(&mut radio_off(), ForgetRole::Member).unwrap();
    assert_eq!(
        (report.journal, report.key),
        (Saved::Saved, Saved::NotSaved)
    );
    assert!(!report.verified());
    assert_eq!(device.status(), Status::Off);
    assert!(
        disk.borrow().key.is_some(),
        "an older card copy could still open"
    );

    let disk = Shared::default();
    drop(active(&disk));
    let mut device = armed(&disk, Fault::Unsynced);
    let report = device.forget(&mut radio_off(), ForgetRole::Member).unwrap();
    assert_eq!(
        (report.journal, report.key),
        (Saved::Unconfirmed, Saved::Saved)
    );
    assert!(!report.verified());
    assert_eq!(device.status(), Status::Off);
    // The journal still says active on the card, but the key is gone.
    let (mut device, _) = boot(&disk, Fault::None);
    assert_eq!(device.open().err(), Some(Refusal::Key));
}

#[test]
fn a_sole_authority_forget_waits_for_the_warning_and_transfer_offer() {
    let disk = Shared::default();
    let mut device = active(&disk);
    let unwarned = ForgetRole::SoleAuthority {
        warned_and_offered_transfer: false,
    };
    assert_eq!(
        device.forget(&mut radio_off(), unwarned),
        Err(Refusal::WarnSoleAuthority)
    );
    assert!(disk.borrow().key.is_some());
    assert_eq!(device.status(), Status::Active { enabled: true });
    let warned = ForgetRole::SoleAuthority {
        warned_and_offered_transfer: true,
    };
    assert!(device.forget(&mut radio_off(), warned).unwrap().verified());
}

#[test]
fn private_confirmation_authorizes_forget_but_never_setup_over_a_live_key() {
    let disk = Shared::default();
    drop(active(&disk));
    let original = disk.borrow().journal.clone();
    // A blank substitute card is not evidence that the device has no key.
    disk.borrow_mut().journal = None;
    let key = disk.borrow().key;
    let mut device = armed(&disk, Fault::None);
    let confirmed = ForgetRole::AcknowledgedPrivateForget;
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &credentials(Trust::Ca),
            ATTEMPT,
            confirmed
        ),
        Outcome::Refused(Refusal::WarnSoleAuthority)
    );
    assert_eq!(
        device.forget(&mut radio_off(), ForgetRole::Member),
        Err(Refusal::WarnSoleAuthority)
    );
    assert_eq!(
        device.forget(&mut Wifi { on: true }, confirmed),
        Err(Refusal::RadioOn)
    );
    assert!(disk.borrow().journal.is_none());
    assert_eq!(disk.borrow().key, key);
    assert!(
        device
            .forget(&mut radio_off(), confirmed)
            .unwrap()
            .verified()
    );
    assert!(disk.borrow().key.is_none());
    disk.borrow_mut().journal = original;
    assert_eq!(armed(&disk, Fault::None).open().err(), Some(Refusal::Key));
}

#[test]
fn private_forget_supersedes_a_newer_outer_record() {
    let disk = Shared::default();
    drop(active(&disk));
    disk.borrow_mut().outer_newer = true;
    let mut device = armed(&disk, Fault::None);
    assert_eq!(device.status(), Status::Newer);
    let report = device
        .forget(&mut radio_off(), ForgetRole::AcknowledgedPrivateForget)
        .unwrap();
    assert!(report.verified());
    assert_eq!(armed(&disk, Fault::None).status(), Status::Off);
    assert!(disk.borrow().key.is_none());
}

#[test]
fn forget_then_a_fresh_join_clears_an_orphaned_pending_enrollment() {
    let disk = Shared::default();
    let mut device = pending(&disk);
    // The relay expired before this joiner read its wrap.
    assert!(
        device
            .forget(&mut radio_off(), ForgetRole::Member)
            .unwrap()
            .verified()
    );
    let other = [0xa3; 32];
    let outcome = device.begin_pending(
        &mut radio_off(),
        &mut entropy(),
        &credentials(Trust::Ca),
        other,
        ForgetRole::Member,
    );
    assert_eq!(outcome, Outcome::Saved);
    assert_eq!(
        device.status(),
        Status::Pending {
            attempt: other,
            candidate: None
        }
    );
}

// ---- Newer format records ------------------------------------------------

fn sealed_raw_payload(key: &[u8; 32], mut payload: Vec<u8>) -> Vec<u8> {
    let mut out = [0; MAX_RECORD];
    seal::seal(
        &mut entropy(),
        key,
        &COLLECTION,
        Purpose::Credentials,
        &mut payload,
        &mut out,
    )
    .unwrap()
    .to_vec()
}

fn active_journal_bytes(enabled: bool, sealed: &[u8]) -> Vec<u8> {
    let mut out = vec![1, 2, u8::from(enabled)];
    out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
    out.extend_from_slice(sealed);
    out
}

fn pending_journal_bytes(attempt: [u8; 32], sealed: &[u8]) -> Vec<u8> {
    let mut out = vec![1, 1];
    out.extend_from_slice(&attempt);
    out.push(0);
    out.extend_from_slice(&[0; 32]);
    out.extend_from_slice(&(sealed.len() as u16).to_be_bytes());
    out.extend_from_slice(sealed);
    out
}

/// Build a canonical CBOR array `[36, version, ...]` representing a future
/// DeviceCredentials schema (including extra fields v1 does not know).
fn newer_credentials_cbor(version: u64) -> Vec<u8> {
    let mut buf = [0; MAX_PAYLOAD];
    let mut enc = newt_hub_protocol::Encoder::new(&mut buf);
    enc.array(4).unwrap();
    enc.uint(36).unwrap();
    enc.uint(version).unwrap();
    enc.text(ORIGIN).unwrap();
    enc.bytes(&COLLECTION).unwrap();
    enc.finish().to_vec()
}

fn assert_readable_newer_blocks_everything_except_warned_forget(disk: &Shared) {
    let before_journal = disk.borrow().journal.clone();
    let before_key = disk.borrow().key;
    let before_reads = disk.borrow().key_reads;

    let status = boot_status(&mut Card(disk.clone(), Fault::None));
    assert_eq!(status, Status::Newer, "boot_status must distinguish Newer");
    assert!(!status.may_connect(), "Newer must never connect");
    assert_eq!(
        open_journal(&mut Card(disk.clone(), Fault::None), &mut Nvs(disk.clone())).err(),
        Some(Unopened::Restored(Restored::Newer)),
        "open_journal must report Restored::Newer without loading the key",
    );
    let (mut device, restored) = boot(disk, Fault::None);
    assert_eq!(
        restored,
        Restored::Newer,
        "restore must report Restored::Newer"
    );
    assert_eq!(
        device.status(),
        Status::Newer,
        "status must distinguish Newer"
    );
    assert!(!device.status().may_connect());
    assert_eq!(
        disk.borrow().key_reads,
        before_reads,
        "outer Newer must not read the NVS key"
    );

    let pending_creds = credentials(Trust::Ca);
    assert_eq!(device.open().err(), Some(Refusal::Newer));
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &pending_creds,
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Refused(Refusal::Newer),
    );
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &pending_creds,
            ATTEMPT,
            WARNED
        ),
        Outcome::Refused(Refusal::Newer),
    );
    assert_eq!(
        device.record_candidate(&mut radio_off(), ATTEMPT, CORE),
        Outcome::Refused(Refusal::Newer)
    );
    assert_eq!(
        device.activate(
            &mut radio_off(),
            &mut entropy(),
            ATTEMPT,
            CORE,
            checkpoint(2),
            keys()
        ),
        Outcome::Refused(Refusal::Newer),
    );
    assert_eq!(
        device.set_enabled(&mut radio_off(), false),
        Outcome::Refused(Refusal::Newer)
    );
    assert_eq!(
        device.set_enabled(&mut radio_off(), true),
        Outcome::Refused(Refusal::Newer)
    );
    assert_eq!(
        device.replace_trust(
            &mut radio_off(),
            &mut entropy(),
            ApprovedTrust(Trust::Pin([8; 32]))
        ),
        Outcome::Refused(Refusal::Newer),
    );
    assert_eq!(
        device.forget(&mut radio_off(), ForgetRole::Member),
        Err(Refusal::WarnSoleAuthority)
    );
    assert_eq!(
        device.forget(
            &mut radio_off(),
            ForgetRole::SoleAuthority {
                warned_and_offered_transfer: false
            }
        ),
        Err(Refusal::WarnSoleAuthority),
    );

    assert_eq!(
        disk.borrow().journal,
        before_journal,
        "Newer record changed"
    );
    assert_eq!(disk.borrow().key, before_key, "NVS key changed");
    assert_eq!(disk.borrow().writes, 0, "Newer record was written");
    assert_eq!(disk.borrow().key_writes, 0, "NVS key was written");
    assert_eq!(
        disk.borrow().key_reads,
        before_reads,
        "outer Newer read the NVS key"
    );

    let report = device.forget(&mut radio_off(), WARNED).unwrap();
    assert!(report.verified(), "warned Forget must succeed on Newer");
    assert_eq!(device.status(), Status::Off);
    assert_eq!(disk.borrow().key, None);
    assert_eq!(
        device.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &pending_creds,
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Saved,
    );
}

#[test]
fn outer_and_journal_newer_records_never_connect_or_overwrite_and_require_warned_forget() {
    // 1. Outer envelope reported JournalLoad::Newer (with and without an NVS key).
    for key in [None, Some([0x5a; 32])] {
        let disk = Shared::default();
        disk.borrow_mut().outer_newer = true;
        disk.borrow_mut().journal = Some(vec![0xaa; 64]);
        disk.borrow_mut().key = key;
        assert_readable_newer_blocks_everything_except_warned_forget(&disk);
    }

    // 2. Inner activation journal version != 1 (v2, v0, arbitrary body).
    for (body, key) in [
        (vec![2, 0], Some([0x5b; 32])),
        (vec![2, 2, 1, 0, 4, 1, 2, 3, 4], Some([0x5c; 32])),
        (vec![0, 0], None),
    ] {
        let disk = Shared::default();
        disk.borrow_mut().journal = Some(body);
        disk.borrow_mut().key = key;
        assert_readable_newer_blocks_everything_except_warned_forget(&disk);
    }
}

#[test]
fn newer_sealing_header_version_or_suite_is_newer_while_damaged_v1_stays_corrupt() {
    let key = [0x61; 32];
    let mut valid_sealed = sealed_raw_payload(
        &key,
        credentials(Trust::Ca)
            .encode(&mut [0; MAX_PAYLOAD])
            .unwrap()
            .to_vec(),
    );
    // Byte layout: [85, 18, 35, 85, 18, 34, version(1), suite(1), ...]
    assert_eq!(&valid_sealed[..8], &[0x85, 0x18, 35, 0x85, 0x18, 34, 1, 1]);

    // Bump LocalSealingHeader version to 2, and suite to 2: both are Newer.
    for (at, value) in [(6, 2u8), (6, 0u8), (7, 2u8)] {
        let mut newer_sealed = valid_sealed.clone();
        newer_sealed[at] = value;
        let disk = Shared::default();
        disk.borrow_mut().key = Some(key);
        disk.borrow_mut().journal = Some(active_journal_bytes(true, &newer_sealed));
        assert_readable_newer_blocks_everything_except_warned_forget(&disk);
    }

    // Wrong outer tag (not Form::LocalSealedRecord = 35) with a v2 inner header
    // must stay Corrupt rather than reading as Newer.
    let mut wrong_outer = valid_sealed.clone();
    wrong_outer[2] = 36;
    wrong_outer[6] = 2;
    let disk = Shared::default();
    disk.borrow_mut().key = Some(key);
    disk.borrow_mut().journal = Some(active_journal_bytes(true, &wrong_outer));
    let (device, restored) = boot(&disk, Fault::None);
    assert_eq!(
        (device.status(), restored),
        (Status::Off, Restored::Corrupt),
        "wrong outer tag with v2 header looked Newer",
    );

    // M1: v2 LocalSealingHeader with sealed lengths 950, 951 and 1,014 (all fit
    // in MAX_JOURNAL = 1,019 after the 5-byte Active prefix) must read Newer,
    // while v1 headers over MAX_RECORD (950) stay Corrupt.
    for sealed_len in [950usize, 951, 1014] {
        let mut v2 = vec![0xaa; sealed_len];
        v2[..8].copy_from_slice(&[0x85, 0x18, 35, 0x85, 0x18, 34, 2, 1]);
        let disk = Shared::default();
        disk.borrow_mut().key = Some(key);
        disk.borrow_mut().journal = Some(active_journal_bytes(true, &v2));
        let (device, restored) = boot(&disk, Fault::None);
        assert_eq!(
            (device.status(), restored),
            (Status::Newer, Restored::Newer),
            "v2 sealing header of {sealed_len} B must read Newer",
        );

        if sealed_len > MAX_RECORD {
            let mut v1_oversize = v2;
            v1_oversize[6] = 1;
            disk.borrow_mut().journal = Some(active_journal_bytes(true, &v1_oversize));
            let (device, restored) = boot(&disk, Fault::None);
            assert_eq!(
                (device.status(), restored),
                (Status::Off, Restored::Corrupt),
                "v1 sealing header of {sealed_len} B must stay Corrupt",
            );
        }
    }

    // Damaged v1 LocalSealingHeader (version 1, suite 1, truncated or wrong inner bytes) stays Corrupt.
    valid_sealed.truncate(12);
    let disk = Shared::default();
    disk.borrow_mut().key = Some(key);
    disk.borrow_mut().journal = Some(active_journal_bytes(true, &valid_sealed));
    let (device, restored) = boot(&disk, Fault::None);
    assert_eq!(
        (device.status(), restored),
        (Status::Off, Restored::Corrupt)
    );
}

#[test]
fn inner_newer_credentials_inside_aead_never_connect_or_overwrite_and_require_warned_forget() {
    let key = [0x71; 32];
    for version in [2u64, 0u64] {
        let sealed = sealed_raw_payload(&key, newer_credentials_cbor(version));

        // Active inner-newer record.
        let active_bytes = active_journal_bytes(true, &sealed);
        let disk = Shared::default();
        disk.borrow_mut().key = Some(key);
        disk.borrow_mut().journal = Some(active_bytes.clone());

        // Sync boot path: open_journal decrypts under NVS key and refuses Newer.
        assert_eq!(
            open_journal(&mut Card(disk.clone(), Fault::None), &mut Nvs(disk.clone())).err(),
            Some(Unopened::Refused(Refusal::Newer)),
            "inner credentials v{version} must fail open_journal with Refusal::Newer",
        );

        // Fresh boot: Off (set_enabled(false)) WITHOUT calling open() first must refuse
        // and leave both the journal and key byte-identical.
        let (mut device, restored) = boot(&disk, Fault::None);
        assert_eq!(restored, Restored::Loaded);
        assert_eq!(
            device.set_enabled(&mut radio_off(), false),
            Outcome::Refused(Refusal::Newer)
        );
        assert_eq!(
            device.status(),
            Status::Newer,
            "inner Newer must update status to Status::Newer"
        );
        assert!(!device.status().may_connect());
        assert_eq!(
            disk.borrow().journal.as_deref(),
            Some(active_bytes.as_slice())
        );
        assert_eq!(disk.borrow().key, Some(key));
        assert_eq!((disk.borrow().writes, disk.borrow().key_writes), (0, 0));

        // Fresh boot: set_enabled(true), replace_trust, begin_pending, forget(Member) all leave bytes untouched.
        for action in ["open", "on", "trust", "setup", "member_forget"] {
            let (mut device, _) = boot(&disk, Fault::None);
            match action {
                "open" => assert_eq!(device.open().err(), Some(Refusal::Newer)),
                "on" => assert_eq!(
                    device.set_enabled(&mut radio_off(), true),
                    Outcome::Refused(Refusal::Newer)
                ),
                "trust" => assert_eq!(
                    device.replace_trust(
                        &mut radio_off(),
                        &mut entropy(),
                        ApprovedTrust(Trust::Pin([9; 32]))
                    ),
                    Outcome::Refused(Refusal::Newer),
                ),
                "setup" => assert_eq!(
                    device.begin_pending(
                        &mut radio_off(),
                        &mut entropy(),
                        &credentials(Trust::Ca),
                        ATTEMPT,
                        WARNED
                    ),
                    Outcome::Refused(Refusal::Status),
                ),
                _ => assert_eq!(
                    device.forget(&mut radio_off(), ForgetRole::Member),
                    Err(Refusal::WarnSoleAuthority)
                ),
            }
            if action != "setup" {
                assert_eq!(
                    device.status(),
                    Status::Newer,
                    "{action} must leave status Newer"
                );
            }
            assert_eq!(
                disk.borrow().journal.as_deref(),
                Some(active_bytes.as_slice()),
                "{action}"
            );
            assert_eq!(disk.borrow().key, Some(key), "{action}");
            assert_eq!(
                (disk.borrow().writes, disk.borrow().key_writes),
                (0, 0),
                "{action}"
            );
        }

        // Pending inner-newer record: same-attempt begin_pending, record_candidate, activate refuse Newer.
        let pending_bytes = pending_journal_bytes(ATTEMPT, &sealed);
        let pdisk = Shared::default();
        pdisk.borrow_mut().key = Some(key);
        pdisk.borrow_mut().journal = Some(pending_bytes.clone());
        for action in ["setup_same", "candidate", "activate"] {
            let (mut device, _) = boot(&pdisk, Fault::None);
            let outcome = match action {
                "setup_same" => device.begin_pending(
                    &mut radio_off(),
                    &mut entropy(),
                    &credentials(Trust::Ca),
                    ATTEMPT,
                    ForgetRole::Member,
                ),
                "candidate" => device.record_candidate(&mut radio_off(), ATTEMPT, CORE),
                _ => device.activate(
                    &mut radio_off(),
                    &mut entropy(),
                    ATTEMPT,
                    CORE,
                    checkpoint(2),
                    keys(),
                ),
            };
            assert_eq!(outcome, Outcome::Refused(Refusal::Newer), "{action}");
            assert_eq!(device.status(), Status::Newer, "{action}");
            assert_eq!(
                pdisk.borrow().journal.as_deref(),
                Some(pending_bytes.as_slice()),
                "{action}"
            );
            assert_eq!(pdisk.borrow().key, Some(key), "{action}");
            assert_eq!(
                (pdisk.borrow().writes, pdisk.borrow().key_writes),
                (0, 0),
                "{action}"
            );
        }

        // Warned Forget works on inner-newer records.
        let (mut device, _) = boot(&disk, Fault::None);
        assert!(device.forget(&mut radio_off(), WARNED).unwrap().verified());
        assert_eq!(device.status(), Status::Off);
        assert_eq!(disk.borrow().key, None);
    }
}

#[test]
fn damaged_aead_or_known_v1_credentials_never_look_newer() {
    let key = [0x72; 32];
    // 1. Corrupt ciphertext/tag of an inner-newer record: AEAD fails -> Sealed, never Newer.
    let mut sealed = sealed_raw_payload(&key, newer_credentials_cbor(2));
    *sealed.last_mut().unwrap() ^= 1;
    let disk = Shared::default();
    disk.borrow_mut().key = Some(key);
    disk.borrow_mut().journal = Some(active_journal_bytes(true, &sealed));
    assert_eq!(
        open_journal(&mut Card(disk.clone(), Fault::None), &mut Nvs(disk.clone())).err(),
        Some(Unopened::Refused(Refusal::Sealed)),
        "damaged AEAD must never look Newer",
    );
    let (mut device, _) = boot(&disk, Fault::None);
    assert_eq!(device.open().err(), Some(Refusal::Sealed));
    assert_ne!(device.status(), Status::Newer);

    // 2. Malformed v1 DeviceCredentials ([36, 1, ...]) sealed under the real key -> Sealed, never Newer.
    let sealed_bad_v1 = sealed_raw_payload(&key, newer_credentials_cbor(1));
    disk.borrow_mut().journal = Some(active_journal_bytes(true, &sealed_bad_v1));
    assert_eq!(
        open_journal(&mut Card(disk.clone(), Fault::None), &mut Nvs(disk.clone())).err(),
        Some(Unopened::Refused(Refusal::Sealed)),
        "malformed v1 credentials must stay Sealed, not Newer",
    );

    // 3. Unknown CBOR tag ([99, 2, ...]) sealed under the real key -> Sealed, never Newer.
    let mut bad_tag = [0; 32];
    let mut enc = newt_hub_protocol::Encoder::new(&mut bad_tag);
    enc.array(2).unwrap();
    enc.uint(99).unwrap();
    enc.uint(2).unwrap();
    let sealed_bad_tag = sealed_raw_payload(&key, enc.finish().to_vec());
    disk.borrow_mut().journal = Some(active_journal_bytes(true, &sealed_bad_tag));
    assert_eq!(
        open_journal(&mut Card(disk.clone(), Fault::None), &mut Nvs(disk.clone())).err(),
        Some(Unopened::Refused(Refusal::Sealed)),
        "unknown tag must not look Newer",
    );
}

#[test]
fn off_saves_when_key_is_unreadable_missing_or_stale_and_stays_off_when_key_returns() {
    for case in ["unreadable", "missing", "stale"] {
        let disk = Shared::default();
        drop(active(&disk));
        let real_key = disk.borrow().key.unwrap();
        match case {
            "unreadable" => disk.borrow_mut().key_unreadable = true,
            "missing" => disk.borrow_mut().key = None,
            _ => disk.borrow_mut().key = Some([0xee; 32]),
        }
        let expected_on_refusal = if case == "stale" {
            Refusal::Sealed
        } else {
            Refusal::Key
        };

        // On requires a successful open, so it refuses under all three key states.
        let (mut device, _) = boot(&disk, Fault::None);
        assert_eq!(
            device.set_enabled(&mut radio_off(), true),
            Outcome::Refused(expected_on_refusal),
            "On must refuse when key is {case}",
        );

        // Off must still save durably when the key is unreadable, missing or stale.
        assert_eq!(
            device.set_enabled(&mut radio_off(), false),
            Outcome::Saved,
            "Off must save when key is {case}",
        );
        assert_eq!(device.status(), Status::Active { enabled: false }, "{case}");

        // Once the real key becomes readable again, the reader stays durably Off
        // and the credentials still open under it.
        disk.borrow_mut().key_unreadable = false;
        disk.borrow_mut().key = Some(real_key);
        let (mut cold, restored) = boot(&disk, Fault::None);
        assert_eq!(
            (cold.status(), restored),
            (Status::Active { enabled: false }, Restored::Loaded),
            "{case}"
        );
        assert!(
            !boot_status(&mut Card(disk.clone(), Fault::None)).may_connect(),
            "{case}"
        );
        assert!(
            cold.open().is_ok(),
            "{case}: credentials must still open once key returns"
        );
        // Re-enabling On now succeeds with the real key back.
        assert_eq!(
            cold.set_enabled(&mut radio_off(), true),
            Outcome::Saved,
            "{case}"
        );
    }
}

#[test]
fn idempotent_retries_obey_the_radio_fence_and_inner_newer_forget_reads_key_once() {
    let disk = Shared::default();
    let mut device = pending(&disk);
    assert_eq!(
        device.record_candidate(&mut radio_off(), ATTEMPT, CORE),
        Outcome::Saved
    );
    let reads = disk.borrow().key_reads;
    assert_eq!(
        device.begin_pending(
            &mut Wifi { on: true },
            &mut entropy(),
            &credentials(Trust::Ca),
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Refused(Refusal::RadioOn),
        "begin_pending retry bypassed the radio fence",
    );
    assert_eq!(
        device.record_candidate(&mut Wifi { on: true }, ATTEMPT, CORE),
        Outcome::Refused(Refusal::RadioOn),
        "record_candidate retry bypassed the radio fence",
    );
    assert_eq!(
        disk.borrow().key_reads,
        reads,
        "radio-on retry read the NVS key"
    );

    let disk = Shared::default();
    let mut device = active(&disk);
    let reads = disk.borrow().key_reads;
    assert_eq!(
        device.set_enabled(&mut Wifi { on: true }, true),
        Outcome::Refused(Refusal::RadioOn),
        "set_enabled(true) retry bypassed the radio fence",
    );
    assert_eq!(
        disk.borrow().key_reads,
        reads,
        "radio-on On retry read the NVS key"
    );

    // Inner-newer member Forget must stop after open() discovers Newer and
    // never fall through to KeyChange::for_empty_key for a second key read.
    let key = [0x73; 32];
    let sealed = sealed_raw_payload(&key, newer_credentials_cbor(2));
    let disk = Shared::default();
    disk.borrow_mut().key = Some(key);
    disk.borrow_mut().journal = Some(active_journal_bytes(true, &sealed));
    let (mut device, _) = boot(&disk, Fault::None);
    let reads = disk.borrow().key_reads;
    assert_eq!(
        device.forget(&mut radio_off(), ForgetRole::Member),
        Err(Refusal::WarnSoleAuthority)
    );
    assert_eq!(
        disk.borrow().key_reads,
        reads + 1,
        "inner-newer member Forget fell through to a second key read"
    );
}

#[test]
fn wrong_collection_and_bad_payload_refuse_on_and_member_forget() {
    let key = [0x82; 32];

    // 1. Valid active credentials sealed under a different outer collection hash.
    let mut active_creds = credentials(Trust::Ca);
    active_creds.keys = Some(keys());
    let mut plain = active_creds.encode(&mut [0; MAX_PAYLOAD]).unwrap().to_vec();
    let other_collection = [0x99; 32];
    assert_ne!(other_collection, COLLECTION);
    let mut out = [0; MAX_RECORD];
    let wrong_collection_sealed = seal::seal(
        &mut entropy(),
        &key,
        &other_collection,
        Purpose::Credentials,
        &mut plain,
        &mut out,
    )
    .unwrap()
    .to_vec();

    // 2. Malformed plaintext sealed cleanly under the right key and collection.
    let bad_payload_sealed = sealed_raw_payload(&key, vec![0x82, 0x18, 36, 1]);

    for (label, sealed) in [
        ("wrong collection", wrong_collection_sealed),
        ("bad payload", bad_payload_sealed),
    ] {
        let disk = Shared::default();
        disk.borrow_mut().key = Some(key);
        let before = active_journal_bytes(false, &sealed);
        disk.borrow_mut().journal = Some(before.clone());

        let (mut device, restored) = boot(&disk, Fault::None);
        assert_eq!(restored, Restored::Loaded, "{label}");
        assert_eq!(
            device.status(),
            Status::Active { enabled: false },
            "{label}"
        );

        assert_eq!(
            device.set_enabled(&mut radio_off(), true),
            Outcome::Refused(Refusal::Sealed),
            "{label} allowed On",
        );
        assert_eq!(
            device.status(),
            Status::Active { enabled: false },
            "{label}"
        );
        assert_eq!(
            disk.borrow().journal.as_deref(),
            Some(before.as_slice()),
            "{label}"
        );

        assert_eq!(
            device.forget(&mut radio_off(), ForgetRole::Member),
            Err(Refusal::WarnSoleAuthority),
            "{label} authorized member Forget",
        );
        assert_eq!(disk.borrow().key, Some(key), "{label} erased key");
        assert_eq!(
            disk.borrow().journal.as_deref(),
            Some(before.as_slice()),
            "{label}"
        );
    }
}

#[test]
fn off_over_inner_newer_without_key_changes_only_off_byte_and_reads_newer_when_key_returns() {
    let key = [0x83; 32];
    let sealed = sealed_raw_payload(&key, newer_credentials_cbor(2));
    let before = active_journal_bytes(true, &sealed);

    for (label, key_present, key_unreadable) in [
        ("missing key", None, false),
        ("unreadable key", Some(key), true),
    ] {
        let disk = Shared::default();
        disk.borrow_mut().key = key_present;
        disk.borrow_mut().key_unreadable = key_unreadable;
        disk.borrow_mut().journal = Some(before.clone());

        let (mut device, restored) = boot(&disk, Fault::None);
        assert_eq!(restored, Restored::Loaded, "{label}");
        assert_eq!(device.status(), Status::Active { enabled: true }, "{label}");
        assert_eq!(
            device.set_enabled(&mut radio_off(), false),
            Outcome::Saved,
            "{label}: Off over inner-Newer without key must save",
        );
        assert_eq!(
            device.status(),
            Status::Active { enabled: false },
            "{label}"
        );

        let after = disk.borrow().journal.clone().unwrap();
        assert_eq!(after.len(), before.len(), "{label}: journal length changed");
        assert_eq!(
            (before[2], after[2]),
            (1, 0),
            "{label}: enabled/Off byte did not flip"
        );
        assert_eq!(&after[..2], &before[..2], "{label}: header bytes changed");
        assert_eq!(&after[3..], &before[3..], "{label}: sealed bytes changed");

        // Once the key returns, the saved Off record reads Newer again.
        disk.borrow_mut().key = Some(key);
        disk.borrow_mut().key_unreadable = false;
        assert_eq!(
            open_journal(&mut Card(disk.clone(), Fault::None), &mut Nvs(disk.clone())).err(),
            Some(Unopened::Refused(Refusal::Newer)),
            "{label}: open_journal must read Newer once key returns",
        );
        let (mut device, restored) = boot(&disk, Fault::None);
        assert_eq!(restored, Restored::Loaded, "{label}");
        assert_eq!(
            device.status(),
            Status::Active { enabled: false },
            "{label}"
        );
        assert!(!device.status().may_connect(), "{label}");
        assert_eq!(
            device.set_enabled(&mut radio_off(), true),
            Outcome::Refused(Refusal::Newer),
            "{label}: On must read Newer once key returns",
        );
        assert_eq!(device.status(), Status::Newer, "{label}");
        assert_eq!(device.open().err(), Some(Refusal::Newer), "{label}");
        assert_eq!(
            device.forget(&mut radio_off(), ForgetRole::Member),
            Err(Refusal::WarnSoleAuthority),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn verify_inner_leaves_no_secrets_in_dead_stack() {
    #[inline(never)]
    fn warm_stack() {
        let mut buf = [0u8; 16_384];
        core::hint::black_box(&mut buf);
    }

    #[inline(never)]
    fn capture_dead_stack(out: &mut [u8; 16_384]) {
        // Copy the already-mapped dead stack region below rsp into heap memory
        // without creating a Rust reference to uninitialized stack memory.
        unsafe {
            core::arch::asm!(
                "mov rsi, rsp",
                "sub rsi, {len}",
                "cld",
                "rep movsb",
                in("rdi") out.as_mut_ptr(),
                in("rcx") out.len(),
                len = const 16_384usize,
                out("rsi") _,
                lateout("rdi") _,
                lateout("rcx") _,
                options(nostack),
            );
        }
    }

    let make_secret = |tag: u8| -> [u8; 32] {
        core::array::from_fn(|i| {
            tag.wrapping_mul(17)
                .wrapping_add(i as u8)
                .wrapping_add(0x31)
        })
    };
    let signing = make_secret(1);
    let service = make_secret(2);
    let wrap = make_secret(3);
    let id_key = make_secret(4);
    let content_key = make_secret(5);
    let creds = DeviceCredentials::new(
        ORIGIN,
        Trust::Pin([0x5e; 32]),
        [4; 16],
        [5; 16],
        DeviceSecrets {
            signing: Zeroizing::new(signing),
            service: Zeroizing::new(service),
            wrap: Zeroizing::new(wrap),
        },
        checkpoint(1),
    )
    .unwrap();
    let ckeys = CollectionKeys {
        id: Zeroizing::new(id_key),
        content: Zeroizing::new(content_key),
    };

    // Pending record for begin_pending retry and record_candidate.
    let pdisk = Shared::default();
    let mut pdev = Box::new(
        Activation::restore_in(
            Card(pdisk.clone(), Fault::None),
            Nvs(pdisk.clone()),
            Box::new([0u8; ACTIVATION_BYTES]),
        )
        .0,
    );
    assert_eq!(
        pdev.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &creds,
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Saved,
    );
    let p_nvs = pdisk.borrow().key.unwrap();

    // Active record for Off and On.
    let adisk = Shared::default();
    let mut adev = Box::new(
        Activation::restore_in(
            Card(adisk.clone(), Fault::None),
            Nvs(adisk.clone()),
            Box::new([0u8; ACTIVATION_BYTES]),
        )
        .0,
    );
    assert_eq!(
        adev.begin_pending(
            &mut radio_off(),
            &mut entropy(),
            &creds,
            ATTEMPT,
            ForgetRole::Member
        ),
        Outcome::Saved,
    );
    assert_eq!(
        adev.activate(
            &mut radio_off(),
            &mut entropy(),
            ATTEMPT,
            CORE,
            checkpoint(2),
            ckeys
        ),
        Outcome::Saved,
    );
    let a_nvs = adisk.borrow().key.unwrap();

    let mut dump = Box::new([0u8; 16_384]);
    let mut check = |label: &str, needles: &[(&str, [u8; 32])], f: &mut dyn FnMut()| {
        #[inline(never)]
        fn run(f: &mut dyn FnMut()) {
            f();
        }
        warm_stack();
        run(f);
        capture_dead_stack(&mut dump);
        for &(name, needle) in needles {
            assert!(
                !dump.windows(needle.len()).any(|w| w == needle),
                "{label} left {name} secret bytes in dead stack",
            );
        }
    };

    let p_needles = [
        ("signing", signing),
        ("service", service),
        ("wrap", wrap),
        ("nvs", p_nvs),
    ];
    let a_needles = [
        ("signing", signing),
        ("service", service),
        ("wrap", wrap),
        ("id", id_key),
        ("content", content_key),
        ("nvs", a_nvs),
    ];

    check("begin_pending retry", &p_needles, &mut || {
        assert_eq!(
            pdev.begin_pending(
                &mut radio_off(),
                &mut entropy(),
                &creds,
                ATTEMPT,
                ForgetRole::Member
            ),
            Outcome::Saved,
        );
    });
    check("record_candidate", &p_needles, &mut || {
        assert_eq!(
            pdev.record_candidate(&mut radio_off(), ATTEMPT, CORE),
            Outcome::Saved
        );
    });
    check("set_enabled(false)", &a_needles, &mut || {
        assert_eq!(adev.set_enabled(&mut radio_off(), false), Outcome::Saved);
    });
    check("set_enabled(true)", &a_needles, &mut || {
        assert_eq!(adev.set_enabled(&mut radio_off(), true), Outcome::Saved);
    });
}

#[test]
fn a_bootstrap_stays_pending_across_cuts_and_cannot_be_enabled_by_a_flag() {
    let disk = Shared::default();
    let mut first = credentials(Trust::Pin([0x62; 32]));
    first.checkpoint = Checkpoint {
        head: COLLECTION,
        ..checkpoint(0)
    };
    first.keys = Some(keys());
    let mut random = entropy();
    let mut device = armed(&disk, Fault::None);
    assert_eq!(
        device.begin_bootstrap(&mut Wifi { on: true }, &mut random, &first),
        Outcome::Refused(Refusal::RadioOn),
    );
    assert_eq!(
        device.begin_bootstrap(&mut radio_off(), &mut random, &first),
        Outcome::Saved
    );
    drop(device);
    assert_eq!(
        boot_status(&mut Card(disk.clone(), Fault::None)),
        Status::Bootstrap
    );
    assert!(!Status::Bootstrap.may_connect());
    assert_eq!(
        open_journal(&mut Card(disk.clone(), Fault::None), &mut Nvs(disk.clone())).err(),
        Some(Unopened::Refused(Refusal::Status)),
    );
    let bootstrap = disk.borrow().journal.clone().unwrap();
    let mut flag_changed = vec![1, 2, 1];
    flag_changed.extend_from_slice(&bootstrap[2..]);
    disk.borrow_mut().journal = Some(flag_changed);
    assert_eq!(
        boot_status(&mut Card(disk.clone(), Fault::None)),
        Status::Off
    );
    assert!(armed(&disk, Fault::None).open().is_err());
    disk.borrow_mut().journal = Some(bootstrap);

    let mut device = armed(&disk, Fault::CutLost);
    let restored = device.open_bootstrap().unwrap();
    assert_eq!(restored.grant, first.grant);
    assert_eq!(restored.checkpoint, first.checkpoint);
    assert_eq!(
        device.activate_bootstrap(&mut radio_off(), &mut random, &[0; 16], &COLLECTION),
        Outcome::Refused(Refusal::Attempt),
    );
    assert_eq!(
        device.activate_bootstrap(&mut radio_off(), &mut random, &first.grant, &[0; 32]),
        Outcome::Refused(Refusal::Attempt),
    );
    assert_eq!(
        device.activate_bootstrap(&mut radio_off(), &mut random, &first.grant, &COLLECTION),
        Outcome::Unconfirmed,
    );
    drop(device);
    let mut device = armed(&disk, Fault::None);
    assert_eq!(device.status(), Status::Bootstrap);
    assert_eq!(
        device.activate_bootstrap(&mut radio_off(), &mut random, &first.grant, &COLLECTION),
        Outcome::Saved,
    );
    drop(device);
    let mut device = armed(&disk, Fault::None);
    assert_eq!(device.status(), Status::Active { enabled: true });
    let restored = device.open().unwrap();
    assert_eq!(*restored.keys.unwrap().id, *keys().id);
}

#[test]
fn unconfirmed_bootstrap_writes_require_a_fresh_restore() {
    let mut first = credentials(Trust::Pin([0x62; 32]));
    first.checkpoint = Checkpoint {
        head: COLLECTION,
        ..checkpoint(0)
    };
    first.keys = Some(keys());
    let mut random = entropy();
    for (fault, key_unconfirmed) in [(Fault::Refuse, None), (Fault::None, Some(true))] {
        let disk = Shared::default();
        disk.borrow_mut().key_unconfirmed = key_unconfirmed;
        let mut device = armed(&disk, fault);
        assert_eq!(
            device.begin_bootstrap(&mut radio_off(), &mut random, &first),
            Outcome::Unconfirmed,
        );
        assert_eq!(device.open_bootstrap().err(), Some(Refusal::Uncertain));
        assert_eq!(
            device.begin_bootstrap(&mut radio_off(), &mut random, &first),
            Outcome::Refused(Refusal::Uncertain),
        );
        drop(device);
        assert_eq!(
            boot_status(&mut Card(disk.clone(), Fault::None)),
            Status::Off
        );
        assert_eq!(
            armed(&disk, Fault::None).begin_bootstrap(&mut radio_off(), &mut random, &first),
            Outcome::Refused(Refusal::WarnSoleAuthority),
        );
    }

    let disk = Shared::default();
    assert_eq!(
        armed(&disk, Fault::None).begin_bootstrap(&mut radio_off(), &mut random, &first),
        Outcome::Saved,
    );
    let mut device = armed(&disk, Fault::CutLanded);
    assert_eq!(
        device.activate_bootstrap(&mut radio_off(), &mut random, &first.grant, &COLLECTION),
        Outcome::Unconfirmed,
    );
    assert_eq!(device.open().err(), Some(Refusal::Uncertain));
    drop(device);
    assert_eq!(
        armed(&disk, Fault::None).status(),
        Status::Active { enabled: true }
    );
}

#[test]
fn joining_keeps_the_grant_across_cuts_and_cannot_become_pending_without_resealing() {
    let disk = Shared::default();
    let mut joiner = credentials(Trust::Pin([0x62; 32]));
    let mut random = entropy();
    let mut device = armed(&disk, Fault::None);
    assert_eq!(
        device.begin_joining(&mut radio_off(), &mut random, &joiner),
        Outcome::Refused(Refusal::Attempt),
    );
    joiner.checkpoint = BEFORE_JOIN;
    assert_eq!(
        device.begin_joining(&mut Wifi { on: true }, &mut random, &joiner),
        Outcome::Refused(Refusal::RadioOn),
    );
    assert_eq!(
        device.begin_joining(&mut radio_off(), &mut random, &joiner),
        Outcome::Saved
    );
    drop(device);
    assert_eq!(
        boot_status(&mut Card(disk.clone(), Fault::None)),
        Status::Joining
    );
    assert!(!Status::Joining.may_connect());
    assert_eq!(
        open_journal(&mut Card(disk.clone(), Fault::None), &mut Nvs(disk.clone())).err(),
        Some(Unopened::Refused(Refusal::Status)),
    );
    let sealed = disk.borrow().journal.clone().unwrap();
    let mut relabelled = vec![1, 1];
    relabelled.extend_from_slice(&ATTEMPT);
    relabelled.extend_from_slice(&[0; 33]);
    relabelled.extend_from_slice(&sealed[2..]);
    disk.borrow_mut().journal = Some(relabelled);
    assert_eq!(
        boot_status(&mut Card(disk.clone(), Fault::None)),
        Status::Off
    );
    disk.borrow_mut().journal = Some(sealed);

    let pinned = checkpoint(1);
    let mut device = armed(&disk, Fault::CutLost);
    let restored = device.open_joining().unwrap();
    assert_eq!(restored.grant, joiner.grant);
    assert_eq!(*restored.secrets.service, *joiner.secrets.service);
    assert_eq!(restored.checkpoint, BEFORE_JOIN);
    assert!(restored.keys.is_none());
    assert_eq!(
        device.pin_joining(&mut radio_off(), &mut random, &[7; 16], pinned, ATTEMPT),
        Outcome::Refused(Refusal::Attempt),
    );
    assert_eq!(
        device.pin_joining(
            &mut Wifi { on: true },
            &mut random,
            &joiner.grant,
            pinned,
            ATTEMPT
        ),
        Outcome::Refused(Refusal::RadioOn),
    );
    assert_eq!(
        device.pin_joining(
            &mut radio_off(),
            &mut random,
            &joiner.grant,
            pinned,
            ATTEMPT
        ),
        Outcome::Unconfirmed,
    );
    assert_eq!(device.open_joining().err(), Some(Refusal::Uncertain));
    drop(device);

    let mut device = armed(&disk, Fault::CutLanded);
    assert_eq!(device.status(), Status::Joining);
    assert_eq!(
        device.pin_joining(
            &mut radio_off(),
            &mut random,
            &joiner.grant,
            pinned,
            ATTEMPT
        ),
        Outcome::Unconfirmed,
    );
    drop(device);
    let mut device = armed(&disk, Fault::None);
    assert_eq!(
        device.status(),
        Status::Pending {
            attempt: ATTEMPT,
            candidate: None
        }
    );
    assert_eq!(device.open_joining().err(), Some(Refusal::Status));
    let restored = device.open().unwrap();
    assert_eq!(restored.checkpoint, pinned);
    assert_eq!(restored.grant, joiner.grant);
    assert!(restored.keys.is_none());
}

#[test]
fn joining_must_confirm_its_local_write_before_redeeming() {
    let mut joiner = credentials(Trust::Pin([0x62; 32]));
    joiner.checkpoint = BEFORE_JOIN;
    let mut random = entropy();
    for (fault, key_unconfirmed) in [(Fault::Refuse, None), (Fault::None, Some(true))] {
        let disk = Shared::default();
        disk.borrow_mut().key_unconfirmed = key_unconfirmed;
        let mut device = armed(&disk, fault);
        assert_eq!(
            device.begin_joining(&mut radio_off(), &mut random, &joiner),
            Outcome::Unconfirmed
        );
        assert_eq!(device.open_joining().err(), Some(Refusal::Uncertain));
        drop(device);
        let mut device = armed(&disk, Fault::None);
        assert_eq!(device.status(), Status::Off);
        assert_eq!(
            device.begin_joining(&mut radio_off(), &mut random, &joiner),
            Outcome::Refused(Refusal::WarnSoleAuthority),
        );
    }
}

#[test]
fn a_join_replacement_changes_only_the_grant_in_the_joining_domain() {
    let disk = Shared::default();
    let mut joiner = credentials(Trust::Pin([0x62; 32]));
    joiner.checkpoint = BEFORE_JOIN;
    let mut random = entropy();
    let mut device = armed(&disk, Fault::None);
    assert_eq!(
        device.begin_joining(&mut radio_off(), &mut random, &joiner),
        Outcome::Saved
    );
    drop(device);
    let mut device = armed(&disk, Fault::CutLost);
    assert_eq!(
        device.refresh_joining(&mut Wifi { on: true }, &mut random, &joiner.grant, [8; 16]),
        Outcome::Refused(Refusal::RadioOn),
    );
    assert_eq!(
        device.refresh_joining(&mut radio_off(), &mut random, &joiner.grant, [0; 16]),
        Outcome::Refused(Refusal::Attempt),
    );
    assert_eq!(
        device.refresh_joining(&mut radio_off(), &mut random, &joiner.grant, [8; 16]),
        Outcome::Unconfirmed,
    );
    drop(device);
    let mut device = armed(&disk, Fault::CutLanded);
    assert_eq!(device.open_joining().unwrap().grant, joiner.grant);
    assert_eq!(
        device.refresh_joining(&mut radio_off(), &mut random, &[7; 16], [8; 16]),
        Outcome::Refused(Refusal::Attempt),
    );
    assert_eq!(
        device.refresh_joining(&mut radio_off(), &mut random, &joiner.grant, [8; 16]),
        Outcome::Unconfirmed,
    );
    assert_eq!(device.open_joining().err(), Some(Refusal::Uncertain));
    drop(device);

    let mut device = armed(&disk, Fault::None);
    let current = device.open_joining().unwrap();
    assert_eq!(current.grant, [8; 16]);
    assert_eq!(current.device, joiner.device);
    assert_eq!(current.trust, joiner.trust);
    assert_eq!(*current.secrets.service, *joiner.secrets.service);
    assert_eq!(current.checkpoint, BEFORE_JOIN);
    assert!(current.keys.is_none());
    assert_eq!(device.open().err(), Some(Refusal::Status));
}

#[test]
fn an_expired_pending_enrollment_can_be_restarted_with_a_new_grant() {
    let disk = Shared::default();
    let mut joiner = credentials(Trust::Pin([0x62; 32]));
    joiner.checkpoint = BEFORE_JOIN;
    let mut random = entropy();
    let mut device = armed(&disk, Fault::None);
    assert_eq!(
        device.begin_joining(&mut radio_off(), &mut random, &joiner),
        Outcome::Saved
    );
    assert_eq!(
        device.pin_joining(
            &mut radio_off(),
            &mut random,
            &joiner.grant,
            checkpoint(1),
            ATTEMPT
        ),
        Outcome::Saved
    );
    assert_eq!(
        device.restart_pending(
            &mut radio_off(),
            &mut random,
            &[7; 32],
            &joiner.grant,
            [8; 16]
        ),
        Outcome::Refused(Refusal::Attempt)
    );
    assert_eq!(
        device.restart_pending(
            &mut radio_off(),
            &mut random,
            &ATTEMPT,
            &joiner.grant,
            [8; 16]
        ),
        Outcome::Saved
    );
    drop(device);
    let mut device = armed(&disk, Fault::None);
    let resumed = device.open_joining().unwrap();
    assert_eq!(resumed.checkpoint, BEFORE_JOIN);
    assert_eq!(resumed.grant, [8; 16]);
    assert_eq!(resumed.device, joiner.device);
    assert!(resumed.keys.is_none());
    assert_eq!(
        device.pin_joining(
            &mut radio_off(),
            &mut random,
            &joiner.grant,
            checkpoint(1),
            ATTEMPT
        ),
        Outcome::Refused(Refusal::Attempt)
    );
}

#[test]
fn a_cutover_key_reopens_only_for_the_exact_saved_intent() {
    let nvs_key = [1; 32];
    let collection = [2; 32];
    let intent = [3; 32];
    let core = [4; 32];
    let key = [5; 32];
    let mut record = [0; seal::CUTOVER_RECORD];
    seal::seal_cutover_key(
        &mut entropy(),
        &nvs_key,
        &collection,
        &intent,
        &core,
        &key,
        &mut record,
    )
    .unwrap();
    let mut opened = record;
    assert_eq!(
        *seal::open_cutover_key(&nvs_key, &collection, &intent, &core, &mut opened).unwrap(),
        key
    );
    assert!(!opened.windows(key.len()).any(|bytes| bytes == key));
    for (nvs, hub, intent_hash, core_hash) in [
        ([9; 32], collection, intent, core),
        (nvs_key, [9; 32], intent, core),
        (nvs_key, collection, [9; 32], core),
        (nvs_key, collection, intent, [9; 32]),
    ] {
        assert!(
            seal::open_cutover_key(&nvs, &hub, &intent_hash, &core_hash, &mut record.clone())
                .is_err()
        );
    }
    record[seal::CUTOVER_RECORD - 1] ^= 1;
    assert!(seal::open_cutover_key(&nvs_key, &collection, &intent, &core, &mut record).is_err());
}

#[cfg(feature = "host-verify")]
#[test]
fn an_epoch_wrap_reseals_only_the_surviving_identity_and_survives_cuts() {
    use epoch_fixture::{Key, cbor, member};
    use newt_hub_protocol::{
        crypto::{sha256, wrap_public},
        device::pairing::EpochKeys,
        hub::client::Signer,
        roster::{MAX_ROTATION_WRAP, P256, VerifiedRoster, signed_successor},
    };
    let mut credentials = credentials(Trust::Pin([8; 32]));
    let public = wrap_public(&credentials.secrets.wrap);
    let public: String = public.iter().map(|byte| format!("{byte:02x}")).collect();
    let authority = Key::new(11);
    let first = member(credentials.device, 1, &authority, &Key::new(12), &public);
    let retired = [9; 16];
    let other_wrap: String = wrap_public(&[9; 32])
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let other = member(retired, 2, &Key::new(13), &Key::new(14), &other_wrap);
    let genesis = cbor(|out| {
        out.array(4)?;
        out.uint(1)?;
        out.uint(1)?;
        out.uint(1)?;
        out.raw(&first)
    });
    let collection = sha256(&genesis);
    let root = VerifiedRoster::genesis(P256::HOST, &collection, &genesis).unwrap();
    let mut random = entropy();
    let signed = |body: &[u8]| {
        let mut buffer = [0; 4096];
        let signature = authority.sign_prehash(&sha256(body));
        signed_successor(body, &signature, &mut buffer)
            .unwrap()
            .to_vec()
    };
    let mut body = [0; 4096];
    let mut add_wrap = [0; MAX_ROTATION_WRAP];
    let old = keys();
    let add = root
        .add_device(
            &other,
            &mut random,
            &old.id,
            &old.content,
            &mut body,
            &mut add_wrap,
        )
        .unwrap();
    let parent = root.advance(&signed(add.body)).unwrap();
    let manifest = [0x82, 0x18, 24, 0x80];
    let new_key = [42; 32];
    let mut wraps = [[0; MAX_ROTATION_WRAP]; 1];
    let rotation = parent
        .remove_device(
            &retired,
            &manifest,
            &mut random,
            &old.id,
            &new_key,
            &mut body,
            &mut wraps,
        )
        .unwrap();
    let roster = parent.advance(&signed(rotation.body)).unwrap();
    let wrap = rotation.issued().next().unwrap();
    credentials.checkpoint = root.checkpoint();
    credentials.keys = Some(old);
    let mut wrong = wrap.to_vec();
    *wrong.last_mut().unwrap() ^= 1;
    assert!(
        EpochKeys::verify(&roster, &credentials, &wrong).is_err(),
        "wrong commitment"
    );
    let mut other_body = [0; 4096];
    let mut other_wraps = [[0; MAX_ROTATION_WRAP]; 1];
    let alternate = parent
        .remove_device(
            &retired,
            &manifest,
            &mut random,
            &keys().id,
            &new_key,
            &mut other_body,
            &mut other_wraps,
        )
        .unwrap();
    assert!(
        EpochKeys::verify(&roster, &credentials, alternate.issued().next().unwrap()).is_err(),
        "another wrap with valid ciphertext"
    );
    credentials.device = retired;
    assert!(
        EpochKeys::verify(&roster, &credentials, wrap).is_err(),
        "retired recipient"
    );
    credentials.device = [4; 16];
    credentials.keys.as_mut().unwrap().content = Zeroizing::new(new_key);
    assert!(
        EpochKeys::verify(&roster, &credentials, wrap).is_err(),
        "reused content key"
    );
    credentials.keys = Some(keys());
    credentials.keys.as_mut().unwrap().id[0] ^= 1;
    assert!(
        EpochKeys::verify(&roster, &credentials, wrap).is_err(),
        "changed ID key"
    );
    credentials.keys = Some(keys());

    let disk = Shared::default();
    let mut device = armed(&disk, Fault::None);
    assert_eq!(
        device.begin_bootstrap(&mut radio_off(), &mut random, &credentials),
        Outcome::Saved
    );
    assert_eq!(
        device.activate_bootstrap(
            &mut radio_off(),
            &mut random,
            &credentials.grant,
            &collection
        ),
        Outcome::Saved
    );
    drop(device);

    let prepare = || EpochKeys::verify(&roster, &credentials, wrap).unwrap();
    let key = disk.borrow().key;
    let mut device = armed(&disk, Fault::CutLost);
    assert_eq!(
        device.adopt_epoch(&mut Wifi { on: true }, &mut random, prepare()),
        Outcome::Refused(Refusal::RadioOn)
    );
    assert_eq!(
        device.adopt_epoch(&mut radio_off(), &mut random, prepare()),
        Outcome::Unconfirmed
    );
    drop(device);

    let mut device = armed(&disk, Fault::CutLanded);
    assert_eq!(device.open().unwrap().checkpoint, root.checkpoint());
    assert_eq!(
        device.adopt_epoch(&mut radio_off(), &mut random, prepare()),
        Outcome::Unconfirmed
    );
    drop(device);
    let mut device = armed(&disk, Fault::None);
    let restored = device.open().unwrap();
    assert_eq!(restored.checkpoint, roster.checkpoint());
    assert_eq!(restored.device, credentials.device);
    assert_eq!(restored.grant, credentials.grant);
    let restored_keys = restored.keys.unwrap();
    assert_eq!(*restored_keys.id, *keys().id);
    assert_eq!(*restored_keys.content, new_key);
    assert_eq!(disk.borrow().key, key);
    assert_eq!(
        device.adopt_epoch(&mut radio_off(), &mut random, prepare()),
        Outcome::Refused(Refusal::Attempt)
    );
}

#[cfg(feature = "host-verify")]
#[allow(dead_code)]
#[path = "support/hub.rs"]
mod epoch_fixture;
