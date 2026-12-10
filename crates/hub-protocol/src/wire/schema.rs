use super::origin;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Form {
    Genesis = 1,
    Core = 2,
    SignedBody = 3,
    SignedSuccessor = 4,
    WrapHeader = 5,
    WrapInfo = 6,
    Wrap = 7,
    WrapPayload = 8,
    PairStart = 9,
    PairCommitment = 10,
    SasInfo = 11,
    ConfirmationInfo = 12,
    ConfirmationInput = 13,
    SigningPossession = 14,
    ServicePossession = 15,
    EnrollmentAttestation = 16,
    ContentDerivationInfo = 17,
    IdDerivationInfo = 18,
    BookId = 19,
    RecordHeader = 20,
    OrdinaryBinding = 21,
    MigrationBinding = 22,
    Locator = 23,
    RotationManifest = 24,
    Drop = 25,
    CaTrust = 26,
    PinTrust = 27,
    BackupAnchor = 28,
    RosterCheckpoint = 29,
    CutoverIntent = 30,
    ServiceProof = 31,
    Receipt = 32,
    LocalSealingInfo = 33,
    LocalSealingHeader = 34,
    LocalSealedRecord = 35,
    DeviceCredentials = 36,
    CutoverKey = 37,
    PairingHello = 38,
    EnrollApproval = 39,
    SuppressionEntry = 40,
    Device,
    Recovery,
    Commitment,
    Transcript,
    Envelope,
    InventoryRow,
    Inventory,
    ManifestRow,
    // Preserve the untagged variants' discriminants above.
    CutoverAbort = 49,
    ManifestRoot = 50,
}

#[derive(Clone, Copy)]
pub(super) enum Field {
    Uint(u64, u64),
    Suite,
    Fixed(usize),
    Bytes,
    Bucket,
    Text(TextKind),
    P256,
    X25519,
    WrapKey,
    WrapEnc,
    Nested(Form),
    Nullable(&'static Field),
    Choice(Form, Form),
    List(Form, ListOrder),
    Named(Name, &'static Field),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Name {
    Initial,
    Devices,
    Recovery,
    PeerA,
    PeerB,
    Origin,
    Trust,
    Id,
    Role,
    Signing,
    Service,
    WrapKey,
    Revision,
    Digest,
    Source,
    Replacement,
    Predecessor,
    Binding,
    Host,
    Href,
    Quote,
    Sealed,
    Rows,
    Reason,
    Commitments,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ListOrder {
    Direct,
    Nested,
}

#[derive(Clone, Copy)]
pub(super) enum TextKind {
    Exact,
    Hostname,
    Origin,
}

impl TextKind {
    pub(super) fn accepts(self, value: &str) -> bool {
        match self {
            Self::Exact => true,
            Self::Hostname => origin::hostname(value),
            Self::Origin => origin::host(value).is_some(),
        }
    }
}

use Field::*;
use Form::*;
use ListOrder::Direct;
use TextKind::*;

const ONE: Field = Uint(1, 1);
const TWO: Field = Uint(2, 2);
const COUNT: Field = Uint(0, u64::MAX);
const ROLE: Field = Uint(1, 2);
const SEALING_PURPOSE: Field = Uint(1, 4);
const REVISION: Field = Uint(1, u32::MAX as u64);
const BEFORE_OVERFLOW: Field = Uint(1, (u32::MAX - 1) as u64);
const ID: Field = Fixed(16);
const HASH: Field = Fixed(32);
const SIG: Field = Fixed(64);
const NONCE: Field = Fixed(12);
const TAG: Field = Fixed(16);
const MAYBE_HASH: Field = Nullable(&HASH);
const TRUST: Field = Choice(CaTrust, PinTrust);
const ORIGIN: Field = Text(Origin);
const TEXT: Field = Text(Exact);
const SIGNED_OPERATION: Field = Uint(1, 32);
const RECEIPT_OPERATION: Field = Uint(1, 32);
// Drop loss reasons: 1 missing, 2 corrupt.
const REASON: Field = Uint(1, 2);

impl Form {
    pub fn tag(self) -> Option<u64> {
        let value = self as u8;
        (value <= SuppressionEntry as u8 || matches!(self, CutoverAbort | ManifestRoot))
            .then_some(u64::from(value))
    }

    pub fn position(self, name: Name) -> Option<usize> {
        self.fields()
            .iter()
            .position(|field| matches!(field, Field::Named(label, _) if *label == name))
    }

    pub(super) fn fields(self) -> &'static [Field] {
        match self {
            Genesis => &[ONE, Suite, Named(Name::Initial, &Nested(Device))],
            Core => &[
                ONE,
                Suite,
                HASH,
                HASH,
                Uint(1, 8),
                COUNT,
                COUNT,
                Named(Name::Devices, &List(Device, Direct)),
                Named(Name::Recovery, &Nullable(&Nested(Recovery))),
            ],
            SignedBody => &[
                Nested(Core),
                Named(Name::Commitments, &List(Commitment, Direct)),
                Nullable(&Choice(RotationManifest, ManifestRoot)),
            ],
            SignedSuccessor => &[Nested(SignedBody), SIG],
            WrapHeader | WrapInfo => &[HASH, COUNT, COUNT, HASH, Suite, ID, Uint(1, 3), HASH],
            Wrap => &[Nested(WrapHeader), WrapEnc, Named(Name::Sealed, &Fixed(86))],
            WrapPayload => &[HASH, HASH],
            PairStart => &[
                ONE,
                Suite,
                HASH,
                HASH,
                ONE,
                TWO,
                Named(Name::Origin, &ORIGIN),
                Named(Name::Trust, &TRUST),
                HASH,
                HASH,
                COUNT,
                COUNT,
                Named(Name::PeerA, &Nested(Device)),
                Named(Name::PeerB, &Nested(Device)),
            ],
            PairCommitment => &[Nested(PairStart), X25519],
            SasInfo => &[HASH],
            ConfirmationInfo => &[ROLE, HASH],
            ConfirmationInput => &[ROLE, Nested(Transcript), ONE],
            SigningPossession | ServicePossession => &[ROLE, Nested(Transcript)],
            EnrollmentAttestation => &[Nested(Transcript), HASH, HASH, SIG, SIG, SIG, SIG],
            ContentDerivationInfo | IdDerivationInfo => &[ONE, ONE],
            BookId => &[ONE, HASH, HASH],
            RecordHeader => &[
                ONE,
                ONE,
                HASH,
                ID,
                REVISION,
                COUNT,
                Named(Name::Predecessor, &MAYBE_HASH),
                Named(Name::Binding, &Choice(OrdinaryBinding, MigrationBinding)),
            ],
            OrdinaryBinding => &[COUNT, HASH],
            MigrationBinding => &[COUNT, HASH, COUNT, HASH, Named(Name::Digest, &HASH)],
            Locator => &[
                ONE,
                COUNT,
                COUNT,
                Named(Name::Href, &TEXT),
                COUNT,
                COUNT,
                Named(Name::Quote, &TEXT),
            ],
            ManifestRoot => &[ONE, Uint(0, u32::MAX as u64), HASH],
            RotationManifest => &[Named(Name::Rows, &List(ManifestRow, ListOrder::Nested))],
            Drop => &[
                Named(Name::Id, &ID),
                Named(Name::Revision, &BEFORE_OVERFLOW),
                Named(Name::Digest, &HASH),
                Named(Name::Reason, &REASON),
            ],
            CaTrust => &[Named(Name::Host, &Text(Hostname))],
            PinTrust => &[Named(Name::Origin, &ORIGIN), HASH],
            BackupAnchor => &[
                HASH,
                Named(Name::Origin, &ORIGIN),
                Named(Name::Trust, &TRUST),
            ],
            RosterCheckpoint => &[HASH, HASH, COUNT, COUNT],
            CutoverIntent => &[ONE, ONE, HASH, HASH, HASH],
            CutoverAbort => &[ONE, HASH, HASH],
            ServiceProof => &[
                ONE,
                ONE,
                Named(Name::Origin, &ORIGIN),
                ID,
                MAYBE_HASH,
                SIGNED_OPERATION,
                HASH,
                HASH,
            ],
            Receipt => &[
                ONE,
                ONE,
                Named(Name::Origin, &ORIGIN),
                ID,
                HASH,
                RECEIPT_OPERATION,
                HASH,
                Uint(1, 4),
                MAYBE_HASH,
            ],
            LocalSealingInfo => &[ONE, ONE, SEALING_PURPOSE],
            LocalSealingHeader => &[ONE, ONE, HASH, SEALING_PURPOSE],
            LocalSealedRecord => &[
                Nested(LocalSealingHeader),
                NONCE,
                Named(Name::Sealed, &Bytes),
                TAG,
            ],
            DeviceCredentials => &[
                ONE,
                Named(Name::Origin, &ORIGIN),
                Named(Name::Trust, &TRUST),
                ID,
                ID,
                HASH,
                HASH,
                HASH,
                HASH,
                HASH,
                Nested(RosterCheckpoint),
            ],
            CutoverKey => &[ONE, HASH, HASH, HASH],
            PairingHello => &[ROLE, HASH, Nested(Device)],
            EnrollApproval => &[Nested(EnrollmentAttestation), HASH],
            SuppressionEntry => &[COUNT, MAYBE_HASH, HASH, Uint(1, 4), Nullable(&ID)],
            Device => &[
                Named(Name::Id, &ID),
                Named(Name::Role, &ROLE),
                Named(Name::Signing, &P256),
                Named(Name::Service, &P256),
                Named(Name::WrapKey, &WrapKey),
            ],
            Recovery => &[
                Named(Name::Id, &ID),
                Named(Name::Signing, &P256),
                Named(Name::Service, &P256),
                Named(Name::WrapKey, &WrapKey),
            ],
            Commitment => &[Named(Name::Id, &ID), COUNT, HASH],
            Transcript => &[Nested(PairStart), HASH, X25519, X25519],
            Envelope => &[Nested(RecordHeader), NONCE, Bucket, TAG],
            InventoryRow => &[
                Named(Name::Id, &ID),
                Named(Name::Revision, &REVISION),
                Named(Name::Digest, &HASH),
            ],
            Inventory => &[Named(Name::Rows, &List(InventoryRow, Direct))],
            ManifestRow => &[
                Named(Name::Source, &Nested(InventoryRow)),
                Named(Name::Replacement, &MAYBE_HASH),
                Named(Name::Reason, &Nullable(&REASON)),
            ],
        }
    }
}
