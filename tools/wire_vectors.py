"""Generate fixed synthetic wire inputs with cbor2 6.3.0."""
import hashlib
import hmac
from pathlib import Path
import subprocess
import os

import cbor2


def encode(value):
    return cbor2.dumps(value, canonical=True)


def digest(value):
    return hashlib.sha256(encode(value)).digest()


def point(scalar):
    # RFC 5915 ECPrivateKey with the P-256 OID and no public point.
    der = bytes.fromhex("30310201010420") + scalar.to_bytes(32, "big")
    der += bytes.fromhex("a00a06082a8648ce3d030107")
    spki = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=der,
    )
    return spki[-65:]


def run():
    def b(value, width=32):
        return bytes([value]) * width

    origin = "https://example.com"
    ca, pin = [26, "example.com"], [27, origin, b(9)]
    a = [b(1, 16), 1, point(1), point(2), b(11)]
    # RFC 9180 Appendix A.1.1 recipient, used only as a synthetic fixture.
    private = bytes.fromhex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")
    public = bytes.fromhex("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
    z = [b(2, 16), 2, point(3), point(4), public]
    recovery = [b(3, 16), point(5), point(6), b(31)]
    genesis = [1, 1, 1, a]
    collection = digest(genesis)
    core = [2, 1, 1, collection, collection, 1, 1, 0, [a, z], None]
    header = [5, digest(core), 1, 0, collection, 1, z[0], 2, z[4]]
    info = [6, *header[1:]]
    payload = [8, b(1), b(2)]
    tool = os.environ["OPENSSL_VECTORS"]
    enc, sealed = map(bytes.fromhex, subprocess.check_output(
        [tool, "wrap-fixture", private.hex(), b(12).hex(), encode(info).hex(),
         encode(header).hex(), encode(payload).hex()], text=True,
    ).split())
    wrap = [7, header, enc, sealed]
    recovery_header = [5, digest(core), 1, 0, collection, 1, recovery[0], 3, recovery[3]]
    commitment = [z[0], 1, digest(wrap)]
    checkpoint = [29, collection, collection, 0, 0]
    body = [3, core, [commitment], None]
    successor = [4, body, b(10, 64)]
    start = [9, 1, 1, b(12), b(13), 1, 2, origin, ca, collection, collection, 0, 0, a, z]
    pair_commitment = [10, start, b(14)]
    transcript = [start, digest(pair_commitment), b(15), b(14)]
    th = digest(transcript)
    sas = [11, th]
    mac_info = [[12, role, th] for role in (1, 2)]
    mac_input = [[13, role, transcript, 1] for role in (1, 2)]
    prk = hmac.digest(b(0), b(16), "sha256")
    confirmation_keys = [hmac.digest(prk, encode(i) + b"\x01", "sha256") for i in mac_info]
    confirmations = [hmac.digest(k, encode(i), "sha256") for k, i in zip(confirmation_keys, mac_input)]
    sas_bytes = hmac.digest(prk, encode(sas) + b"\x01", "sha256")[:5]
    attestation = [16, transcript, *confirmations, b(1, 64), b(2, 64), b(3, 64), b(4, 64)]
    book_input = [19, 1, collection, b(17)]
    book_id = hmac.digest(b(18), encode(book_input), "sha256")[:16]
    ordinary = [21, 1, digest(body)]
    record = [20, 1, 1, collection, book_id, 1, 0, None, ordinary]
    envelope = [record, b(8, 12), b(9, 512), b(10, 16)]
    row = [book_id, 1, digest(envelope)]
    removal = [2, 1, 1, collection, digest(body), 2, 2, 1, [a], None]
    migration = [22, 1, digest(body), 2, digest(removal), row[2]]
    migrated_header = [20, 1, 1, collection, book_id, 2, 1, row[2], migration]
    drop = [25, *row, "missing"]
    manifest = [24, [[row, None, drop]]]
    anchor = [28, collection, origin, pin]
    intent = [30, 1, 1, collection, digest(body), digest(removal)]
    proof = [31, 1, 1, origin, b(19, 16), collection, 8, b(20), digest([None, envelope])]
    receipt = [32, 1, 1, origin, b(19, 16), collection, 8, proof[-1], 1, digest(envelope)]
    sealing = [34, 1, 1, collection, 1]
    locator = [23, 1, 1, 0, "chapter.xhtml", 3, 100, "café"]
    fixtures = [
        ("Genesis", genesis), ("Core", core), ("SignedBody", body),
        ("SignedSuccessor", successor), ("WrapHeader", header), ("WrapInfo", info),
        ("Wrap", wrap), ("WrapPayload", payload), ("WrapHeader", recovery_header), ("PairStart", start),
        ("PairCommitment", pair_commitment), ("SasInfo", sas),
        *[("ConfirmationInfo", i) for i in mac_info],
        *[("ConfirmationInput", i) for i in mac_input],
        ("SigningPossession", [14, 1, transcript]), ("ServicePossession", [15, 2, transcript]),
        ("EnrollmentAttestation", attestation), ("ContentDerivationInfo", [17, 1, 1]),
        ("IdDerivationInfo", [18, 1, 1]), ("BookId", book_input),
        ("RecordHeader", record), ("OrdinaryBinding", ordinary), ("MigrationBinding", migration),
        ("RecordHeader", migrated_header),
        ("Locator", locator), ("Locator", [*locator[:-1], "cafe\u0301"]),
        ("RotationManifest", manifest), ("Drop", drop),
        ("CaTrust", ca), ("PinTrust", pin), ("BackupAnchor", anchor), ("RosterCheckpoint", checkpoint),
        ("CutoverIntent", intent), ("ServiceProof", proof), ("Receipt", receipt),
        ("LocalSealingInfo", [33, 1, 1, 1]), ("LocalSealingHeader", sealing),
        ("LocalSealedRecord", [35, sealing, b(1, 12), b(2, 32), b(3, 16)]),
        ("DeviceCredentials", [36, 1, origin, ca, a[0], b(4, 16), *[b(i) for i in range(5, 10)], checkpoint]),
        ("CutoverKey", [37, 1, digest(intent), digest(removal), b(5)]),
        ("PairingHello", [38, 1, b(12), a]), ("EnrollApproval", [39, attestation, digest(core)]),
        ("SuppressionEntry", [40, 1, None, collection, 1, None]),
        ("Device", a), ("Recovery", recovery), ("Commitment", commitment),
        ("Transcript", transcript), ("Envelope", envelope), ("InventoryRow", row),
        ("ManifestRow", manifest[1][0]), ("Inventory", [row]),
    ]
    # These are wire-shape cases. The predecessor/recipient authorization
    # rules require authenticated state and are exercised by chain tests.
    for kind in range(2, 8):
        c = list(removal if kind in (2, 5, 6, 7) else core)
        c[5] = kind
        if kind in (4, 5, 7):
            c[-1] = recovery
        fixtures.append(("Core", c))
    fixtures.append(("SignedBody", [3, [*core[:6], 2, *core[7:]], [commitment], None]))
    dest = Path(__file__).resolve().parents[1] / "crates/hub-protocol/tests/fixtures"
    (dest / "wire.txt").write_text("".join(
        f"{form} {encode(value).hex()} {digest(value).hex()}\n" for form, value in fixtures
    ))
    invalid = [
        ("manifest-both", "ManifestRow", [row, b(23), drop]),
        ("manifest-neither", "ManifestRow", [row, None, None]),
        ("drop-source-id", "ManifestRow", [row, None, [25, b(24, 16), row[1], row[2], drop[-1]]]),
        ("drop-source-digest", "ManifestRow", [row, None, [25, row[0], row[1], b(24), drop[-1]]]),
        ("envelope-short-bucket", "Envelope", [*envelope[:2], envelope[2][:-1], envelope[3]]),
        ("drop-source-revision", "ManifestRow", [row, None, [25, row[0], row[1] + 1, row[2], drop[-1]]]),
        ("migration-source", "RecordHeader", [*migrated_header[:-1], [*migration[:-1], b(24)]]),
        ("genesis-role", "Genesis", [1, 1, 1, z]),
        ("core-no-authority", "Core", [*core[:8], [[a[0], 2, *a[2:]], z], None]),
        ("core-two-authorities", "Core", [*core[:8], [a, [z[0], 1, *z[2:]]], None]),
        ("ca-host", "BackupAnchor", [28, collection, origin, [26, "example"]]),
    ]
    (dest / "wire-invalid.txt").write_text("".join(
        f"{label} {form} {encode(value).hex()}\n" for label, form, value in invalid
    ))
    (dest / "derivations.txt").write_text("".join(
        f"{name} {value.hex()}\n" for name, value in [
            ("book-id", book_id), ("pair-dh", b(16)), ("sas-bytes", sas_bytes),
            ("confirm-key-a", confirmation_keys[0]), ("confirm-key-b", confirmation_keys[1]),
            ("confirmation-a", confirmations[0]), ("confirmation-b", confirmations[1]),
        ]
    ))


if __name__ == "__main__":
    run()
