"""Generate fixed synthetic wire inputs with cbor2 6.3.0."""
import base64
import hashlib
import hmac
from pathlib import Path
import subprocess
import os
import tempfile

import cbor2


def encode(value):
    return cbor2.dumps(value, canonical=True)


def digest(value):
    return hashlib.sha256(encode(value)).digest()


def private_key(scalar):
    # RFC 5915 ECPrivateKey with the P-256 OID and no public point.
    der = bytes.fromhex("30310201010420") + scalar.to_bytes(32, "big")
    der += bytes.fromhex("a00a06082a8648ce3d030107")
    return der


def point(scalar):
    spki = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=private_key(scalar),
    )
    return spki[-65:]


def signature(value, scalar):
    with tempfile.NamedTemporaryFile() as key:
        key.write(private_key(scalar))
        key.flush()
        der = subprocess.check_output(
            ["openssl", "pkeyutl", "-sign", "-keyform", "DER", "-inkey", key.name,
             "-pkeyopt", "digest:sha256", "-pkeyopt", "nonce-type:1"],
            input=digest(value),
        )
    assert der[0] == 0x30 and der[1] == len(der) - 2 and der[2] == 2
    s_start = 4 + der[3]
    assert der[s_start] == 2 and s_start + 2 + der[s_start + 1] == len(der)
    r = int.from_bytes(der[4:s_start], "big")
    s = int.from_bytes(der[s_start + 2:], "big")
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    return r.to_bytes(32, "big") + min(s, order - s).to_bytes(32, "big")


def expand(salt, secret, info):
    prk = hmac.digest(salt, secret, "sha256")
    return hmac.digest(prk, encode(info) + b"\x01", "sha256")


def backup_entry(secret, anchor):
    packed = b"\x01" + secret + digest(anchor)[:16]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    payload = base64.b32encode(packed).decode().rstrip("=")
    groups = [payload[i:i+5] for i in range(0, len(payload), 5)]
    entry = "-".join(
        group + alphabet[(index + sum(
            (2 * pos - 1) * alphabet.index(symbol)
            for pos, symbol in enumerate(group, 1)
        )) % 32]
        for index, group in enumerate(groups, 1)
    )
    return entry.encode()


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
    successor = [4, body, signature(body, 1)]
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
    signing = [[14, role, transcript] for role in (1, 2)]
    service = [[15, role, transcript] for role in (1, 2)]
    attestation = [16, transcript, *confirmations,
                   signature(signing[0], 1), signature(signing[1], 3),
                   signature(service[0], 2), signature(service[1], 4)]
    book_input = [19, 1, collection, b(17)]
    book_id = hmac.digest(b(18), encode(book_input), "sha256")[:16]
    ordinary = [21, 1, digest(body)]
    record = [20, 1, 1, collection, book_id, 1, 0, None, ordinary]
    locator = [23, 1, 1, 0, "chapter.xhtml", 3, 100, "café"]
    padding = (len(encode(locator)).to_bytes(2, "big") + encode(locator)).ljust(512, b"\0")

    def seal(aad, key, nonce, plain):
        output = bytes.fromhex(subprocess.check_output(
            [tool, "record-fixture", key.hex(), nonce.hex(), encode(aad).hex(),
             plain.hex()], text=True,
        ))
        return [aad, nonce, output[:-16], output[-16:]]

    envelope = seal(record, b(7), b(8, 12), padding)
    row = [book_id, 1, digest(envelope)]
    removal = [2, 1, 1, collection, digest(body), 2, 2, 1, [a], None]
    migration = [22, 1, digest(body), 2, digest(removal), row[2]]
    migrated_header = [20, 1, 1, collection, book_id, 2, 1, row[2], migration]
    # Drop loss reason codes: 1 missing, 2 corrupt. A drop row carries only the
    # code; its drop object is rebuilt from the source row.
    drop = [25, *row, 1]
    manifest = [24, [[row, None, 1]]]
    last = [book_id, 0xFFFFFFFF, row[2]]
    anchor = [28, collection, origin, pin]
    intent = [30, 1, 1, collection, digest(body), digest(removal)]
    proof = [31, 1, 1, origin, b(19, 16), collection, 8, b(20), digest([None, envelope])]
    receipt = [32, 1, 1, origin, b(19, 16), collection, 8, proof[-1], 1, digest(envelope)]
    sealing = [34, 1, 1, collection, 1]
    migrated = seal(migrated_header, b(21), b(11, 12), padding)
    credentials = [36, 1, origin, ca, a[0], b(4, 16), *[b(i) for i in range(5, 10)], checkpoint]
    cutover_key = [37, 1, digest(intent), digest(removal), b(5)]
    sealing_info = [[33, 1, 1, purpose] for purpose in (1, 2)]
    local_keys = [expand(b(0), b(22), domain) for domain in sealing_info]
    local = [
        [35, *seal(aad, key, b(1, 12), encode(plain))]
        for aad, key, plain in zip([sealing, [*sealing[:-1], 2]], local_keys,
                                   [credentials, cutover_key])
    ]
    enroll = [39, attestation, digest(core)]
    auth = [
        ("SignedBody", body, 1), ("CutoverIntent", intent, 1),
        ("ServiceProof", proof, 2), ("EnrollApproval", enroll, 1),
        *[("SigningPossession", item, key) for item, key in zip(signing, [1, 3])],
        *[("ServicePossession", item, key) for item, key in zip(service, [2, 4])],
    ]
    fixtures = [
        ("Genesis", genesis), ("Core", core), ("SignedBody", body),
        ("SignedSuccessor", successor), ("WrapHeader", header), ("WrapInfo", info),
        ("Wrap", wrap), ("WrapPayload", payload), ("WrapHeader", recovery_header), ("PairStart", start),
        ("PairCommitment", pair_commitment), ("SasInfo", sas),
        *[("ConfirmationInfo", i) for i in mac_info],
        *[("ConfirmationInput", i) for i in mac_input],
        *[("SigningPossession", item) for item in signing],
        *[("ServicePossession", item) for item in service],
        ("EnrollmentAttestation", attestation), ("ContentDerivationInfo", [17, 1, 1]),
        ("IdDerivationInfo", [18, 1, 1]), ("BookId", book_input),
        ("RecordHeader", record), ("OrdinaryBinding", ordinary), ("MigrationBinding", migration),
        ("RecordHeader", migrated_header),
        ("Locator", locator), ("Locator", [*locator[:-1], "cafe\u0301"]),
        ("RotationManifest", manifest), ("Drop", drop),
        ("CaTrust", ca), ("PinTrust", pin), ("BackupAnchor", anchor), ("RosterCheckpoint", checkpoint),
        ("CutoverIntent", intent), ("ServiceProof", proof), ("Receipt", receipt),
        *[("LocalSealingInfo", item) for item in sealing_info],
        ("LocalSealingHeader", sealing), ("LocalSealingHeader", local[1][1]),
        *[("LocalSealedRecord", item) for item in local],
        ("DeviceCredentials", credentials), ("CutoverKey", cutover_key),
        ("PairingHello", [38, 1, b(12), a]), ("EnrollApproval", enroll),
        ("SuppressionEntry", [40, 1, None, collection, 1, None]),
        ("Device", a), ("Recovery", recovery), ("Commitment", commitment),
        ("Transcript", transcript), ("Envelope", envelope), ("Envelope", migrated), ("InventoryRow", row),
        ("ManifestRow", manifest[1][0]), ("Inventory", [row]),
        ("Drop", [25, *row, 2]), ("ManifestRow", [row, None, 2]),
        ("ManifestRow", [[book_id, 0xFFFFFFFE, row[2]], b(23), None]), ("InventoryRow", last),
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
        ("manifest-both", "ManifestRow", [row, b(23), 1]),
        ("manifest-neither", "ManifestRow", [row, None, None]),
        ("manifest-reason-unknown", "ManifestRow", [row, None, 3]),
        ("manifest-replacement-last-revision", "ManifestRow", [last, b(23), None]),
        ("manifest-drop-last-revision", "ManifestRow", [last, None, 1]),
        ("envelope-short-bucket", "Envelope", [*envelope[:2], envelope[2][:-1], envelope[3]]),
        ("migration-source", "RecordHeader", [*migrated_header[:-1], [*migration[:-1], b(24)]]),
        ("genesis-role", "Genesis", [1, 1, 1, z]),
        ("core-no-authority", "Core", [*core[:8], [[a[0], 2, *a[2:]], z], None]),
        ("core-two-authorities", "Core", [*core[:8], [a, [z[0], 1, *z[2:]]], None]),
        ("cutover-key-size", "LocalSealedRecord", [*local[1][:3], local[1][3][:-1], local[1][4]]),
        ("wrap-short", "Wrap", [*wrap[:3], wrap[-1][:-1]]),
        ("ca-host", "BackupAnchor", [28, collection, origin, [26, "example"]]),
        ("drop-reason-zero", "Drop", [*drop[:-1], 0]),
        ("drop-reason-unknown", "Drop", [*drop[:-1], 3]),
    ]
    (dest / "wire-invalid.txt").write_text("".join(
        f"{label} {form} {encode(value).hex()}\n" for label, form, value in invalid
    ))
    def step(previous, kind, version, epoch, devices, rec, commits, signer):
        core = [2, 1, 1, collection, digest(previous[1]), kind, version, epoch, devices, rec]
        manifest = [24, []] if epoch != previous[1][1][7] else None
        body = [3, core, commits, manifest]
        return [4, body, signature(body, signer)]

    def commit(id, version):
        return [id, version, b(version)]

    aa, zz = [a[0], 2, *a[2:]], [z[0], 1, *z[2:]]
    r2 = [b(4, 16), point(7), point(8), b(32)]
    n = [b(5, 16), 1, point(9), point(10), b(33)]
    alternative_core = [*core[:5], 4, 1, 0, [a], recovery]
    alternative_body = [3, alternative_core, [commit(recovery[0], 1)], None]
    alternative = [4, alternative_body, signature(alternative_body, 1)]
    def issue(core, member):
        """A wrap whose header binds `core` and the recipient. Its sealed
        bytes are reused, so it serves transport and header checks only."""
        role = member[1] if len(member) == 5 else 3
        return [7, [5, digest(core), core[6], core[7], collection, 1, member[0], role, member[-1]],
                enc, sealed]

    # Provisioning carries z's wrap and issues a real recovery wrap.
    carry_core = [2, 1, 1, collection, digest(body), 4, 2, 0, [a, z], recovery]
    carry_wrap = issue(carry_core, recovery)
    carry_commit = [recovery[0], 2, digest(carry_wrap)]
    carry_provision = step(successor, 4, 2, 0, [a, z], recovery, [commitment, carry_commit], 1)
    assert carry_provision[1][1] == carry_core
    carry_changed = step(successor, 4, 2, 0, [a, z], recovery,
                         [[*commitment[:2], b(51)], carry_commit], 1)

    # The transfer carries real wraps for both role-changed members, so a
    # Hub can verify and store them on commit.
    rotation_core = [2, 1, 1, collection, digest(body), 3, 2, 0, [aa, zz], None]
    rotation_wraps = [issue(rotation_core, member) for member in (aa, zz)]
    rotation = step(successor, 3, 2, 0, [aa, zz], None,
                    [[m[0], 2, digest(w)] for m, w in zip((aa, zz), rotation_wraps)], 1)
    assert rotation[1][1] == rotation_core
    provision = step(rotation, 4, 3, 0, [aa, zz], recovery,
                     [*rotation[1][2], commit(recovery[0], 3)], 3)
    replace = step(provision, 5, 4, 1, [aa, zz], r2,
                   [commit(id, 4) for id in (a[0], z[0], r2[0])], 3)
    remove = step(replace, 2, 5, 2, [zz], r2, [commit(z[0], 5), commit(r2[0], 5)], 3)
    recover = step(remove, 7, 6, 3, [n], r2, [commit(r2[0], 6), commit(n[0], 6)], 7)
    off = step(recover, 6, 7, 4, [n], None, [commit(n[0], 7)], 9)

    def changed(original, signer, field, value):
        body = original[1].copy()
        if isinstance(field, int):
            body[field] = value
        else:
            body[1] = body[1].copy()
            body[1][field[0]] = value
        return [4, body, signature(body, signer)]

    def member(index, role=2):
        return [b(index, 16), role, point(2 * index + 1), point(2 * index + 2), b(index + 30)]

    def transfer(previous, version, devices, signer):
        return step(previous, 3, version, 0, devices,
                    None, [commit(d[0], version) for d in devices], signer)

    def header_wrap(index, value):
        mutated = header.copy()
        mutated[index] = value
        wrap = [7, mutated, enc, sealed]
        return wrap, changed(successor, 1, 2, [[z[0], 1, digest(wrap)]])

    # Successors at the chain bound alternate authority between a and z.
    limit = [successor]
    for version in range(2, 66):
        flip = version % 2 == 0
        limit.append(transfer(limit[-1], version, [aa, zz] if flip else [a, z], 1 if flip else 3))
    x, y = member(6), member(8)
    # A wrap issued at the same version by a sibling branch in another epoch.
    x_remove = step(successor, 2, 2, 1, [a], None, [commit(a[0], 2)], 1)
    y_add = step(successor, 1, 2, 0, [a, z, x], None, [commitment, commit(x[0], 2)], 1)
    y_core = [2, 1, 1, collection, digest(y_add[1]), 1, 3, 0, [a, z, x, y], None]
    y_header = [5, digest(y_core), 3, 0, collection, 1, y[0], 2, y[4]]
    y_wrap = [7, y_header, enc, sealed]
    y_join = step(y_add, 1, 3, 0, [a, z, x, y], None,
                  [commitment, commit(x[0], 2), [y[0], 3, digest(y_wrap)]], 1)
    assert y_join[1][1] == y_core
    x_join = step(x_remove, 1, 3, 1, [a, y], None,
                  [commit(a[0], 2), [y[0], 3, digest(y_wrap)]], 1)
    # A same-epoch sibling joins y with another wrap key but commits y_wrap.
    y_other = step(y_add, 1, 3, 0, [a, z, x, [*y[:4], b(41)]], None,
                   [commitment, commit(x[0], 2), [y[0], 3, digest(y_wrap)]], 1)
    reused = [*n[:4], z[4]]
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    high_s = successor[2][:32] + (order - int.from_bytes(successor[2][32:], "big")).to_bytes(32, "big")
    p1 = provision
    by_kind = {
        1: (p1, 4, 0, [aa, zz, x], recovery, [*p1[1][2][:2], commit(recovery[0], 3), commit(x[0], 4)]),
        2: (p1, 4, 1, [zz], recovery, [commit(z[0], 4), commit(recovery[0], 4)]),
        3: (p1, 4, 0, [a, z], recovery, [commit(a[0], 4), commit(z[0], 4), commit(recovery[0], 3)]),
        6: (p1, 4, 1, [aa, zz], None, [commit(a[0], 4), commit(z[0], 4)]),
    }
    signers = []
    for kind, (parent, version, epoch, devices, rec, commits) in by_kind.items():
        legal = step(parent, kind, version, epoch, devices, rec, commits, 3)
        signers += [(f"signer-{kind}-authority", legal),
                    (f"signer-{kind}-recovery", [4, legal[1], signature(legal[1], 5)])]
        if kind == 2:
            # The former authority is the target and can still sign as a member.
            signers.append(("signer-2-retiring", [4, legal[1], signature(legal[1], 1)]))
    signers += [("signer-4-recovery", [4, provision[1], signature(provision[1], 5)]),
                ("signer-5-recovery", [4, replace[1], signature(replace[1], 5)])]

    roster = [
        ("genesis", genesis), ("first-add", successor), ("first-alternative", alternative), ("first-wrap", wrap),
        ("carry-provision", carry_provision), ("carry-changed", carry_changed),
        ("carry-wrap", carry_wrap),
        ("transfer", rotation), ("transfer-wrap-a", rotation_wraps[0]),
        ("transfer-wrap-z", rotation_wraps[1]), ("provision", provision), ("replace", replace),
        ("remove", remove), ("recover", recover), ("off", off),
        ("wrong-parent", changed(successor, 1, (4,), b(50))),
        ("wrong-epoch", changed(successor, 1, (7,), 1)),
        ("wrong-signer", [4, body, signature(body, 3)]),
        ("missing-add-wrap", changed(successor, 1, 2, [])),
        ("unexpected-genesis-wrap", changed(successor, 1, 2, [commit(a[0], 1), commitment])),
        ("orphan-commitment", changed(successor, 1, 2, [commitment, commit(b(63, 16), 2)])),
        ("stale-transfer-wrap", changed(rotation, 1, 2, [commit(a[0], 2), commitment])),
        ("retired-recovery-wrap", changed(replace, 3, 2, [*replace[1][2][:2], commit(recovery[0], 4)])),
        ("missing-manifest", changed(remove, 3, 3, None)),
        ("stale-epoch-on-turn-off", changed(off, 9, (7,), 3)),
        ("wrong-recovery-signer", [4, recover[1], signature(recover[1], 3)]),
        ("high-s", [4, successor[1], high_s]),
        ("add-with-manifest", changed(successor, 1, 3, [24, []])),
        # Each illegal neighbor has legal counters and signer for its kind.
        ("illegal-1-two-joiners", step(successor, 1, 2, 0, [a, z, x, y], None,
                                       [commitment, commit(x[0], 2), commit(y[0], 2)], 1)),
        ("illegal-2-nobody-leaves", step(replace, 2, 5, 2, [aa, zz], r2,
                                         [commit(id, 5) for id in (a[0], z[0], r2[0])], 3)),
        ("illegal-3-new-wrap-key", step(successor, 3, 2, 0, [aa, [*zz[:4], b(39)]], None,
                                        [commit(a[0], 2), commit(z[0], 2)], 1)),
        ("illegal-4-over-recovery", step(provision, 4, 4, 0, [aa, zz], r2,
                                         [*provision[1][2][:2], commit(r2[0], 4)], 3)),
        ("illegal-5-reused-id", step(provision, 5, 4, 1, [aa, zz], [recovery[0], *r2[1:]],
                                     [commit(id, 4) for id in (a[0], z[0], recovery[0])], 3)),
        ("illegal-6-no-recovery", step(rotation, 6, 3, 1, [aa, zz], None,
                                       [commit(a[0], 3), commit(z[0], 3)], 3)),
        ("illegal-7-reused-key", step(remove, 7, 6, 3, [reused], r2,
                                      [commit(r2[0], 6), commit(n[0], 6)], 7)),
        ("illegal-7-no-recovery", step(successor, 7, 2, 1, [n], None, [commit(n[0], 2)], 1)),
        *signers,
        *[(f"header-{name}-{part}", item)
          for name, index, value in [
              ("core", 1, b(60)), ("version", 2, 2), ("epoch", 3, 1), ("collection", 4, b(61)),
              ("recipient", 6, b(62, 16)), ("role", 7, 1), ("wrap-key", 8, b(40)),
          ]
          for part, item in zip(("wrap", "head"), header_wrap(index, value))],
        ("epoch-x-remove", x_remove), ("epoch-x-join", x_join),
        ("epoch-y-add", y_add), ("epoch-y-join", y_join), ("epoch-y-wrap", y_wrap),
        ("sibling-y-join", y_other),
        # A second collection, so scope tests hold two independent grants.
        ("other-genesis", [1, 1, 1, [b(70, 16), 1, point(71), point(72), b(73)]]),
    ]
    (dest / "roster.txt").write_text("".join(
        f"{name} {encode(value).hex()}\n" for name, value in roster
    ))
    (dest / "roster-limit.txt").write_text("".join(
        f"{encode(value).hex()}\n" for value in limit
    ))
    bounds(dest, b, collection, recovery, enc, sealed, header, envelope, local[0])

    # A reachable maximal rotation: 24 small rotations, seven adds, then two
    # maximal successors at two-byte versions and epochs.
    def signed(parent, kind, version, epoch, devices, rec, commits, manifest=None):
        core = [2, 1, 1, collection, parent, kind, version, epoch, devices, rec]
        body = [3, core, commits, manifest]
        return [4, body, signature(body, 1)]

    spare = [[b(i, 16), point(130 + 2 * i), point(131 + 2 * i), b(100 + i)] for i in (20, 21)]
    devices = [a] + [[b(i, 16), 2, point(100 + 2 * i), point(101 + 2 * i), b(100 + i)]
                     for i in range(2, 9)]
    def other(previous):
        return spare[previous[1][1][9] == spare[0]]

    chain = [signed(collection, 4, 1, 0, [a], spare[0], [commit(spare[0][0], 1)])]
    for version in range(2, 26):
        rec = other(chain[-1])
        chain.append(signed(digest(chain[-1][1]), 5, version, version - 1, [a], rec,
                            [commit(a[0], version), commit(rec[0], version)], [24, []]))
    for count in range(2, 9):
        version = 24 + count
        rows = chain[-1][1][2]
        added = commit(devices[count - 1][0], version)
        chain.append(signed(digest(chain[-1][1]), 1, version, 24, devices[:count], rec,
                            [*rows[:-1], added, rows[-1]]))
    # The second rotation migrates the first one's replacements, so both
    # manifests describe one reachable record history.
    sources = [bytes([i % 256]) * 32 for i in range(200)]
    for version, revision in ((33, 0xFFFFFFFD), (34, 0xFFFFFFFE)):
        rec = other(chain[-1])
        rows = manifest_rows(200, revision, sources, version)
        sources = [row[1] for row in rows]
        chain.append(signed(digest(chain[-1][1]), 5, version, version - 8, devices, rec,
                            [commit(m[0], version) for m in [*devices, rec]], [24, rows]))
    (dest / "roster-maximal.txt").write_text("".join(
        f"{encode(value).hex()}\n" for value in chain
    ))

    # Commit requests: an add with its joiner's wrap, and the largest cutover
    # commit, the maximal successor with nine wraps at two-byte counters.
    # The last two are malformed roster/commit requests.
    def wide_wrap(i):
        return [7, [5, b(i), 64, 64, collection, 1, b(i, 16), 2, b(100 + i)], enc, sealed]

    wide = [wide_wrap(i) for i in range(1, 10)]
    (dest / "requests.txt").write_text("".join(
        f"{name} {encode(value).hex()}\n" for name, value in [
            ("roster-commit", [successor, [wrap]]),
            ("cutover-commit", [digest(intent), chain[-1], wide]),
            ("wide-wrap", wide[0]),
            ("wrap-read", [digest(body), z[0]]),
            ("ten-wraps", [successor, [*wide, wide_wrap(10)]]),
            ("bare-successor", [successor]),
        ]
    ))
    (dest / "signatures.txt").write_text("".join(
        f"{form} {encode(item).hex()} {point(key).hex()} {signature(item, key).hex()}\n"
        for form, item, key in auth
    ))
    (dest / "derivations.txt").write_text("".join(
        f"{name} {value.hex()}\n" for name, value in [
            ("book-id", book_id), ("pair-dh", b(16)), ("sas-bytes", sas_bytes),
            ("confirm-key-a", confirmation_keys[0]), ("confirm-key-b", confirmation_keys[1]),
            ("confirmation-a", confirmations[0]), ("confirmation-b", confirmations[1]),
            ("initial-content-key", expand(collection, b(23), [17, 1, 1])),
            ("id-key", expand(collection, b(23), [18, 1, 1])),
            ("credentials-local-key", local_keys[0]), ("cutover-local-key", local_keys[1]),
            ("backup-entry", backup_entry(b(24), anchor)),
        ]
    ))


def manifest_rows(count, revision=0xFFFFFFFE, sources=None, label=None):
    """Replacement rows at five-byte revisions, the largest row shape. A label
    gives each book a distinct replacement digest."""
    return [
        [[i.to_bytes(16, "big"), revision, sources[i] if sources else bytes([i % 256]) * 32],
         digest([label, i]) if label else bytes([7]) * 32, None]
        for i in range(count)
    ]


def bounds(dest, b, collection, recovery, enc, sealed, header, envelope, local):
    """Write each frozen bound at its limit and one past it."""
    label = "a" * 63
    host = ".".join([label, label, label, "a" * 49, "example", "com"])
    origin = f"https://{host}:65535"
    assert len(host) == 253 and len(origin) == 267
    ca = [26, host]
    devices = [[b(1, 16), 1, point(101), point(102), b(101)]] + [
        [b(i, 16), 2, point(100 + 2 * i), point(101 + 2 * i), b(100 + i)] for i in range(2, 10)
    ]
    rec = [b(20, 16), point(130), point(131), b(120)]

    def core(count):
        return [2, 1, 1, collection, b(40), 5, 64, 62, devices[:count], rec]

    def commits(count):
        return [[b(i, 16), 64, b(50 + i)] for i in range(1, count + 1)]

    def proof(text):
        return [31, 1, 1, text, b(19, 16), collection, 8, b(20), b(21)]

    def receipt(text):
        return [32, 1, 1, text, b(19, 16), collection, 8, b(21), 1, b(22)]

    def anchor(text):
        return [28, collection, text, ca]

    def credentials(text):
        return [36, 1, text, ca, b(1, 16), b(4, 16), *[b(i) for i in range(5, 10)],
                [29, collection, collection, 64, 62]]

    def start(text):
        return [9, 1, 1, b(12), b(13), 1, 2, text, ca, collection, collection, 64, 62,
                devices[0], devices[1]]

    def locator(href, quote):
        return [23, 1, 1, 0, href, 3, 100, quote]

    def sealed_record(size):
        return [*local[:3], b(7, size), local[4]]

    longer = origin + "0"
    rows = [
        ("Core.7", core(8), core(9)),
        ("SignedBody.1", [3, core(8), commits(9), None], [3, core(8), commits(10), None]),
        ("RotationManifest.0", [24, manifest_rows(200)], [24, manifest_rows(201)]),
        ("Inventory.0", [r[0] for r in manifest_rows(200)], [r[0] for r in manifest_rows(201)]),
        ("LocalSealedRecord.2", sealed_record(874), sealed_record(875)),
        ("Locator.3", locator("h" * 384, "q"), locator("h" * 385, "q")),
        ("Locator.6", locator("h", "q" * 82), locator("h", "q" * 83)),
        ("CaTrust.0", ca, [26, host + "a"]),
        ("PairStart.6", start(origin), start(longer)),
        ("BackupAnchor.1", anchor(origin), anchor(longer)),
        ("DeviceCredentials.1", credentials(origin), credentials(longer)),
        ("PinTrust.0", [27, origin, b(9)], [27, longer, b(9)]),
        ("ServiceProof.2", proof(origin), proof(longer)),
        ("Receipt.2", receipt(origin), receipt(longer)),
        ("Wrap.2", [7, header, enc, sealed], [7, header, enc, sealed + b"\0"]),
        ("Envelope.2", envelope, [*envelope[:2], envelope[2] + b"\0", envelope[3]]),
    ]
    (dest / "bounds.txt").write_text("".join(
        f"{name} {encode(at).hex()} {encode(over).hex()}\n" for name, at, over in rows
    ))


if __name__ == "__main__":
    run()
