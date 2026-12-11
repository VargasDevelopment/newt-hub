# Newt Hub protocol specification

Canonical protocol contract. Imperative statements are normative. [Acceptance tests](ACCEPTANCE-TESTS.md) define its verification. See SPEC-FREEZE-1 for the remaining qualification work.

## SPEC-SCOPE-1 · Handoff boundary

The protocol supports end-to-end encrypted handoff of reading positions between readers against independently configured Hub instances. The endpoint and trust configuration are explicit. The transport MUST be independent of the trigger. Reading and durable local progress MUST work without an account, network or Hub, through incomplete sync, migration and recovery. The local reader owns its reading position and MUST approve any remote move, including a backward move.

## SPEC-CODEC-1 · Canonical bytes

Use RFC 8949 §4.2.1 core deterministic CBOR with exact positional arrays, shortest unsigned integers, definite lengths, fixed-width opaque byte strings and explicit nulls where specified. The registry MUST assign distinct numeric purpose tags and explicit wire versions and suites. Reject maps, floats, negative integers, CBOR tags, trailing bytes, extra or missing fields, duplicate roster IDs or keys and unsorted lists. Specify a single order for each list, UTF-8 fields and encoded-byte limits. Signing MUST preserve validated text bytes. Decode within bounds for depth, size and count, then re-encode and compare before trusting the value. Endpoints MUST reject unsupported versions and inputs outside the published bounds before allocating from untrusted lengths. Origins are canonical HTTPS origins fixed at enrollment and compared by exact canonical bytes.

**Key encodings and uniqueness.** An X25519 public key is a 32-byte little-endian u-coordinate. Reject it if the most significant bit of the last byte is set or if u ≥ 2^255 − 19; encoders MUST emit only canonical values. Reject an all-zero X25519 shared secret. A Suite 2 X-Wing (`0x647a`) public key is `b1216` (`ek_M (1184 B) || pk_X (32 B)`): reject any `ek_M` with a 12-bit coefficient ≥ 3329 (FIPS 203 §7.2 modulus check), reject any non-canonical or small-order `pk_X` on encapsulation, and reject any small-order `ct_X` on decapsulation. A P-256 public key is uncompressed SEC1 (b65, prefix 0x04) and MUST be a valid point on the curve, not the point at infinity. Within one roster, every device ID and recovery ID MUST be distinct, and every public key byte string MUST be distinct across all members and all key slots (signing, service and wrap); a member MUST NOT reuse one key in two slots. Reject a roster, pair start or descriptor that violates this.

**Bounds.** Every `bytes`, `text` and `list<T>` field has a published maximum encoded length or count. Codecs MUST take these bounds as explicit per-schema parameters and enforce them before reading or allocating. Use the version 1 limits in SPEC-WIRE-1. Fixed-width fields require their exact lengths irrespective of the bounds supplied by the caller.

## SPEC-CRYPTO-1 · Entropy, derivation and signatures

Generate keys, nonces and encapsulations under live RF entropy or a freshly seeded nonpersistent CSPRNG in an entropy-ready network boot. Fail closed on known entropy-source failure. Never restore generator state. Suspend fresh seals on evidence of cloned state, re-enroll with fresh secrets and rotate.

Generate a 32-byte setup root after genesis. HKDF-SHA256 extracts with the genesis hash as public salt and expands separate versioned canonical info domains for initial content and ID keys. Dispose of the setup root. The ID key stays stable through rotations. Subsequent content keys MUST be sampled independently. Signing, service authentication, recovery, wrap and device-sealing secrets MUST stay separate and scoped to their purpose.

The reviewed signature profile is deterministic ECDSA P-256/SHA-256 with a blinding RNG. Sign the canonical roster-body digest with the prehashed API. Encode signatures as fixed-width 32-byte r followed by 32-byte s. Check scalar ranges, normalize low-s on signing and reject high-s on verification. Validate public-key encodings and points. Use separate keys for roster and service proofs and separate purpose labels for every signed message. Pin the implementation at freeze.

## SPEC-PAIR-1 · Start, commitment and confirmation

Both readers MUST start locally. Assign fixed roles A (existing peer) and B (joiner). Exchange fresh 32-byte challenges and proposed public descriptors. Freeze a canonical start array containing challenges, roles, origin, trust descriptor, genesis, head hash, roster version, key epoch, device identities, signing/authentication/wrap public keys, protocol and suite. Each side verifies its own values. A verifies its durable checkpoint. B treats the offered checkpoint as provisional. Lock one attempt, peer and transcript.

A samples an ephemeral X25519 key before start and withholds its public share. B samples its ephemeral key and sends SHA-256 of the canonical array [commitment purpose, complete start, B share]. A accepts one commitment and sends A's share. B accepts one A share then reveals B's share. A checks the commitment before display. Both sides validate encodings and reject all-zero DH, changed messages, invalid order, timeouts and restart before completed confirmation. A reconnect MAY resume the same bound attempt. An exact duplicate may only replay the saved step response.

Let T be [start, commitment, A share, B share] in canonical bytes. HKDF-Extract uses ephemeral DH and the default zero salt. HKDF-Expand takes [SAS purpose, SHA-256(T)] as canonical info and returns five bytes. Read the first 39 bits MSB-first as three 13-bit integers and add 1000 to each. Display all three four-digit groups after closing TLS and returning the frame. Both readers MUST locally confirm a match. Each sends a role-specific confirmation MAC over T and its approval under a separate labeled HKDF key. Reject missing, reflected and premature confirmations. No further peer input may affect the digits. This adapts the Matrix commitment order and decimal display. Under a sound commitment, one independently started attempt and accurate comparison, the substitution chance is about 2^-39 per attempt. Repeated attempts and comparison errors raise risk.

## SPEC-PAIR-2 · Enrollment and activation

Each peer MUST prove possession of the claimed signing and service-authentication keys with role- and purpose-bound signatures over T. Bind both confirmations and proofs to the exact enrollment before issuing the wrap. An existing peer without authority MUST relay a signed attestation of that enrollment for separate authority approval of the exact joiner and checkpoint. Invites or browser approvals route enrollment and grant service access only.

The joiner MUST verify the genesis chain against the physically authenticated checkpoint and pin it before accepting a Hub successor. It MUST verify the signed enrollment and open its own committed wrap as the wrap-key possession check. Apply the three durable fences in SPEC-NET-2 before activation. Pairing offers a trusted starting checkpoint. Latestness beyond that checkpoint depends on what the joiner can verify.

## SPEC-ROSTER-1 · Genesis and signed chain

Genesis is a distinct public initial-roster array with purpose, version, suite and initial authority descriptor. Both counters start at zero. No collection self-hash or wraps occur in genesis. The SHA-256 of canonical genesis is the collection ID and trust anchor. The initial reader keeps its derived keys locally. Recovery provisioning uses a successor.

A transition core is the canonical array of purpose, version, suite, collection, exact parent head, transition kind, successor roster_version, successor key_epoch, and complete sorted roster with device IDs, roles and public keys and an optional recovery descriptor (null when absent). The signed body contains the core, a complete sorted recipient commitment list and the rotation manifest or null. The head is SHA-256 of the canonical signed body excluding the signature. Check the full anchored chain and signer powers against the parent. Reject overflow and any illegal combination. Persist a verified head before using its keys. Enrollment verification and confirmation of recovery survivors are required before the relevant successor is signed. Chain verification checks the signed public state and signer powers. The authority MUST durably save the exact signed successor with the wraps it issues before publication and retry that package only. Uncertain parent state MUST prevent signing another child.

## SPEC-ROSTER-2 · Legal transitions

Every successor MUST increment roster_version by one and have exactly one main Sync reader. Increment key_epoch exactly when any device or recovery wrap recipient leaves the set, including replacement of its wrap key. Compare recipients by identity and wrap public key. Role-only changes keep the epoch. A replacement of the lost authority through recovery always removes that authority and rotates. Apply the exact deltas below. Unlisted combinations MUST fail.

| Kind | Allowed roster delta | Parent signer | Epoch delta | Commitments |
|---|---|---|---|---|
| Add device | Add the exact authenticated joiner as an ordinary member | Authority | 0 | Carry existing and issue joiner's wrap |
| Remove device(s) | Remove identified ordinary members and preserve authority and recovery | Authority | +1 | Fresh wraps for the successor recipients |
| Transfer authority | Transfer the role to a verified existing member, keeping both members and keys | Authority | 0 | Issue fresh current-key wraps to both role-changed members, including genesis at epoch zero. Carry other commitments. |
| Provision Recovery Backup | Add one recovery descriptor from null | Authority | 0 | Carry existing and issue recovery wrap |
| Replace Recovery Backup | Replace the recovery recipient with a new ID and fresh keys | Authority | +1 | Fresh wraps for the successor recipients |
| Turn off Recovery Backup | Remove the recovery descriptor | Authority | +1 | Fresh wraps for the successor recipients |
| Replace lost authority | Remove the lost authority, install one freshly proven authority, keep only explicitly confirmed verified surviving members and preserve the recovery descriptor | Current recovery signer | +1 | Fresh wraps for the successor recipients |
| Upgrade suite / wrap keys (kind 8) | Preserve all device and recovery identities, roles, signing keys and service keys while upgrading `suite` to 2, ratcheting `min_suite`, and/or rotating Suite 2 wrap keys | Authority | +1 | Fresh wraps for the successor recipients |

**Suite agility and monotonic `min_suite`.** Supported suites are `1` (classical X25519/AES-128-GCM wraps) and `2` (hybrid X-Wing `0x647a`/AES-256-GCM wraps); reject suite `0` or any suite `≥ 3`. Suite 1 `Genesis` and `Core` imply `min_suite = 1` and remain byte-identical. Suite 2 `Genesis` and `Core` carry an explicit trailing `min_suite` field. Across every transition kind `1..=8`—explicitly including `kind = 7` (recovery takeover)—a successor MUST satisfy `next.min_suite >= parent.min_suite` and `next.suite >= next.min_suite`, and every verified wrap MUST satisfy `wrap.suite == issuing.suite` and `wrap.suite >= min_suite`. Non-upgrade transitions (`kind != 8`) MUST keep `next.suite == parent.suite` and unchanged wrap keys for retained members. Agile pairing uses a 17-element `PairStart` carrying both peers' sorted `supported_suites` lists and `selected_suite = max(common_suites)`, hashed into SAS and signed in `EnrollmentAttestation`; joiners MUST verify `fetched_roster.min_suite >= PairStart.selected_suite` before activation.

A fresh replacement descriptor MUST use an ID and keys absent from the immediate parent roster. An ordinary device wrap-key replacement MUST exclude the old recipient through the removal path, then use authenticated enrollment for the new key. Transfer followed by removal covers a departing ordinary authority. At epoch zero the genesis device initially has no commitment because it derives the keys locally. Transfer adds its commitment if its bound role changes. Further successors carry that commitment under the same rules as for other devices. A signed transition MUST carry eligible commitments for every unchanged descriptor with a current-epoch commitment. A rotation MUST issue wraps for all and only the successor recipients. Retire superseded service grants through SPEC-HUB-2. An intact signature from a stolen authority can still enroll a new member after pairing. Show every adopted roster change. Warn before Forget on a sole authority and offer transfer.

## SPEC-WRAP-1 · Recipient commitments

Use RFC 9180 Base mode with DHKEM(X25519, HKDF-SHA256) 0x0020, HKDF-SHA256 0x0001 and AES-128-GCM 0x0001. Use one fresh encapsulation per recipient and one seal per context. Never serialize sender state. Persist an immutable package for publication and retry identical bytes. Use live entropy even though record AEAD is misuse-resistant.

Hash the canonical core before sealing. The canonical wrap header and HPKE info each bind the issuing core hash, issuing roster_version, key_epoch, collection, suite, recipient ID, role and exact wrap public key, under separate purpose domains. Use the header as AAD. The payload holds the scoped ID key and current content key. Each commitment identifies the recipient, issuing roster_version and SHA-256 of the complete canonical wrap. Verify the exact commitment set, descriptor, epoch and wrap digest before opening. A carried wrap uses its original verified issuing context in the same epoch. The commitment list in the signed body is the source for wrap verification. The rotation manifest covers records only.

## SPEC-WRAP-2 · Suite 2 post-quantum hybrid wraps

Suite 2 replaces only the recipient wrap KEM/AEAD with RFC 9180 Base mode using `X-Wing` (`KEM_ID = 0x647a`, `draft-connolly-cfrg-xwing-kem`), `HKDF-SHA256` (`KDF_ID = 0x0001`) and `AES-256-GCM` (`AEAD_ID = 0x0002`); record encryption remains RFC 8452 AES-256-GCM-SIV (`SPEC-RECORD-2`).

- **X-Wing (`0x647a`) derivation and combiner.** A 32-byte `seed` expands via `SHAKE256(seed)` to 96 bytes: `(d, z)` (64 B) for deterministic FIPS 203 ML-KEM-768 KeyGen and 32 B X25519 scalar `sk_X`. The public key is `wrap_pk = ek_M (1,184 B) || pk_X (32 B)` (`1,216 B`) and the encapsulation is `enc = ct_M (1,088 B) || ct_X (32 B)` (`1,120 B`). The shared secret is `SHA3-256(ss_M || ss_X || ct_X || pk_X || 0x5c2e2f2f5e5c)`. Corrupted `ct_M` follows ML-KEM-768 implicit rejection cleanly through the combiner; small-order `pk_X` or `ct_X` and non-canonical `ek_M` MUST fail closed.
- **Recipient key digest binding.** Suite 2 `WrapHeader` and `WrapInfo` store the 32-byte digest `SHA-256("newt-hub-wrap-pk-v2" || wrap_pk)` in the `wrap key` field (keeping the canonical Suite 2 wrap at most `1,354 B`, within the `1,408 B` wrap budget). The complete `WrapHeader` is passed as HPKE AAD and `WrapInfo` as HPKE `info`. Before opening, the recipient MUST verify in constant time that `SHA-256("newt-hub-wrap-pk-v2" || xwing_pk(seed))` equals `WrapHeader.wrap_key`, binding the full 1,216-byte public key against key-substitution attacks.
- **Paper Recovery Backup derivation.** Suite 2 Recovery derives its 32-byte X-Wing seed as `HKDF-SHA256(IKM = secret, salt = "", info = "newt-hub-recovery-xwing-v2")`, preserving the existing 49-byte / 110-character paper recovery code unchanged.

## SPEC-RECORD-1 · Identity and locator

Hash the complete local book file with streaming SHA-256; keep that raw digest local. The book ID is the first 16 bytes of HMAC-SHA256(ID key, canonical [book-ID purpose, version, collection, raw 32-byte digest]). Renamed identical files match. Edited or re-zipped files can miss. Keep each collection's ID scope independent.

Use a versioned, layout-independent locator containing text model version, spine index and full href, normalized Unicode code point offset and chapter length, and a bounded quote. It MUST fit the measured plaintext bucket. Refuse oversized required fields. Local counters and separate bibliographic fields stay local. On ordinary reader restore, check book, spine, text model, length and anchor. In the identified chapter a bounded unique quote match MAY recover drift. An approximation based on the chapter fraction requires a clear label and explicit choice. Invalid or unresolved locators MUST preserve local progress.

## SPEC-RECORD-2 · Envelope and usage

Use RFC 8452 AES-256-GCM-SIV with a fresh random 96-bit nonce and a full 128-bit tag. Pad plaintext to the fixed measured bucket. Use the canonical header as AAD.

- Header fields, in order, are purpose, wire version, suite, collection, book ID, revision, key_epoch, predecessor digest or null, and tagged writer binding.
- Ordinary writer binding carries verified roster_version and head hash. Migration binding carries verified parent roster_version and head, target roster_version, rotation core hash and source envelope digest. The source digest equals the predecessor.
- Envelope fields are header, nonce, ciphertext and tag. Its digest is SHA-256 over the complete canonical envelope. Match a migrated envelope to the verified adopting transition by core and exact replacement digest in its rotation manifest.

Use at most 1 KiB AAD and document the limit of 2^32 fresh seals per content key for the 512 B plaintext profile, including failed and staged seals, without adding a persisted seal counter. Retry uses saved bytes. A changed input needs a fresh seal. Accidental nonce repetition reveals equality of identical authenticated inputs for that key and nonce.

## SPEC-CUTOVER-1 · Freeze, stage and publish

Keep the key and live set on add. On rotation the Hub MUST verify signed intent, fence writes and enrollment, deny identified service grants and freeze source book IDs, revisions and digests. The authority or authorized recovery client MUST check this inventory against durable observations and authenticate available sources under the old epoch. A Hub listing alone cannot establish completeness.

A device with a smaller staging capacity may append its maximum inventory
row count to the cutover-begin request. The service proof binds that value.
The Hub checks the limit inside the transaction before fencing or retiring
any device. The two-field request uses the full profile limit.

Persist the sealed new content key in the staging journal and verify its durability before the first staged seal. Stream one record at a time into bounded durable staging. On resume, use the saved key and rebuild any staged record that fails authentication under that key while staging is still unsigned. Before signing, verify each staged replacement opens under the same new key issued in the wraps. Seal the original locator at the next revision with the migration binding in SPEC-RECORD-2. The rotation manifest is signed as part of the successor body. It lists every frozen source and its exact replacement digest or drop, plus any verified drop for a known missing source. Keep signed migration edges available within the supported chain bound.

The Hub MUST verify the exact frozen inventory, signed manifest coverage, valid drops and matching staged replacements before atomically activating the new roster, wraps and live set under the same fence. Persist staged work and the exact signed successor with its wraps before publication. After signing, retry only saved work. Manual resume MUST keep the same fence. An unknown outcome keeps writes and enrollment fenced, with offline reading available. Use the same bounded implementation for empty, single and multiple record sets. Pairing may occur before or after any sync outside the cutover fence.

Before signing a roster successor, the main Newt MAY explicitly abandon its
cutover with `cutover/abort`. The Hub atomically clears the matching fence
and its staging, leaving the current roster, records and keys in use and the
target device retired from Hub access. The expired pairing attempt and invite
stay closed. Sync and fresh enrollment may proceed. Abort leaves the keys and
signed roster in use.

Any cutover writer MUST allow abort only from the pre-signing state. Once it
has signed a successor, it MUST keep and reconcile that exact commit and MUST
NOT authorize abort, including after a lost reply or restart. Aborting after
signing could let the writer sign a different successor at the same roster
version while the first signed successor still exists. Readers could then see
two valid successors for one parent and freeze sync (the H1 failure class).

## SPEC-CUTOVER-2 · Missing records, old copies and pre-fence writes

For missing or corrupt known sources require repair or explicit reader-confirmed loss. A signed drop names the book ID, authenticated source revision and digest and a registered loss reason code. Verify it against frozen entries and trusted known sources. It is the logical successor at the next revision with its own canonical digest. Keep it as a valid base through the retained signed chain until verified re-upload supersedes it. Show loss on every adopting reader. Leave local progress available for re-upload. Reject unexplained omissions and substitutions.

The current Hub does not publish drop rows. Publishing a drop that matches a
frozen source with reason 1 or 2 requires storing and serving it as the live
base at source revision plus one and accepting subsequent CAS against its
canonical digest. Until that is implemented, abort is the escape path when a
frozen source cannot be opened and no successor has been signed.

The shared content key authenticates membership in a key epoch. It cannot prove which reader authored a record. A newly seen pre-fence position, including an authorized write by the removed member, still requires reader choice after migration. A retired recipient cannot open the new epoch, but can still use retained old keys on old ciphertext. A Hub that withholds a removal can expose old-branch writes to a removed member. Retained ID keys and accessible metadata can allow file guessing.

## SPEC-REPLAY-1 · Compare and swap, freshness and reader state

The Hub MUST derive collection from the active grant. In one transaction it checks fence, current key_epoch, writer head in the same epoch at or ancestral to the current head, active grant device authorized by that cited roster, expected predecessor revision and digest (or initial absence), and the next revision of an ordinary write. A drop is a predecessor. A successful receipt binds the exact committed request/envelope and outcome within that scope. Retry MUST NOT double-apply or let an old receipt bypass grant or epoch checks.

On cold boot load the durable roster checkpoint and per-book verified revision, key_epoch, roster binding and digest. Refuse another collection's or book's record outright, before any epoch check. If a record cites a newer writer head or a newer adopting rotation by target version and core hash, catch up, durably adopt the verified successor state and read again: judge only a record whose cited state is adopted. Signed roster material in any reply, a record or a drop proof alike, is verified and durably adopted or frozen before the reply is judged. After a bounded number of such reads, an unavailable or unverifiable cited transition stays pending. A verified competing successor freezes sync and enrollment, including authority/recovery forks, and follows the disposition under Milestone scope. Never roll back a pinned head. A chain reply ends at its last successor, or at its own genesis when it has none. One that does not end at the pinned head and proves no fork is a Hub behind the reader; no record, absence or missing edge it serves is evidence. Read a record only after a catch-up that ends at the pinned head and proves no fork. Hub absence is evidence only after such a reply ends at the pinned head and the reader's observed revision is beyond the revision the book's last adopted manifest entry produces, its source revision + 1. Otherwise a standing signed drop is the live record and base, and a listed replacement is withheld. Accept a live record only in the current epoch and with a verified same-epoch writer or adopting rotation at or ancestral to the verified head. Validate the rotation manifest binding where applicable.

A direct successor MUST name the authenticated base. Stop automatic action on same revision/different digest across verified observations, regression or unexplained absence after observation. A stop refuses that reply only: report it and save nothing from it, while signed evidence still applies. An authenticated higher revision across a gap may be offered with explicit review and no continuity claim. An upload proposal alone is not an observation. Retained observations can reveal rollback or a fork when histories meet. Lost checkpoints, full snapshot rollback and withholding limit detection.

## SPEC-REPLAY-2 · Local apply

Persist verified observation and candidate or resumable reference before offering the position. The observation moves past a position only once it is offered. Offer one approve/decline prompt; an approximation, a gap or a competing edit is text on it, not another screen. Bind the answer to the prompt it answers: an answer to a replaced prompt, or one with any label changed, changes nothing, and the current prompt asks. Either answer observes the offered record, so it is not offered again. A passage the reader refuses is declined without a word: local progress stays and nothing is offered. Text that cannot be read now is no refusal: what waits keeps waiting. Persist acceptance, locator, apply identity and local progress identity before reboot. The apply identity is SHA-256 of a fixed purpose, the book ID, the record digest and the locator bytes. Local progress identity changes on every commit, even one back to an earlier position. Keep accepted work apart from the waiting offer: a later record or competing edit is kept as the offer and asked once accepted work settles, and an observation never supersedes accepted work. While an offer or accepted work waits, no upload is sealed: the reader answers the offer, and accepted work settles at the next reader boot. A saved upload and a waiting position exclude each other, apart from a held competing edit (SPEC-REPLAY-3 rule 4). Changed local progress, ambiguity or a used-up commit bound requires a new choice through the same prompt. A failed reader step never blocks reading. A frozen roster saves nothing; a save left unconfirmed may have landed whole, and nothing applies twice. Validate passage in the ordinary reader boot and commit apply identity atomically with local progress. On cold restart retire staged work only after a matching apply identity. An interrupted or unconfirmed commit MUST NOT be shown as applied. Verify durable SD saves through sync and read-back. Read-back alone cannot confirm durability. An uncertain save stays unconfirmed, with its reason, after bounded reconciliation. Count each attempt durably before it is tried, unreadable text included.

## SPEC-REPLAY-3 · Saved uploads

Before send, durably journal the exact envelope, its base revision/digest or null and the authorized plaintext locator as local reading state. Reconciliation MUST work after retiring the old content key. Verify membership, the fetched record and signed migration evidence. Apply these rules:

1. A verified exact envelope match or authenticated migration path from the saved digest confirms the upload. So does a verified live record, not a drop, that names the saved digest as its predecessor at the next revision. A signed migration source naming the exact accepted upload confirms it even after an unrelated live edit. Reconcile that live edit separately through reader choice. A signed drop of that path confirms the upload as lost. Apply this rule before Hub absence, withholding or a Hub behind the reader. Confirmation only clears the intent: judge the upload itself like any record, so a conflicting observation stays, and later observation walks on to its migrations or drop. Any read that proves acceptance confirms at once, whatever action made it, and the live record is then judged from the upload. While a competing record is held (rule 4), acceptance is only observed, and the intent stays.
2. In the same epoch, including after an add, retry exact bytes only if the authenticated base still matches.
3. With verified epoch advance, if the current source path is only a migration of the saved base, reseal the same locator at the next revision over the verified migrated base without another prompt. A signed drop that later rotations carry without an entry still stands as that base. For a null base, reseal at the first revision only on verified absence with no conflicting revision or drop in signed manifests or durable observations.
4. A verified competing edit requires reader choice. Durably keep the first competing edit with the saved upload, apart from the observation, and offer it as the choice. The two clear together, only by reader choice: a later rollback, absence, rotation or confirmation never clears them, and nothing is sent automatically. Either answer raises the observation to the competing record, so a later upload builds on what the reader saw. A choice needs a real alternative. When a signed drop decides and leaves nothing to offer, keep the reader's position with no prompt and report it as kept: clear the intent, raise the observation to the drop and upload local progress again over it (SPEC-CUTOVER-2). One signed walk decides: the saved base's, or for a first upload the book's signed path from the observation. A drop on it decides past a gap too, but the observation rises only along an unbroken path, so it stays where it was. Any other choice with nothing to offer, and missing evidence, leave the intent unconfirmed. A refused reply saves nothing: no intent clears and no observation moves. A Hub rejection alone MUST NOT authorize reseal. Never retry an old-epoch upload once a new epoch is verified.

Judge every record after walking the book's authenticated manifest entries edge by edge, from the durable observation (or, with none, from the earliest adopted entry) to the record's state. An entry past the walk is a gap: continue from it without continuity. An entry at or below the walk with another digest is a conflict. Show the first conflict or drop on the path before anything later, unless the reply itself conflicts with that drop or lies below it: refuse that reply as a conflict or regression. Observe a drop only along an unbroken path. Then judge the record against the whole path, gap or not: below its end, or at its start or end with another digest, is a stop. Signed edges from the saved base that are no clean migration decide rule 4 before any live reply. A verdict depends only on the durable observation, the saved intent with any held competing record, the adopted chain and whatever live reply arrived, never on the order or the action that brought them. Each rule weighs every one of these sources: a durable observation of the exact envelope is a verified match, and a durable observation, signed entry or live record of any other record competes, unless it is the saved base or where the base's signed edges lead, or the upload, where its clean edges lead or a direct successor of either. A live record older than the upload never competes, but a conflicting signed entry competes at any revision. While a signed drop on the walk that decides rule 4 (the saved base's, or for a first upload the book's signed path) decides, no live record competes, whatever the observation has reached. A failed read, a Hub behind the reader or a retired content key removes no signed evidence, and is reported only when that evidence cannot decide. Only an unbroken edge from the saved digest is migration evidence for it. A book with signed history is observed before its first upload. A Hub receipt alone is no signed migration evidence. An already confirmed or applied record MUST NOT prompt or apply again just because it migrated. Durably record confirmation and its high-water state before clearing intent. Confirmation never lowers a later observation. A save only adds proof: no later save loses a recorded confirmation, observation or held competing record. Atomically replace the journal with exact reseal bytes and verified base before send. After power loss replay only the surviving verified intent.

## SPEC-RECOVERY-1 · Offline backup and limited authority

Recovery Backup is optional. Its high-entropy offline secret recovers separate private signing and wrap keys and anchors the canonical origin, approved endpoint trust and genesis hash. Confirm the complete backup locally and clear it from display. Entry and secret handling MUST stay local. Never send the backup secret to a served page or Hub or store it in logs or a persistent plaintext import.

Verify the chain from the backup anchor and use only the current-epoch recovery wrap committed by the signed body's commitment list at the verified head. Verify its original issuing context if carried forward after an add. Recovery service access uses a distinct proof and limited routes. Follow SPEC-ROSTER-2 and SPEC-CUTOVER-1 for a limited replacement of a lost main Sync reader. Remove all prior members by default on total loss. Recovery cannot add arbitrary members, change its own descriptor, export via management routes or delete. Warn of uncertain freshness before proceeding. An observed fork stops recovery into the existing collection. Without an authority or authorized backup, start a new collection for cryptographic removal or continued membership. Use distinct names, surfaces and credentials for Recovery Backup (restore positions and replace a lost authority) and Hub Management (service access, encrypted download and delete). Identify the authority as the main Sync reader in Sync settings on every reader. During accountless setup with Recovery Backup enabled, present both credentials once as part of the same setup, each on its own surface, and explain their distinct uses. Display the Recovery Backup on the reader and the management credential on the Hub. Explain on the Block Hub access action that it stops access to this Hub, and that removing the device on the main Sync reader is the action that excludes it from future encryption keys. Keep the backup secret local throughout.

## SPEC-NET-1 · Network mode and endpoint trust

Default to off. Enter a dedicated network boot when triggered by client policy. Ordinary reader boots MUST hold no Hub keys or network work. Use configured HTTPS with hostname-checked CA validation or an independently provisioned origin-bound pin. Fail closed on mismatch and require explicit approval for replacement. Do not bootstrap certificate trust from server-supplied HTTP time or accept a pin learned only from an untrusted connection. Use a tagged trust descriptor for CA with hostname, or for an origin-bound SHA-256 SPKI pin. Bind it into the pairing start and Recovery Backup anchor. Measure effective CA/date behavior. The official X3 profile requires TLS 1.2 to the exact configured origin `https://hub.readnewt.com`, a verified chain to the firmware's Mozilla bundle and hostname validation. With no trusted clock it refuses inverted leaf dates, leaf validity longer than 398 days, and a leaf expiring before the later of the firmware build date and the last durably saved validated leaf `notBefore`. Advance the in-memory floor only after TLS Finished succeeds. Save the highest new date to NVS after radio teardown and verify the durable write. A cut before save leaves the previous floor. Missing or corrupt floor data falls back to the build date. A trust refusal sends no HTTP bytes. This floor cannot establish current validity or reject every expired or future-dated certificate. Record encryption and signed roster verification remain independent of TLS. Close TLS and return the frame before drawing. For the isolated simulator demo, a device-service signature (ECDSA) and its key derivation MAY run on the kept TLS connection, between the challenge and the request that carries it. Any other use MUST first show, on a physical reader, adequate stack and heap with the real TLS session and signing together. Otherwise close TLS, restore the allocator, sign, and reconnect. Roster verification may follow TLS close. Remeasure any operation retained during TLS.

## SPEC-NET-2 · Local credentials and durability

The existing Wi-Fi credential is for the reader's own Wi-Fi features. The Hub exception is limited to scoped device sync material, sealed on SD with a dedicated 32-byte NVS key and separate purpose-derived subkeys. It requires measured fit and verified durability. No browser, operator or unrelated credential workflow belongs on the reader. Keep protected device settings and capacity refusal intact. Seal the canonical local credential payload using the versioned AEAD record in SPEC-WIRE-1 and a purpose-derived subkey of the dedicated NVS key. Verify SD writes as specified in SPEC-REPLAY-2. The sealed state is authoritative after a cold boot. Dispose of unsealed secrets before leaving network mode. Never fall back to plaintext SD or to the Wi-Fi sealing key.

Enrollment MUST verify radio stop and the NVS fence before writing and verifying sealed pending state. Reconnect to commit the exact confirmed transition. Stop the radio again before writing and verifying active status. After a cut, reconcile the pending attempt with the exact signed outcome and saved wrap. Never reuse a code to start a new attempt or change the pending wrap. Unresolved state stays unconfirmed. Surface orphaned grants for cleanup and fresh join.

Persist explicit Off durably, including across stale RTC or full loss of RAM. Missing or corrupt state defaults to off. Forget MUST durably disable sync, clear staging and erase the sealing key with verification. An unconfirmed erase may leave an older copied SD record usable with the retained key. Verified erase makes that sealed copy unusable locally. Forget grants no remote revocation or physical wipe guarantee. Private first-version onboarding has no authority transfer in its Forget flow. Before Forget, warn that this may leave the Hub without a main Newt and require explicit confirmation. That confirmation permits local Forget only. It grants no permission to change a live key during Setup.

A v1 reader recognizes a newer journal only through the frozen on-card envelope at `<State>/newt-hub.nhj`: a 4,096-byte file with two 1,536-byte slots at offsets 0 and 1,536 (barrier at sector 7), each holding a 1,040-byte record beginning with magic `NHJ1` (bytes 0–3), little-endian uint32 version (bytes 4–7, v1 = 1), little-endian uint32 sequence (bytes 8–11), little-endian uint16 journal length (bytes 12–13), the journal at byte 14 (at most 1,019 bytes, zero-padded through byte 1035, so the inner journal version is record byte 14), and little-endian FNV-1a over bytes 0–1035 at bytes 1036–1039. Inside a v1 outer envelope, v1 reads the inner journal version at byte 0 (record byte 14), the tag-35/tag-34 sealing header version and suite before loading the key, and the tag-36 credentials version only after AEAD opening; under journal v1, an unknown journal kind or flag reads Corrupt, so adding one requires a version bump. Any unknown version (or sealing suite) with an intact envelope or AEAD MUST refuse connection, writes, Setup and key changes, leaving record and key unchanged, and permit only warned sole-authority Forget or its private confirmed equivalent. Both stamp the sequence past the newer slot's offset-8 sequence. Because Forget is the reader's explicit decision, key erasure still runs if the card is swapped to a newer journal between restore and commit and the Off save reports NotSaved, with journal and key outcomes reported separately. Turning sync Off over an inner-Newer record whose sealing key is missing or unreadable saves Off by changing only the enabled/Off byte, and the record reads Newer again once the key returns. For as long as a v1 reader may read the card, `<State>/newt-hub.nhj` MUST stay a 4,096-byte file with an intact unknown-version record in this envelope; any new layout goes in another file, and any change to the sealing key's location or derivation MUST bump an unencrypted version.

## SPEC-HUB-1 · Scoped service and data minimization

The Hub MUST keep one current opaque record per collection and book ID, with revisions scoped to that record. Record revisions start at one and are unsigned integers up to 2^32−1. Reject overflow before sealing, staging or storing a successor, including drops; a manifest row whose source revision is 2^32−1 is invalid. A future change feed would need a distinct collection cursor. Expose bounded operations for setup and grant challenge/proof, pairing relay, roster and committed wrap retrieval, scoped record fetch and CAS, signed cutover intent/stage/commit/abort and status reconciliation, recovery, scoped export and lifecycle management. Derive collection and role from scoped active grants, check freshness and bind device proofs to the origin, operation and exact request. Apply uniform unknown/forbidden refusals for read, list and existence. Bound bodies, relay lifetime, concurrent work, export and storage before processing. Relay only bounded expiring public messages and never compute the pairing code. The Hub and browser MUST hold no content, recovery, signing or ID secrets belonging to clients. Client keys MUST be scoped to collection and endpoint.

The Hub can observe collection and optional account linkage, public keys and grant state, operations, device and book pseudonym equality, misses, counts, revisions and epochs, padded sizes, pairing and cutover timing/activity, IP and client protocol or version clues. Disclose those fields and retain only what access, sync and lifecycle require. Keep positions, hrefs and quotes inside ciphertext. Send no raw file hash, full book, separate title/author fields or local reading counters. The sync protocol MUST NOT collect device telemetry or forward sync or operational data to other collection systems. Service, proxy and access logs MUST omit request and response bodies, secrets, authentication material, proofs, plaintext reading data, and raw collection, device and book routing IDs. Separate operational access and storage from sync data. An operator may record short-lived service outcomes and log-only pseudonyms derived after device authentication. These are local service metadata, never part of the wire protocol. Logging configuration, source IP retention and expiry are operational policies.

## SPEC-HUB-2 · Management, suppression and supervised restore

Use a separate Hub Management grant for service denial/rotation, bounded scoped encrypted export and live hard delete. It confers no roster, recovery or decryption power. Serialize lifecycle changes. Fence affected routes and exports, durably journal intent, apply live denial or deletion, append suppression and advance a separately retained trusted latest checkpoint (sequence and hash) by CAS before acknowledging. Retain the local ledger and trusted checkpoint on a dedicated volume excluded from all database snapshots and restores. Scope the ledger and checkpoint to a single Hub installation, across all its collections and grants. A checkpoint commits the whole ordered ledger from sequence zero. The write fence MUST remain in effect across any gap between the database commit and checkpoint advance. Reconcile interrupted work before serving. Suppress deleted data and indexes and retired device, recovery and management grants. Retain suppression while any eligible copy could revive the state.

## Reference Hub

### SPEC-REF-1 · Storage and supervised restore

This storage takes effect when the reference Hub moves to PostgreSQL; until then it uses one SQLite WAL database at synchronous FULL on a durable volume, under the restore rules below.

The reference Hub MUST store its state in one PostgreSQL 17 database with `fsync` and `full_page_writes` on, and refuse to serve while either is off: it checks them at startup and when each transaction starts. Every Hub session commits with `synchronous_commit` on. It uses configurable TLS. Hub transactions MUST run one at a time: each runs at `READ COMMITTED` and first takes one transaction-scoped write lock, so a transaction that waited reads every earlier commit. One Hub process serves a database, with one worker, and a second is refused. A failed storage statement fails its whole transaction, which is never committed. Schema migrations run forward only, inside the startup transaction, and are recorded with their checksums. The Hub refuses a database with a newer schema, an altered schema or applied migration, or another origin, and leaves it unchanged.

An acknowledged write survives a crash of the Hub or of the database server. During a database outage the Hub fails requests fast and reconnects once the database is back. Backups are logical copies of live rows. They serve forensics, drills and a fresh start; they set no recovery point for reopening service, because a restored snapshot stays closed without the evidence below. Database volume snapshots, physical backups and point-in-time recovery are not used. They are reassessed once a PostgreSQL database exists that has only ever held Suite 2 data. Deleting a row removes it from live reads only. PostgreSQL can keep the old bytes in table files, write-ahead log and copies until they are overwritten, so deletion does not guarantee physical erasure.

Support supervised offline database-only restore. A restore MUST set the restore latch in the restored database in the same transaction, and the Hub MUST refuse to serve a database whose restore latch is set. Keep the latch set, and traffic and export disabled, until all of the following hold.

1. The operator confirms the separately retained ledger volume was not itself restored.
2. The trusted retained checkpoint exactly matches the retained ledger tail by sequence and hash. Verify the full ledger through that checkpoint.
3. The ledger sequence is at least the highest suppression sequence applied in the restored snapshot.
4. Reapply all denials and verify surviving authorization and cutover state against retained evidence.

Missing, stale, divergent or uncertain evidence keeps affected service offline. A consistent rollback of both local stores may be undetectable. Suspected shared rollback or whole-host loss leaves this restore path offline. A malicious operator can retain copies.

## Milestone scope

### SPEC-MILESTONE-1 · Qualification boundaries

H1 proves manual handoff on two physical readers against portable private Hub configurations. Its client enters network mode only on explicit Sync or setup. In H1, a verified fork requires a fresh collection. Public self-hosting qualification additionally requires a separately retained off-host checkpoint, supported host-loss recovery, provisioning and expiry drills. The default self-hoster trust provisioning policy is a separate public-release decision. H1 exercises both trust modes. Official deployment adds operating and incident duties without changing the client protocol.

### SPEC-FREEZE-1 · Evidence and limits

Use the frozen host wire schema and limits below. Firmware qualification requires pinned physical feasibility and review of substantive findings. Use established reviewed constructions, pin versions and features with licence/provenance, advisory and target-backend evidence. If software GCM-SIV misses fit, qualify a supported AES block adapter within the same construction against RFC vectors. A failed SAS design may use only a reviewed independently authenticated full-length key and checkpoint transfer after usability and approval. Revisit architecture only on measured feasibility or a substantive security finding.

Use one generic protocol path at every supported size. The initial physical runs exercised 512 B plaintext, nine wraps, 64 transition signature checks and 200 record seals outside the endpoint journey. These establish the host limits below. A 64-transition pairing has 29.080 s of measured boot and crypto work against a 30 s journey target. Qualify the remaining association, TLS and Hub work on the integrated candidate. The [acceptance tests](ACCEPTANCE-TESTS.md) define initial feasibility targets and required evidence. Reading MUST add 0 B incremental RAM with sync off and after return from sync, including cold boot and deep restore. Preserve existing floors and scoped exceptions and record measured resource growth. Sync-off resident memory requires separate explicit approval.

Check the signed and authenticated inputs against the independent synthetic fixtures in the protocol crate. Randomized RV32 multiply timing and the missing POLYVAL measurement can reopen backend qualification. The exact-parent reading-RAM A/B can reopen firmware fit. Preserve the wire construction when changing a backend.

The approved protocol crate pins below disable direct default features. Cargo.lock fixes the resolved versions and checksums. The S1/S2 dependency metadata records target features, licenses, provenance and advisory evidence. Future Hub service dependencies need the existing separate approval.

| Exact crate pin | Direct features |
|---|---|
| aes-gcm-siv 0.12.1 | aes, zeroize |
| hpke 0.15.1 | aes, x25519 |
| x25519-dalek 3.0.0 | static_secrets, zeroize |
| sha2 0.11.1 | zeroize |
| hmac 0.13.0 | zeroize |
| hkdf 0.13.0 | none |
| zeroize 1.9.1 | none |
| subtle 2.6.1 | none |
| aes 0.9.4 | zeroize |
| aes-gcm 0.11.1 | zeroize |
| polyval 0.7.3 | none |
| ml-kem 0.3.7 | zeroize |
| sha3 0.12.0 | zeroize |
| shake 0.1.0 | zeroize |
| p256 0.14.0 | ecdsa, host only |

Host tools use Rust 1.93.1. Device P-256 uses the pinned SDK's ECDSA and its blinding path through `ecdsa::P256Port`. The crate derives the RFC 6979 nonces itself, so the private scalar never enters the SDK's heap-backed HMAC-DRBG, normalizes low-s, and asks the port to scrub the stack after each signature. Host and device run the same roster verifier with their own P-256 point check and prehash verifier. The verifier requires 1 ≤ r < n and 1 ≤ s ≤ ⌊n/2⌋ before it calls the prehash verifier, so a platform port cannot admit high-s. A verified roster state is a fixed-capacity copy that holds no reference to the successor buffer, so one buffer serves every step. A decision on the proposed Mbed TLS upgrade to at least 3.6.8 is required before device freeze. Record effective TLS validation for both trust modes, including CA date behavior. Backup entry timing and errors qualify the entry format before shipping it.

## SPEC-WIRE-1 · Version 1 registry and schemas

All forms below are positional arrays. Names in the first slot stand for the unsigned registry value. `bN` means a byte string of exactly N bytes, `bytes` a bounded byte string, `text` exact UTF-8, `uint` a CBOR unsigned integer, and `list<T>` a definite array. Every version field in this profile is 1. Suite 1 is the construction set in SPEC-CRYPTO-1, SPEC-WRAP-1 and SPEC-RECORD-2. Hashes and keys are b32 unless specified. IDs are opaque b16, except the collection ID (b32). X25519 keys are b32, P-256 keys are uncompressed SEC1 b65, and signatures are b64. Use raw unsigned byte-order for IDs in sorted lists. Manifest and inventory rows sort by book ID, rosters and commitments by recipient ID. Reject duplicates. Epoch and roster counters use uint64 with overflow rejection. A v1 chain contains at most 64 successors after genesis. Refuse further transitions at this bound without dropping ancestry or weakening a fence.

Variable limits are counted in payload bytes (UTF-8 for text) or list entries, excluding the CBOR header. Each fixed-width field uses the width given in its schema.

| Fields | v1 bound |
|---|---:|
| Origin in all forms (pair start, pin trust, backup anchor, service proof, receipt and device credentials) | 267 B |
| CA hostname | 253 B |
| Wrap sealed payload including tag | exactly 86 B |
| Record ciphertext and padded locator | exactly 512 B |
| Locator href | 384 B |
| Locator quote | 82 B |
| Local sealed ciphertext excluding tag | 874 B for credentials, exactly 106 B for the cutover key journal |
| Core devices, including the authority | 8 |
| Signed-body commitments | 9 |
| Inline frozen inventory and tag-24 rotation manifest, each | 200 rows |
| Merkle live-record policy (default), batch, manifest page | 4,096 records, 16 envelopes, 128 rows |
| Relay step message | 8,192 B |
| Setup and replacement management authorization, each | 256 B |

A 267-byte origin fits a 253-byte DNS name plus the scheme and an explicit five-digit port. The largest valid Suite 1 signed successor, with eight devices, a recovery descriptor, nine commitments and 200 replacement rows at the largest reachable integer widths, is 20,922 B, and the largest Suite 1 wrap, at two-byte counters, is 251 B, giving a cutover commit of 23,217 B (23,335 B with its authentication wrapper). Under Suite 2 (`1,216 B` X-Wing wrap public keys and `1,354 B` max wraps), an eight-device plus recovery core is ~12.2 KiB, a Merkle-backed signed successor is up to ~13.1 KiB, and a nine-wrap Merkle cutover commit is ~24.8 KiB—all within the 64 KiB POST limit. A drop row is shorter than a replacement row. The maximum locator field sizes fit simultaneously with four nine-byte uint fields and the two-byte padding prefix. The local credential limit fits the longest pin-origin pair and maximum checkpoint counters.

Each collection permits one active cutover, one active pairing relay and one outstanding challenge per grant. The Hub accepts up to 4,096 live envelopes by default. `--max-records COUNT` changes admission of new records. Existing records stay readable, updatable and eligible for Merkle cutover when the configured limit decreases. The 200-row inline cutover limit remains part of the v1 profile. Each authenticated POST is at most 64 KiB. The management export and roster response each retain their 4 MiB bounds. Exports above that bound require a separate pagination protocol. Verify a roster response against the last verified head, using a bounded buffer per successor.

Challenges expire after 60 s and are consumed once. A pairing relay and its temporary grants expire after 10 min from creation, including reconnects. Automatic retries wait 1, 2 and 4 s after consecutive retryable failures, then leave the operation pending for manual reconciliation. A retry uses a new challenge and the identical saved body. Retain committed mutation receipts for at most 24 h, with at most 256 per collection, expiring oldest first; expiry leaves the client to reconcile from verified state. A conflict or refusal leaves no receipt, and its retry is evaluated again. An exact retry of a committed signed successor, from the device that was authority over its parent and within the parent's key_epoch, or of a live envelope with the base its revision implies, still reports that commit; any other replay of a stored successor is refused. An unresolved cutover, its journal and fence have no automatic expiry. Release obsolete staging and superseded wraps after durable commit; keep the full bounded signed chain, current wraps (including carried wraps), and current live records while the collection exists. The Hub retains no server-side export artifacts or IP logs. The official managed service may retain tunnel-attributed client IPs in restricted provider logs for seven days. Eligible database snapshots expire within 30 days. Retain suppressions at least as long as any eligible snapshot can revive their objects, and preserve sequence/hash continuity for the separately retained ledger.

The origin is ASCII `https://host[:port]` with lowercase ASCII hostname (IDNs in A-label form), no path, query, fragment or userinfo, and default port omitted. Use canonical IPv4 spelling and bracketed canonical IPv6 spelling when a pin is provisioned for an IP origin. Use DNS labels of at most 63 ASCII bytes and a DNS name of at most 253 ASCII bytes, and reject final DNS labels consisting of decimal digits or an ASCII `0x` prefix followed by zero or more hexadecimal digits. Reject port zero and ports with leading zeros. CA trust requires a DNS hostname origin and the descriptor hostname MUST match it. Pin validation MUST match the exact origin and leaf SPKI digest.

| Tag | Name | Array fields following the tag |
|---|---|---|
| 1 | genesis | version, suite, initial device descriptor[, min_suite (Suite 2 only)] |
| 2 | core | version, suite, collection, parent head, kind, roster version, epoch, list<device descriptor>, recovery descriptor or null[, min_suite (Suite 2 only)] |
| 3 | signed body | core, list<commitment>, rotation manifest, ManifestRoot or null |
| 4 | signed successor | signed body, signature |
| 5 | wrap header | core hash, issuing roster version, epoch, collection, suite, recipient ID, role, wrap key (b32 raw X25519 for Suite 1; `SHA-256("newt-hub-wrap-pk-v2" \|\| wrap_pk)` b32 for Suite 2) |
| 6 | wrap info | same fields as wrap header, with this tag |
| 7 | wrap | wrap header, HPKE encapsulation (b32 for Suite 1; b1120 for Suite 2), sealed payload bytes with HPKE tag |
| 8 | wrap payload | ID key, content key |
| 9 | pair start | version, suite, challenge A, challenge B, role A (1), role B (2), origin text, trust descriptor, genesis hash, head hash, roster version, epoch, descriptor A, proposed descriptor B[, supported_a, supported_b (agile 17-element form)] |
| 10 | pair commitment | pair start, B share b32 |
| 11 | SAS info | SHA-256(T) |
| 12 | confirmation info | role, SHA-256(T) |
| 13 | confirmation input | role, T, approval (1) |
| 14 | signing possession | role, T |
| 15 | service possession | role, T |
| 16 | enrollment attestation | T, confirmation A b32, confirmation B b32, signing proofs A and B (b64 each), service proofs A and B (b64 each) |
| 17 | content derivation info | version, suite |
| 18 | ID derivation info | version, suite |
| 19 | book ID | version, collection, raw file digest |
| 20 | record header | version, suite, collection, book ID, revision, epoch, predecessor digest or null, writer binding |
| 21 | ordinary binding | roster version, head |
| 22 | migration binding | parent roster version, parent head, target roster version, rotation core hash, source digest |
| 23 | locator | locator version (1), text model version uint, spine index uint, href text, offset uint, chapter length uint, quote text |
| 24 | rotation manifest | list<manifest row> |
| 25 | drop | book ID, source revision, source digest, loss reason code uint |
| 26 | CA trust | hostname text |
| 27 | pin trust | canonical origin text, leaf SPKI SHA-256 |
| 28 | backup anchor | genesis hash, canonical origin text, trust descriptor |
| 29 | roster checkpoint | genesis hash, head, roster version, epoch |
| 30 | cutover intent | version, suite, collection, parent head, rotation core hash |
| 31 | service proof | version, suite, origin text, grant ID b16, collection or null at initial setup, operation uint, challenge b32, SHA-256(canonical request bytes) |
| 32 | receipt | version, suite, origin text, grant ID, collection, operation, request digest, outcome, committed identity or null |
| 33 | local sealing info | version, suite, local record purpose uint |
| 34 | local sealing header | version, suite, collection, local record purpose uint |
| 35 | local sealed record | sealing header, nonce b12, ciphertext bytes, tag b16 |
| 36 | device credentials | version, origin text, trust descriptor, device ID, service grant ID, signing secret b32, service secret b32, wrap secret b32, ID key, content key, roster checkpoint |
| 37 | cutover key | version, intent digest, rotation core hash, new content key |
| 38 | pairing hello | role, challenge b32, device descriptor |
| 39 | enroll approval | enrollment attestation, candidate core hash |
| 40 | suppression entry | sequence uint, previous hash or null, collection, denial kind, target ID or null |
| 49 | cutover abort | version (1), intent digest b32, fence ID b32 |
| 50 | ManifestRoot | version (1), row count u32, tree root b32 |

Positional nested arrays are as follows.

- Device descriptor = [device ID, role, signing key b65, service key b65, wrap key (b32 for Suite 1, b1216 for Suite 2)]. Recovery descriptor = [recovery ID, signing key b65, service key b65, wrap key (b32 for Suite 1, b1216 for Suite 2)]. Roles are 1 authority, 2 ordinary, and 3 recovery. Pairing roles are distinct from roster roles. Kinds 1–8 follow the order of the SPEC-ROSTER-2 table.
- Commitment = [recipient ID, issuing roster version, wrap digest]. T = [pair start, commitment digest, A share b32, B share b32]. Derive each 32-byte confirmation key using confirmation info, and MAC the canonical confirmation input with HMAC-SHA256. Possession, enroll approval and cutover intent signatures sign SHA-256 of their respective canonical arrays. The enrollment attestation packages the two confirmation MACs followed by signing proofs A and B and service proofs A and B.
- Record envelope = [record header, nonce b12, ciphertext bytes, tag b16]. Locator padding is an unsigned two-byte big-endian encoded length followed by exactly that many canonical locator bytes and zeros through the fixed bucket. Reject out-of-range lengths and any nonzero padding.
- Source inventory row = [book ID, source revision, source digest]. Manifest row = [source inventory row, replacement digest or null, loss reason code or null]. Exactly one of replacement and reason is present. Both outcomes are the source's next revision, so reject a row whose source revision is 2^32−1. Loss reason codes are 1 missing and 2 corrupt; reject any other value. A row with a reason stands for the drop [25, book ID, source revision, source digest, reason code], rebuilt from the row and never sent separately. Its canonical bytes are `85 18 19 50` ‖ book ID (16 B) ‖ source revision as a shortest-form CBOR uint ‖ `58 20` ‖ source digest (32 B) ‖ the one-byte code `01` or `02`. The drop digest is SHA-256 of those bytes, and its logical revision is source revision plus one.
- Local sealing uses HKDF-SHA256 from the dedicated NVS key with zero salt and canonical local sealing info for a 32-byte subkey. Use the record AEAD with a fresh nonce and the local sealing header as AAD. Use local record purpose 1 for device credentials and 2 for the cutover key journal. Include the local purpose as the last field in the local sealing info, so each purpose derives a different subkey. Pending versus active status belongs to the verified local journal in SPEC-NET-2. Local record purpose 3 is for the first Newt's pending bootstrap. Its inner journal envelope starts with version 2 and kind 3, followed by the two-byte sealed length and the sealed payload. The dedicated purpose keeps pre-claim credentials out of the active domain even if their status bytes are edited. The reader saves this state before redeeming its invite, then verifies a pinned Hub response identifying the saved grant and genesis before resealing as active. Only the Set up path can reopen a pending bootstrap. Firmware that does not understand this inner version treats it as newer.
- Recovery Backup v1 entry bytes are 0x01, a uniformly sampled b32 offline secret and the first 16 bytes of SHA-256(canonical backup anchor), in that order. Encode the 49 bytes in RFC 4648 uppercase Base32 without padding, using alphabet ABCDEFGHIJKLMNOPQRSTUVWXYZ234567. Split the 79 symbols into 15 five-symbol groups and one four-symbol group. Append one check symbol to each group. Its zero-based alphabet index is the sum of the one-based group number and each payload symbol index multiplied by its one-based position times two minus one, modulo 32. Use a hyphen between groups on display. Accept ASCII lowercase as its uppercase equivalent. Group separators are optional: allow at most one hyphen or ASCII space at each group boundary and none elsewhere. Require the exact payload length, zero spare bits, supported version and all check symbols before using it. These checks detect entry mistakes. Authentication still uses the anchor digest. Use the reader-entered endpoint to obtain the full origin, genesis and trust descriptor as provisional data, verify the digest before trusting any of them, and validate the endpoint with the verified descriptor before recovery proofs or wrap use. Measure this format locally before approving the recovery entry UX. Any measured change of entry or pairing UX returns for approval.

### Service routes

Use HTTPS POST with `application/cbor` on `/v1/<suffix>`. A served request returns 200 with the CBOR reply. Refusals return 403 with an empty body. Malformed requests return 400, unknown routes 404, bodies not received in time 408, bodies over the limit 413 and other media types 415. A busy or failing Hub returns 503, which clients retry. Requests contain the operation-specific array below. Except for the challenge request and provisional recovery anchor lookup, the authenticated outer body is [grant ID, challenge, request array, signature over SHA-256(service proof)] for device or recovery proofs. Management authorizes its routes through a separately authenticated management grant scoped to the same collection; it cannot use a device proof as management authorization. Validate the challenge against its issued grant, origin and expiry and consume it atomically on use. Exact retries use a fresh challenge and the same operation body. Collection in a proof is derived from the grant (null only before initial setup). The challenge request is [grant ID] and returns [fresh challenge b32]. Setup, pairing and recovery can use temporary grants restricted to their respective ceremony and bound to the appropriate proposed or enrolled service key. A temporary grant conveys service routing and proof scope only. Reject a proof over a changed route, scope or request.

| Operation | Route suffix | Request fields |
|---|---|---|
| 1 | challenge | grant ID |
| 2 | setup | genesis, setup authorization bytes |
| 3 | pairing/relay | attempt ID b16, step uint, canonical step-message bytes or null to read |
| 4 | roster/read | after-head hash or null[, limit uint (1..=64)] |
| 5 | roster/commit | exact signed successor, list<wrap> |
| 6 | wrap/read | head, recipient ID |
| 7 | record/read | book ID |
| 8 | record/cas | predecessor revision or null, exact envelope |
| 9 | cutover/begin | cutover intent, signature |
| 10 | cutover/stage | intent digest, exact replacement envelope |
| 11 | cutover/commit | intent digest, exact signed successor, list<wrap> |
| 12 | mutation/status | original operation, original request digest |
| 13 | recovery/anchor | 16-byte backup anchor digest |
| 14 | management/export | empty array |
| 15 | management/retire | grant ID |
| 16 | management/delete | empty array |
| 17 | roster/list | empty array |
| 18 | management/rotate | retired grant ID, replacement management authorization bytes |
| 19 | setup/first | setup invite b32, proposed grant ID b16, genesis |
| 20 | setup/join | setup invite b32, proposed grant ID b16, device descriptor |
| 21 | pairing/pending | empty array |
| 22 | pairing/cancel | attempt ID b16 |
| 23 | setup/reconcile | empty array |
| 24 | cutover/abort | intent digest b32, fence ID b32, authority signature b64 |
| 25 | setup/public-first | public first-reader enrollment payload and signature |
| 26 | pairing/open | empty array |
| 27 | pairing/redeem | code uint, device descriptor |
| 28 | cutover/begin_merkle | cutover intent, signature |
| 29 | cutover/read_batch | intent digest, fence ID, start index, count |
| 30 | cutover/stage_batch | intent digest, fence ID, list<envelope> |
| 31 | manifest/page | rotation head, start index, count |
| 32 | manifest/proof | rotation head, book ID |

The single-collection setup command issues one file at a time, valid for 10 minutes, with an origin, a leaf SPKI pin and an invite. `newt-hub add-a-newt` takes the same options as the listener and writes `newt-sync.txt` in the current directory. Deliver the first file directly to the intended reader. Its bearer can claim the empty collection once. Join files only admit a proposed device to a bounded relay. `add-a-newt` does not issue another file while a pairing is in progress.

The two setup-file routes take the bare arrays above, only over authenticated HTTPS using an independently supplied pin or the official CA profile. The reader chooses a fresh grant ID and saves its identity before bootstrap redemption. Both routes reply with the collection hash as b32. If a response is lost, a signed setup reconciliation with the saved grant and service key returns that same hash. This proof uses null for the collection. It leaves the invite consumed. SQLite consumes the invite in the same transaction that installs the first collection and grant or reserves the join relay and temporary grant. The joiner's grant ID doubles as the attempt ID. The main Newt uses the signed pending route to read that ID or null. Either participant can cancel its attempt with a signed request. Only the main Newt may write the existing reader's steps. For collections enrolled through this command, the exact signed addition and verified wrap commit with the join grant's promotion, after step 11 binds the exact enrollment. If a setup join expires, is cancelled or is replaced after the main Newt signs the addition, retrying that exact commit for that joined device descriptor still stores the signed successor without activating the join grant, keeping each roster version single-use while still refusing adds for devices that never paired. The joiner then uses its grant to recover the signed result, verify the chain and open its wrap. It can recover that committed result after the relay expires.

Pairing relay steps 1–11 are hello A, hello B, start, commitment, share A, share B, confirmation A, confirmation B, possession A, possession B and enrollment approval evidence. Hello and start carry their tagged arrays. Commitment, shares and confirmations carry the corresponding b32. Each possession message is [signing proof, service proof]. The nonauthority peer relays [enroll approval, peer signature] for the exact proposed core. The enroll approval contains the complete enrollment attestation. The authority verifies the attestation before committing that core. The enrolled peer writes odd steps and opens the attempt with step 1; the joiner writes even steps. Each step is written once and in order, an identical rewrite is accepted, and reading an unwritten step returns null. A writer polls the previous step until it is present before writing its own, so the joiner reads step 7 before writing step 8 and step 9 before step 10. A cutover fence refuses relay reads and writes and pairing grants. A pairing grant expires with the relay it was issued for, even if a later relay reuses the attempt ID.

A roster or cutover commit carries list<wrap> after the signed successor: exactly one wrap for each commitment that successor issues, meaning each commitment whose issuing roster_version is the successor's, in recipient order and with no other wraps. An add carries only the joiner's wrap, a transfer the wraps of both role-changed members, a recovery provision the recovery wrap, and a rotation a fresh wrap for every successor recipient. The Hub verifies each wrap against that successor as SPEC-WRAP-1 requires and refuses a missing, extra, duplicate, reordered or unknown recipient's wrap. It stores the wraps by issuing head and recipient in the transaction that installs the head, and stores nothing for a commit it refuses. An exact retry resends the identical request; a stored successor with any other wraps is refused. Wrap read names a head in the stored chain and the grant's own device, which must be listed at the current head. It returns the wrap that head commits to that device, from the head that issued it, or null when the head commits none or when a later commit replaced that wrap and the Hub has released it. A joiner activates with its enrollment wrap, which must open, and, after any later commit, also with its wrap at the head, which supplies its keys. That wrap MUST carry the enrollment wrap's ID key, and the head MUST list the joiner's ID and public keys, in any role, since a transfer may change it. When the head keeps the enrolled state's key epoch, the head wrap MUST also carry the enrollment wrap's content key.

Pre-authorization anchor lookup returns provisional anchor data only. Retrieval returns the requested scoped canonical object: a chain `[genesis or null, list<signed successor>]` for a 1-element `roster/read` `[after-head or null]`, or a bounded page `[genesis or null, list<signed successor>, has_more]` (`has_more` in `{0, 1}`) for a 2-element `roster/read` `[after-head or null, limit]` (`1 <= limit <= 64`; `0` or `> 64` is rejected with HTTP 400), with genesis and the ordered prefix for a null after-head, or null genesis and the ordered suffix after a known head (allowing memory-constrained readers with a 24 KiB reply budget to walk multi-successor Suite 2 chains one successor at a time via `limit = 1`), wrap, record envelope, signed drop proof [signed successor, book ID], null for absence, bounded relay message, or backup anchor. Roster list returns the verified-head roster object scoped to the same collection. Management export returns [list<signed successor>, list<record envelope>, list<wrap>], bounded by the export limit. A suppression checkpoint is [sequence, SHA-256(canonical ledger tail entry)] with a null hash at the empty ledger. Denial kinds are 1 collection deletion, 2 device, 3 recovery and 4 management retirement. A collection deletion has a null target ID.

Cutover begin returns [receipt, exact frozen inventory, fence ID b32]. The
fence ID is the challenge of the request that first opened that fence and stays
the same across begin retries. For a fence migrated from an older Hub database,
it is the intent digest. Older Hubs return just [receipt, inventory] and lack
abort support. Abort requires the current authority's service proof and its
roster signing key's signature over SHA-256(canonical CBOR [49, 1, intent
digest, fence ID]). Both digests must match the active fence. A committed abort receipt
identifies the fence ID. An exact retry in the receipt window can report that
commit and leaves any later fence in place. After receipt expiry or eviction,
a retry against an absent or different fence is refused.

### Merkle cutover

A rotating SignedBody may carry `ManifestRoot = [50, 1, row_count, root b32]`
in its last field. The count is a canonical CBOR uint in the u32 range. At
4,096 rows the form is 41 B and the v1 SignedBody is at most 2,290 B with eight
Newts and recovery. Counts of 65,536 and above add two bytes. The legacy
tag-24 form remains valid. Readers need tag-50 support before adoption of a
Merkle rotation in their collection.

Hash canonical InventoryRow or ManifestRow bytes as
`SHA-256(0x00 || row)` and internal nodes as
`SHA-256(0x01 || left || right)`. Split non-leaves at the largest power of two
strictly below their size, per RFC 6962. The empty root is 32 zero bytes.
Rows are strictly ordered by unique book ID. A range proof lists hashes of
the maximal disjoint subtrees outside the claimed range in left-to-right
order. An inclusion proof is the range proof for one row. An absence proof
validates both neighbors at consecutive indices, a single authenticated
endpoint that bounds the query, or the empty root.

- Begin returns `[receipt, fence ID, source count, inventory root]`. The
  initial transaction freezes the live records and retires the target.
  Retrying the same begin returns the same fence and inventory root.
- Read batch returns `[list<[envelope, prior witness or null]>, inventory range proof]`.
  A prior Merkle migration witness is `[ManifestRow, index, list<b32>]`.
  An inline prior migration uses its signed tag-24 manifest. Verify the
  inventory from the envelope's book, revision and full digest. Authenticate
  migration witnesses against the adopted rotation for that envelope.
- Stage batch accepts 1–16 envelopes in strictly increasing book order.
  The whole batch validates before any staging write. The receipt names
  `SHA-256(concat(envelope digests))` in request order. Both batch operations
  are bound to the active fence. Abort discards staging and retains retirement.
- Commit checks count and root against all frozen sources and staged
  replacements. Prior signed replacements must remain covered, including
  ones the main Newt has yet to read. Commit saves manifest rows atomically
  with the roster, wraps and new live records. This path publishes replacement
  rows only. Abort remains available before signing if a source cannot be opened.
- Page returns `[list<ManifestRow>, range proof]` for 1–128 rows of a
  published Merkle manifest. A proof reply is `[1, witness]` or
  `[0, left witness or null, right witness or null]`. Use the signed root
  of the named head to verify replies and require exactly the requested range.

With a full 4,096-row inventory and prior manifest, one maximal v1 migration
tuple costs `1 + 750 + 1 + 93 + 3 + 1 + 12 × 34 = 1,257 B`. This covers its
array, envelope, witness array, row, index, sibling-array header and hashes.
For 16 tuples, the aligned reply is `3 + 16 × 1,257 + 8 × 34 = 20,387 B`.
An unaligned 16-row range has at most 19 siblings and costs at most 20,761 B,
leaving 3,815 B of the 24,576-byte reply buffer. The 16-envelope signed stage
request is `118 + 1 + 34 + 34 + 1 + 16 × 750 = 12,188 B` of the 65,536-byte
POST limit. Full-width u64 counters add 336 B to either full batch. At larger
policies, readers can reduce the read count based on the inventory and prior
manifest depths without changing the wire format.

A full run uses 256 reads, 256 stages, begin and commit, plus up to 32 prior
manifest pages. That is 514 challenges on the first rotation or 546 on a
later one, and 1,028 or 1,092 HTTP requests respectively. A fresh grant budget
is 1,024 challenges and a keep-alive connection serves 2,048 requests,
leaving 478 challenges and 956 requests for retries on the later run. Higher
record policies can use replenished challenge tokens and more connections.

Mutations and status respond with the receipt array. Outcome is 1 committed, 2 conflict, 3 pending or 4 refused. Committed identity is the exact committed envelope/head digest or a lifecycle checkpoint hash as appropriate. The receipt grant identifies the original scoped grant. Status preserves the original request and operation context and is independently authorized on every lookup. Status for an unknown or expired request reports pending. Status is a read, so a write fence does not block it. Receipts are transport-authenticated observations and carry no membership or migration authority. Use uniform refusal on forbidden or unknown cross-scope requests.

## File-free first-reader enrollment (default off)

`POST /v1/setup/public-first` is operation 25. It accepts canonical CBOR
`[[grant, genesis], signature]`, where grant is a fresh nonzero 16-byte ID,
genesis is the existing Genesis form, and signature is low-s P-256 `r || s`
(64 bytes) made by the initial authority's **service** key. The signature
prehash is SHA-256 of the existing ServiceProof form with the configured
HTTPS origin, grant, collection `SHA-256(genesis)`, operation 25, an all-zero
32-byte challenge and request digest `SHA-256(CBOR([grant, genesis]))`.
`client::public_setup_payload`, `client::service_proof` and
`client::public_setup_request` supply the shared encoding. Version and suite
remain 1. This is an opt-in server extension.

The zero challenge is exclusive to this enrollment proof: there is no grant
on which to issue a nonce yet. It authorizes only the immutable initial
collection and grant. It is not accepted as a normal service challenge.
There is no operator invite, account, trust discovery, or authority to join
an existing collection. Genesis validation and the possession signature are
required before any write. A new grant for an existing genesis or an existing
grant for different enrollment data is refused. Exact retries return the same
collection without another slot, but retired devices and fenced collections
remain refused. The endpoint cannot add members, retrieve content keys or
provide a second-reader rendezvous. Existing setup-file endpoints and their
invite and pairing rules are unchanged; `add-a-newt` still serves only a
single-collection database and refuses multi-collection databases.

The response is the existing CBOR collection byte string. Ordinary invalid
input is 400, invalid possession or identity collision is 403. Capacity is
503 with CBOR `[1]`; disabled or operator-paused enrollment is 503 with CBOR
`[2]`. Other transient/storage failures retain the existing generic 503.
All requests require authenticated HTTPS and `application/cbor`, within the
existing 64 KiB body, queue, connection and timeout limits. Public enrollment
has no per-reader challenge budget before grant issuance; capacity bounds
retained collections, not request CPU. A Hub reachable from the internet
needs edge rate limiting in front of this endpoint before enabling it.

Client integration MUST first durably save and read back the reader's keys,
content keys, genesis, grant, origin/trust descriptor and exact request bytes.
Keep Hub Off until confirmed. Retry only the saved request, with bounded
backoff (the existing 1/2/4-second schedule); do not mint new grants or keys
after an ambiguous reply. The saved grant and service key support the existing
challenge + signed `setup/reconcile` flow even when enrollment is subsequently
closed or full. Reconcile uses null collection in its proof as before. Compare
the returned collection against SHA-256 of the saved genesis; adopt only a
verified matching roster and durably commit activation. Exhausted retries or
an ambiguous response mean **unconfirmed**, not unsaved. A refused reconcile
does not prove that enrollment never committed. Enrollment never modifies
local reading positions. Firmware integration and trust-profile provisioning
are separate work.


## File-free second-reader pairing

The Main Newt uses the existing signed request envelope
`[grant b16, challenge b32, [], signature b64]` on
`POST /v1/pairing/open` (26). Its grant must belong to the collection's current
authority. The reply is `[attempt b16, code uint, expires_at uint]`. Display
the integer as six digits with leading zeroes. Expiry is Unix seconds, 600
seconds from open. The Hub reserves the relay for the collection, replaces
any previous code-based attempt and revokes its temporary grant. A live
setup-file relay must finish, be cancelled or expire first.

The Joining Newt sends the unsigned canonical CBOR array
`[code uint, device descriptor]` to `POST /v1/pairing/redeem` (27), over the
existing independently trusted HTTPS endpoint with `application/cbor`.
The code is a number in 0 through 999999. The descriptor uses the existing
ordinary-device form. The reply is `[collection b32, attempt b16, grant b16]`.
SQLite consumes the code and issues the grant together. A successful attempt
has one redemption. When the reply is lost, open a fresh code. Attempt IDs
and grant IDs are distinct. The grant proves possession of the descriptor's
service key using the existing challenge and signed requests, and expires
at the original deadline. Before promotion it can access only its exact
relay, cancel it and use signed setup reconciliation.

The Main Newt writes step 1 to the reserved relay. Step 2 must name the exact
descriptor from redemption. All 11 steps, commit-then-reveal, the 39-bit
comparison and both confirmation proofs use the existing pairing protocol.
The six digits route requests. The physical comparison and signed roster
authorize the addition. The same transaction commits the signed successor
and promotes the Joining Newt's grant so it can Sync. As with setup files,
a previously staged signed successor can still land after expiry or
cancellation without activating the temporary grant.

Either participant can use the existing signed `POST /v1/pairing/cancel`
(22) with `[attempt b16]`. Success returns CBOR null and invalidates the
code, relay and temporary grant in one transaction. Starting cutover also
closes the attempt, even if the cutover is later aborted. Unknown, expired, spent
and cancelled codes all receive an empty 403. Malformed payloads receive
400, wrong media type receives 415, and operational or storage failures
retain the existing 503. Redeem returns an empty 429 when the attempt budget
is exhausted, irrespective of the submitted code. The budget permits bursts
of 3 per client IP (IPv6 /64) and 8 globally, with one attempt restored every
15 and 5 seconds respectively. A single serving process owns both budgets.
Use the verified proxy's client address when available, otherwise the TCP
peer. Open, redeem and setup join honor the Hub's independent
[pairing pause](HUB-OPERATIONS.md#operator-controls).

SQLite v8 combines the rendezvous table with Merkle inventory and manifest
storage. Startup migrates production v6 and pairing-only v7 in one transaction,
preserving collections, grants, records and setup state. The offline
`newt-hub downgrade-v6 DATABASE` command checks the schema and integrity before
removing the new storage in one transaction. Active file-free pairing, a pending
or committed Merkle cutover, a pending non-removal or Suite 2 inline cutover
(such as a pending `kind = 8` upgrade), a collection above the v6 inline
cutover limit, or any Suite `≥ 2` or agile record (Suite 2 genesis, successor
including a `kind = 8` upgrade, wrap, agile or Suite 2 relay message—including
`≤ 2,048 B` Suite 2 `PairingHello` or agile 17-element `PairStart`/`Evidence`
as well as messages over 2,048 B—or Suite 2 join descriptor) blocks downgrade
fail-closed without modifying the database. Expired codes are
discarded. Unpromoted grants retain their original attempt scope and expiry.
See the [offline rollback procedure](../deploy/ROLLBACK.md).
