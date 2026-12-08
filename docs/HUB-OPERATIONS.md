# Founder-stage operations

Use the dedicated Railway project and environment. Substitution examples use
`hub.example.com`. The Lead may pause enrollment, suspend sync, and use
verified rollback and synthetic restore procedures. Use the
[GitHub release and rollback procedure](FOUNDER-DEPLOY.md#promotion-and-source-cutover)
for deployment changes. The founder retains security-incident reopening,
stage promotions, physical acceptance, reader-facing copy and custody of
offline keys.

## Pause or suspend

In the linked project use the following local commands via Railway SSH.

```sh
railway ssh --service hub-server -- newt-hub control status /data/control
railway ssh --service hub-server -- newt-hub control pause-enrollment /data/control
railway ssh --service hub-server -- newt-hub control suspend-sync /data/control
```

`pause-enrollment` blocks private invite issuance and both setup redemptions
while leaving existing sync and signed reconciliation available. From closed,
it stays closed. `suspend-sync` blocks all service operations. Both wait for
an operation already inside the worker's fence to finish. The mode lives
outside the database and survives deploys and replacement of the DB.
Missing, unreadable or invalid mode keeps the managed service closed.

Verify `status` after changes and confirm a probe sees the expected behavior.
A fenced, well-formed POST gets 503 and a `fenced` event. If the command or the
expected fence cannot be verified, keep the service offline using Railway
deployment controls. `resume-sync` allows existing sync with setup still
paused. `open` also allows private setup. After a security incident the
founder authorizes either reopening command. `mark-restored-closed` drains
active work, writes `closed`, and persists `/data/control/restored-closed` so
`resume-sync` and `open` fail with permission denied and `Mode::read` stays
`closed` even if `mode` is overwritten.

## Enrollment and record capacity

The launcher keeps file-free first-reader enrollment disabled unless
`HUB_ENROLLMENT_CAPACITY` is set. The capacity counts retained collections.
Pausing enrollment also blocks opening and redeeming file-free pairing codes.
An authority can still cancel its pending pairing while enrollment is paused.

`HUB_MAX_RECORDS` defaults to 4,096 live records per collection. Lowering it
limits new records. Existing records stay readable, updatable and eligible for
Merkle cutover.

## Challenge admission

The SQLite worker gives each grant a burst of 1,024 challenges and refills at
four challenges per second. A full 4,096-record Merkle removal uses up to 546
challenges, including the previous manifest. A depleted bucket returns HTTP 503 with a `grant_rate_limited`
event and preserves the outstanding nonce. An invalid signature against a live
challenge also spends a token if available, without writing to the database.
Buckets start full after restart.

Challenge issuance checks the grant and refuses retired devices and expired
pairing grants. Signed requests still require a fresh proof and full access
checks against current retirement, roster, fence and pairing state.

## Retire a stolen device

When a device or its grant is lost or stolen, retire its grant without taking
the whole Hub offline or starting a cutover fence. List active device grants
first to confirm the 64-hex collection ID and 32-hex device ID, then run
`control retire` over Railway SSH:

```sh
railway ssh --service hub-server -- \
  sqlite3 -batch -bail -readonly /data/live/hub.sqlite \
  'SELECT lower(hex(collection)), lower(hex(scope)) FROM grants WHERE expires IS NULL;'
railway ssh --service hub-server -- \
  newt-hub control retire <collection-hex> <device-hex> \
  /data/live/hub.sqlite /data/control
```

The command acquires the exclusive control-directory lock (waiting for any
in-flight worker operation to finish and fencing concurrent requests while it
commits), requires the database to be at the current schema version (never
creating or migrating it), checks that the collection and device exist in the
database and that the device is not the collection's main (authority) device,
and records the device in `retired_devices`. It leaves the control mode
unchanged, refuses unknown collections, unknown devices, non-current schema
versions or the collection authority with no logical change to the database (no
migration, schema change or row change; SQLite WAL checkpointing or sidecar
files may still occur), and is idempotent if run again for the same
non-authority device.

Once it prints `retired`, the Hub refuses that device's grant (HTTP 403) on
both `/v1/challenge` and signed calls (including any challenge issued before
retirement), and refuses re-enrollment under the same device ID. Other devices
in the collection keep syncing and can still add devices or hand over
authority. The operator command leaves the collection unfenced and keeps its
current content key.

If a protocol cutover is already fenced, the main Newt can sign
`cutover/abort` before it signs the successor. Abort clears staging and
resumes sync with the current key while keeping the target device retired.
After the main Newt signs the successor, it must reconcile that exact commit.

**Stolen main (authority) device or full collection retirement (shared infrastructure):**
`control retire` refuses to retire a single collection authority (`refusing to
retire the collection authority`), because removing the authority requires
retiring the whole collection. On shared multi-collection infrastructure, use
`control retire-collection` so the compromised collection is cut off
immediately without interrupting unrelated readers on the same Hub:

```sh
railway ssh --service hub-server -- \
  newt-hub control retire-collection <collection-hex> \
  /data/live/hub.sqlite /data/control
```

The command acquires the exclusive control-directory lock (draining in-flight
worker operations while leaving the control mode unchanged), requires the
current schema version (never creating or migrating the database), retires the
authority and every member device of `<collection-hex>`, fences the collection,
and clears any active cutover, invite, rendezvous, pending join or relay for
that collection. Once it prints `retired`, every route for that collection
(challenges, sync reads/writes, roster operations, cutover, pairing and setup
replays) returns HTTP 403, while unrelated collections continue syncing
uninterrupted. The command is idempotent if repeated and leaves unknown
collections unchanged.

To recover after per-collection retirement, the affected reader Forgets the
old collection on each remaining honest Newt and enrolls a fresh collection
(new genesis keypair and collection ID); the retired collection remains
tombstoned so its old grants and ID cannot be resurrected.

**Emergency instance-wide shutdown / single-collection dataset reset:** Only
when a single-collection private deployment must be wiped or an incident
affects the entire instance:

1. Run `newt-hub control suspend-sync /data/control` and verify `status` is
   `closed` so all devices are cut off immediately.
2. Enter offline maintenance (`/data/control/offline`, `sync -f /data/control`,
   redeploy, wait for the previous deployment to show `REMOVED`, confirm
   `/run/hub/offline` and `closed`).
3. Preserve `/data/live/hub.sqlite` outside the served path via SQLite
   `.backup` as evidence, then remove `/data/live/hub.sqlite` and any `-wal` or
   `-shm` sidecars so the server starts with a fresh, empty database.
4. Remove `/data/control/offline`, sync `/data/control`, redeploy, and verify
   `closed` mode and an empty database (`0` collections).
5. With founder authorization, run `newt-hub control open /data/control`,
   Forget the old collection on each remaining honest reader, re-enroll them
   with fresh `add-a-newt` setup files starting with the new main Newt, and
   then run `newt-hub control pause-enrollment /data/control`.

## Probe, logs and spending

```sh
cargo run --locked -p newt-hub-server --example synthetic-probe -- \
  tls https://hub.example.com /path/to/approved-edge-ca.pem
cargo run --locked -p newt-hub-server --example synthetic-probe -- \
  sync https://hub.example.com /path/to/approved-edge-ca.pem
```

Use a separately verified CA PEM for the endpoint under test. The probe
requires TLS 1.2 with hostname verification and only that CA set, with no
redirects. For the Cloudflare edge, use the self-signed roots that anchor
the served chains (in December 2026, GTS Root R1 and R4) from a trusted
root store and compare their public keys with a second store. Update the
set when Cloudflare changes the issuing CA. The TLS mode expects the origin's 400 on an empty challenge. The
sync mode writes one encrypted synthetic position and verifies its signed
read-back using only the deterministic one-reader `dev-seed` collection. Use it on the disposable synthetic dataset
before founder use, or on an isolated authorized staging run. The single
private-enrollment store cannot host both populations. In the live founder
dataset, use the TLS probe and aggregate sync outcomes. When the switch is
closed, confirm the 503 and the application `fenced` event separately.

Run the probe after a deployment, TLS change or recovery and during the
Lead's routine checks. Hand off exceptions to the backup operator in the
existing private channel. Confirm each UTC day has a `backup_ok` (recording the `object` key and
ciphertext `sha256`) and a matching object; page the Lead for a missing copy, a
`backup_exists` without an earlier `backup_ok`, or a failure. Check both services'
CPU, RAM and egress and the SQLite volume's disk usage
(`railway metrics --all --since 1d`; add `--raw` for the series). Measure
volume use with `df` over Railway SSH, since the volume metric lags. Review workspace
month-to-date and projected compute against the $5 credit and $10 hard cap,
including the connector's share. Check disk at 50% and 75% and investigate
persistent CPU/RAM spikes, more 503s or rising egress. Route built-in alerts
where available and use the existing Lead check for metrics without a Hobby
alert. Review R2 account storage and Class A usage alongside N2; investigate
at 5 GB or 500,000 Class A operations. Avoid capacity decisions from the
synthetic run alone.

The app emits timestamp, a server-generated request ID, route class, HTTP
status, duration, byte counts, coarse failure class, and record outcome. Raw
client IP addresses are omitted from application logs across all routes. Byte
counts are null when unavailable. Record outcomes come from the authorized
operation, including `found`, `absent`, `conflict`, `committed` and
`receipt_replayed`. A failed transaction never emits `committed`. Queue
saturation reports `overloaded`. Rate-limit blocks at Cloudflare never enter
the app.

The optional `HUB_LOG_DEVICE_KEY` is a dedicated, deployment-specific
32-byte random key encoded as 64 hexadecimal characters. Generate it with
`openssl rand -hex 32` and store it as a secret in the deployment environment.
Do not reuse a protocol, device, recovery, or backup key. When present, the
app logs a UTC-day-scoped pseudonym after device proof and access validation.
The raw routing ID, reading record and secret are never emitted. Without the
key the app omits device attribution. Keep the same key across ordinary
replica restarts, and use different keys for synthetic and live environments.

Use the official service's existing restricted Railway logs, with seven days
of routine retention. Limit access to authorized operators for support and
security. Separate logs from SQLite backups and reading insights. Any
justified security-case export has restricted access, an owner and an expiry.
Self-hosters choose their own stdout sink, access and retention.

The app trusts the configured forwarding header only when the socket peer
matches a DNS address of the connector in the isolated Railway environment, and
uses it solely for in-memory admission and rate limiting (never serialized to
application logs). A fresh lookup covers connector redeploys. Exercise
protected-field canaries and confirm this peer match before a managed rollout.

## Rollback

Suspend sync and verify it stopped. Save the current deployment ID and
capture a verified database-only copy if the storage is readable. Select
the previous known-good, control-aware deployment in Railway and roll back
the app image with the current compatible configuration. Preserve the
volume and the current database. If the earlier image cannot read the schema
or honor the fence, keep service offline. For SQLite v8 to v6, use the
[offline rollback procedure](../deploy/ROLLBACK.md). For other incompatible
schemas, prepare a forward correction. Verify the mode, HTTPS and DB startup.
Test with synthetic data, then restore only the authorized service mode.
Escalate if any recovery evidence is uncertain.

## Backup and offline restore

The server container checks every 15 minutes for the current UTC day's
snapshot once the database contains an enrollment. It uses SQLite's online backup API via `.backup`, confirms
`quick_check`, encrypts to the offline age recipient, and creates the object only when
that key is absent, logging `backup_ok` with the uploaded `object` key and
ciphertext `sha256`. A retry after loss of the local completion stamp preserves
the day's existing copy and logs `backup_exists` with the `object` key (never a
new digest). It uploads one independent object
per UTC day per dataset under `backups/<dataset>/YYYY-MM-DD.sqlite.age`.
The 64 MiB limit per object bounds the two daily streams to about 4 GiB
over 30 days. Watch growth well before the per-object limit. The Railway
volume, operator mode, TLS keys and any future suppression ledger are outside
the backup boundary. Keep Railway volume snapshots disabled. A volume restore
would roll back the maintenance mode together with the database.

On a trusted restoration workstation, use scoped read-only S3 credentials
in the environment for the download
and the founder's independently held decryption identity. The script
sends the `x-amz-content-sha256` header that R2 requires, so the drill
also works with bookworm's curl 7.88.1 in the Hub image. The restored
database goes in a restricted directory. Use the key corresponding to the
snapshot, including after rotation.

```sh
umask 077
export HUB_ORIGIN=https://hub.example.com
deploy/backup.sh drill backups/synthetic/YYYY-MM-DD.sqlite.age \
  /path/to/age-identity /private/drill/new-hub.sqlite \
  <expected-sha256>
```

Because age encrypts to a public recipient without authenticating the sender,
pass the exact ciphertext `sha256` from the `backup_ok` log event for the
expected deployment and backup run. Note that `backup_exists` (HTTP 412 under
`If-None-Match: *`) confirms that the current UTC day's object was already
present and preserved, not that a fresh snapshot was uploaded; verify fresh
backup generation either on a new UTC day (observing a new `backup_ok` event
with `object` and `sha256`) or against a clean disposable synthetic prefix
without relaxing `If-None-Match: *`. The drill refuses any downloaded object
whose SHA-256 differs from `<expected-sha256>` before decrypting, then
verifies age decryption, SQLite integrity, Hub application ID and origin
binding before publishing a new output file. For `backups/live/*`, the drill
also writes a sibling `<output>.restored-closed` (`0600`) marker alongside the
decrypted file. A digest mismatch, wrong key, wrong origin, corrupt input or
existing destination fails. Measure elapsed time and check the snapshot date.
Keep controlled temporary artifacts only for the drill. Keep the decryption
identity off Railway.

Use the following offline procedure to install an already verified synthetic
copy. For a live incident, the Lead can use step 1 to keep the original
service offline and the drill above to prepare a copy for the founder.

1. Suspend sync. On Railway SSH create `/data/control/offline` and run
   `sync -f /data/control`. Redeploy the same known-good image. It starts
   only the maintenance shell container. Wait until the previous deployment
   shows `REMOVED`, because Railway SSH can still reach the old instance
   during rollout. SSH into the new deployment
   instance and verify `test -f /run/hub/offline` and a `closed` mode.
   Preserve the existing files and WAL as evidence outside the served
   path. Check available volume space before making copies.
2. Get the private deployment **instance** ID from Railway and transfer the
   candidate using `scp <candidate> <instance-id>@ssh.railway.com:/data/control/verified.sqlite`
   with the registered SSH key. Verify the candidate's SHA-256 from both
   ends. Railway SSH also forwards stdin, so a small candidate can be sent
   without the instance ID:
   `base64 -w0 <candidate> | railway ssh --service hub-server -- sh -c 'umask 077; base64 -d > /data/control/verified.sqlite && sha256sum /data/control/verified.sqlite'`. Run as the Hub operator on Railway. The path to restore is
   `/data/synthetic/hub.sqlite`. Check that `HUB_DATASET` is `synthetic`
   before continuing.
3. Save a pre-restore copy if readable. With the app offline, run these
   commands for the synthetic dataset. The SQLite backup API handles the
   WAL.

   ```sh
   test "${HUB_DATASET:-}" = synthetic &&
     test -f /run/hub/offline &&
     test "$(newt-hub control status /data/control)" = closed &&
     sqlite3 -batch -bail /data/synthetic/hub.sqlite \
       'PRAGMA synchronous=FULL;' '.restore /data/control/verified.sqlite' \
       'PRAGMA integrity_check;'
   ```

   Require `ok`. Remove the transferred candidate after verification. For a
   fresh synthetic seed, use the same procedure with a new local
   `dev-seed --readers 1` DB bound to the target HTTPS origin.
4. In a synthetic drill, remove `/data/control/offline`, sync the directory
   and redeploy. Verify closed mode on boot, run `resume-sync`, then run the
   signed probe and verify the expected synthetic position. Suspend if either
   check fails.
5. Keep restored live data closed. Before placing any restored live snapshot
   under `/data`, run `newt-hub control mark-restored-closed /data/control`
   (which persists `/data/control/restored-closed` alongside `closed` mode).
   While `/data/control/restored-closed` is present, `deploy/start-hub.sh`
   keeps a `HUB_DATASET=live` container in offline maintenance, `newt-hub`
   refuses `resume-sync` and `open`, and the control fence stays `closed` even
   if `mode` is overwritten. Live reopening requires the independently
   retained suppression evidence in [SPEC-REF-1](PROTOCOL.md#spec-ref-1--storage-and-supervised-restore),
   which this deployment profile does not provide. The founder decides the
   next step, such as a fresh live dataset and re-enrollment.

[Railway SSH and file transfers](https://docs.railway.com/cli/ssh) ·
[Railway logging](https://docs.railway.com/observability/logs) ·
[Cloudflare R2 limits](https://developers.cloudflare.com/r2/platform/limits/)
