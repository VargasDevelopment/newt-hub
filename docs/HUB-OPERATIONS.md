# Hub operations

This guide is for anyone running their own Hub. It covers the origin and TLS,
storage, operator controls, enrollment, backups and restore, updates and
rollback, and health checks. Examples use the [Compose setup](../README.md#run-with-docker-compose)
and `hub.example.com`. Run the `docker compose` commands from the repository
root, with the same `.env` you started the Hub with.

The image can run in two ways:

- **Direct listener.** Compose starts `newt-hub` itself, which serves HTTPS
  with your certificate. This is the setup the README describes.
- **Default entrypoint.** Without Compose's entrypoint override, the image runs
  `deploy/start-hub.sh`, which runs the Hub behind a separate Cloudflare
  Tunnel connector (`deploy/tunnel/`) and uploads daily encrypted backups to a
  Cloudflare R2 bucket. See [Default entrypoint](#default-entrypoint).

The default `compose.yaml` passes the server only its origin, TLS files and
database, plus `HUB_LOG_DEVICE_KEY`. Operator controls, a record limit and
file-free enrollment need the [Compose override](#compose-override) below.

## Origin and TLS

`HUB_ORIGIN` is the HTTPS origin that readers dial. Setup files, signatures
and challenges are bound to it, and the first start binds the database to
it. Later starts refuse a database for another origin, and any file that is
not a Hub database, without changing it. Keep the origin for the life of the
database; changing it means a new database and new enrollments.

Serve the full chain, leaf first. A setup file pins the public key of the
Hub's leaf certificate, so renew the certificate with the same key pair.
A reader that was set up with the old key refuses a new one.

The server's TLS listener uses `rustls` with `aws-lc-rs`, supporting hybrid
post-quantum `X25519MLKEM768` key exchange for PQ-capable TLS 1.3 clients
(with `X25519MLKEM768` prioritized in its provider) while remaining
compatible with classical TLS 1.3 and TLS 1.2 clients. This protects TLS 1.3
connections that negotiate `X25519MLKEM768` against passive harvest-now,
decrypt-later collection on that hop; at the application layer, the Hub admits
both classical Suite 1 (`X25519` + `AES-128-GCM`) collections for existing
firmware and hybrid post-quantum Suite 2 (`X-Wing 0x647a` + `AES-256-GCM`)
collections (including atomic `kind = 8` Suite 1 → Suite 2 upgrades and
paginated `roster/read` catch-up). Classical TLS 1.2 connections and Suite 1
application-layer wraps remain classical.

## Storage

The Hub keeps everything in one SQLite database (WAL, `synchronous=FULL`)
on a durable volume. Compose keeps `/data/hub.sqlite` and its WAL in the
`hub-data` volume. Run one Hub per database. `docker compose down` keeps the
volume; its `--volumes` option deletes it.

## Compose override

Compose reads `compose.override.yaml` next to `compose.yaml` automatically.
Use it for every optional server setting, so updates to `compose.yaml` stay
clean. This one enables [operator controls](#operator-controls), sets the
record limit and turns on [file-free enrollment](#enrollment-and-capacity);
keep only the lines you need. Its `command` replaces the one in
`compose.yaml`, so it repeats the required flags.

```yaml
services:
  hub:
    environment:
      - HUB_ENROLLMENT_CAPACITY=10
    command:
      - --origin
      - ${HUB_ORIGIN:?set the public HTTPS origin}
      - --bind
      - "[::]:8443"
      - --cert
      - /tls/cert.pem
      - --key
      - /tls/key.pem
      - --db
      - /data/hub.sqlite
      - --control-dir
      - /data/control
      - --max-records
      - "4096"
```

Apply a change with `docker compose up -d`; `docker compose restart` doesn't
read it.

## Operator controls

Operator controls need a control directory: an existing directory on the
same volume that the server reads with `--control-dir`. It holds the Hub's
mode:

| Mode | Effect |
|---|---|
| `open` | Sync and new collection enrollment work. Existing collections can pair unless pairing is paused. |
| `sync-only` | Existing readers sync and reconcile. Existing collections can pair unless pairing is paused. New collection enrollment is paused. |
| `closed` | Service requests get HTTP 503 and log a `fenced` event. File-free enrollment gets its own paused answer (below). |

A missing, unreadable or invalid mode reads as `closed`, so a new control
directory starts closed. Commands wait for any operation already in progress
to finish, and the mode survives restarts and image updates.

To add a control directory to the Compose setup, create it and choose a mode
while the Hub still runs without it:

```sh
docker compose exec hub install -d -m 0700 /data/control
docker compose exec hub newt-hub control open /data/control
```

Then add `--control-dir /data/control` with the
[Compose override](#compose-override) and run `docker compose up -d`. The
retire, wipe and restore steps below need this. Change and check the mode
with:

```sh
docker compose exec hub newt-hub control status /data/control
docker compose exec hub newt-hub control pause-enrollment /data/control
docker compose exec hub newt-hub control suspend-sync /data/control
docker compose exec hub newt-hub control resume-sync /data/control
docker compose exec hub newt-hub control open /data/control
docker compose exec hub newt-hub control pause-pairing /data/control
docker compose exec hub newt-hub control resume-pairing /data/control
```

`pause-enrollment` moves `open` to `sync-only` and leaves `closed` closed.
`suspend-sync` moves to `closed`. `resume-sync` moves to `sync-only`, and
`open` to `open`. After a change, check `status` and confirm that a request
gets the expected answer.

`pause-pairing` blocks opening or redeeming a pairing code and joining with
an existing setup file. Readers that already redeemed a code or submitted a
setup file can still finish before the attempt expires. Attempts last up to
10 minutes. Either reader can cancel the attempt. `suspend-sync` blocks all
pairing traffic while the Hub is closed. Existing readers can sync and remove
devices while pairing alone is paused.

The pause persists across mode changes and restarts. `resume-pairing` clears
the pause. The Hub must still be in `open` or `sync-only` to pair, and restored
snapshots stay closed. `status` waits for exclusive maintenance commands,
then prints the mode on stdout and the independent latch state on stderr.

Older builds paused pairing in `sync-only`. After upgrading, an existing
`sync-only` Hub allows pairing unless this latch is set. To keep pairing
paused throughout an upgrade, suspend sync before replacing the old build.
On the new build run `pause-pairing` before `resume-sync`.

## Enrollment and capacity

`newt-hub add-a-newt` issues a setup file for a reader
([README](../README.md#run-with-docker-compose)). With a control directory,
add `--control-dir /data/control` to that command so it honors the mode; it
then needs `open`. In `sync-only`, a reader can use an unexpired join file
issued earlier. While pairing is paused, issuance in `open` still works.
The reader can join if pairing resumes before the file expires. The file is
a credential that expires after 10 minutes. Copy it straight to the reader's
card and delete every other copy. A new file replaces any earlier unused one,
and the command refuses while a pairing is in progress.

File-free enrollment is off by default. Set `HUB_ENROLLMENT_CAPACITY` in the
server's environment (with Compose, in the [override](#compose-override)) to
the number of collections the Hub may hold (`0` admits no new ones) and
recreate the container (`docker compose up -d`). Remove it to turn enrollment off again. The count includes retired
collections. While enrollment is off, full, paused or `closed`, the endpoint
answers HTTP 503 with CBOR `[1]` (full) or `[2]` (off or paused).
Before you enable file-free enrollment on an internet-facing Hub, put a
request rate limit in front of `/v1/`.

`--max-records` (default 4,096; with Compose, set it in the
[override](#compose-override)) caps the live records in each collection.
Lowering it only limits new records. Existing records stay readable and
updatable.

Each device grant has a budget of 1,024 challenges that refills at four per
second. A depleted grant gets HTTP 503 with a `grant_rate_limited` event, and
its outstanding challenge stays valid. Budgets start full after a restart.

## Retire a lost or stolen device

These steps need [operator controls](#operator-controls).

Retire one device's grant without taking the Hub offline. First list the
devices that are not yet retired, to find the 64-hex collection ID and 32-hex
device ID:

```sh
docker compose exec -T hub sqlite3 -batch -bail -readonly /data/hub.sqlite \
  'SELECT lower(hex(collection)), lower(hex(scope)) FROM grants g
   WHERE expires IS NULL AND NOT EXISTS (SELECT 1 FROM retired_devices r
   WHERE r.collection = g.collection AND r.device = g.scope);'
docker compose exec hub newt-hub control retire <collection-hex> <device-hex> \
  /data/hub.sqlite /data/control
```

`retire` takes the control directory's lock, so in-flight work finishes
first. It requires the current schema and never creates or migrates the
database. It refuses an unknown collection or device and the collection's
main Newt (its authority), and changes nothing when it refuses. Running it
again for the same device is safe. Once it prints `retired`, the Hub refuses
that device's grant with HTTP 403, including challenges issued earlier, and
refuses to enroll the same device ID again. The rest of the collection keeps
syncing with its current key. If a cutover is already fenced, the main Newt
can sign `cutover/abort` first; the device stays retired.

When the main Newt is lost, retire its whole collection:

```sh
docker compose exec hub newt-hub control retire-collection <collection-hex> \
  /data/hub.sqlite /data/control
```

This retires every device in the collection, fences it, and clears its
cutover, invites and pairing. Every route for that collection then returns
HTTP 403; other collections keep syncing. The collection stays retired, so
its grants and ID can't come back. Each remaining reader forgets it and
enrolls in a fresh collection.

To wipe a Hub that holds one collection, for example after an incident:

1. Run `suspend-sync` and check that `status` is `closed`.
2. Stop the Hub and keep a copy of the database as evidence:

   ```sh
   docker compose stop hub
   docker compose run --rm --no-deps --entrypoint sqlite3 hub -batch -bail \
     /data/hub.sqlite '.backup /data/evidence.sqlite'
   docker compose run --rm --no-deps --entrypoint rm hub -f \
     /data/hub.sqlite /data/hub.sqlite-wal /data/hub.sqlite-shm \
     /data/control/restored-closed
   ```

   The last path is the [restore](#restore) latch, if any, which belongs to
   the database you removed. Move `evidence.sqlite` off the volume when you
   are done with it.
3. Run `docker compose up -d`. The Hub starts closed with an empty database.
4. Run `open`, forget the old collection on each reader, enroll the main Newt
   first with a new setup file, then the others, and run `pause-enrollment`.

## Backups

Back up with SQLite's online backup, which includes the WAL, and encrypt the
copy with [age](https://age-encryption.org/). The container image ships pinned
`age` `v1.4.0`, which supports both post-quantum hybrid (`age1pq1...`,
`mlkem768x25519`) and classical X25519 (`age1...`) recipients.

For new deployments, generate a post-quantum hybrid `age` identity (`age1pq1...`)
on a trusted machine running `age >= v1.4.0` (`age-keygen -pq -o <identity>`,
the default in `v1.4.0`) and keep it, with an independent recovery copy, away
from the Hub. The Hub only needs the public recipient that `age-keygen -y`
prints. Offline machines that decrypt `age1pq1...` backups also need
`age >= v1.4.0`.

```sh
export HUB_BACKUP_RECIPIENT=age1pq1...
docker compose exec -T hub sqlite3 -batch -bail -readonly -cmd '.timeout 5000' \
  /data/hub.sqlite '.backup /tmp/backup.sqlite'
docker compose exec -T hub sqlite3 -batch -bail -readonly /tmp/backup.sqlite 'PRAGMA quick_check;'
docker compose exec -T hub age -r "$HUB_BACKUP_RECIPIENT" \
  -o /tmp/backup.sqlite.age /tmp/backup.sqlite
docker compose cp hub:/tmp/backup.sqlite.age "hub-$(date -u +%F).sqlite.age"
docker compose exec -T hub rm /tmp/backup.sqlite /tmp/backup.sqlite.age
sha256sum "hub-$(date -u +%F).sqlite.age"
```

`quick_check` must print `ok`. Store the copy and its SHA-256 off the host.
The backup holds the database only. TLS keys, the control directory and the
age identity stay outside it.

To rotate an existing deployment from a classical `age1...` recipient to a
post-quantum hybrid `age1pq1...` recipient without interrupting backups:

1. Upgrade offline restore workstations to `age >= v1.4.0` first and confirm
   they can decrypt an existing classical backup.
2. Generate the new `age1pq1...` identity offline and retain both the old
   classical identity and the new hybrid identity while older classical
   snapshots remain within your retention window.
3. Update `HUB_BACKUP_RECIPIENT` to the new `age1pq1...` public recipient and
   restart the Hub.
4. Confirm the next new daily snapshot uses a `-> mlkem768x25519` header stanza
   and passes a restore drill with the new identity.
5. Retire the old classical identity only after all previously created
   classical snapshots have expired or been explicitly deleted. Rotating the
   recipient protects future backups only; previously stored classical
   snapshots remain classically encrypted until they age out or are purged.

## Restore

A restore brings back the state at the snapshot. Writes since then are lost,
and the snapshot can revive what readers have since changed or removed, such
as retired devices. The Hub keeps restored data closed: reopening needs the
separately retained suppression evidence in
[SPEC-REF-1](PROTOCOL.md#spec-ref-1--storage-and-supervised-restore), which
this release doesn't keep. Reading positions stay on each reader, so the way
back to service is a fresh database (see the wipe steps above) and new
enrollments.

Restore to inspect a snapshot, keep evidence, or rehearse with synthetic
data. Never restore as a routine rollback. The steps below need
[operator controls](#operator-controls).

1. On a trusted machine with `age` and `sqlite3`, decrypt and check the copy.
   Compare the backup's SHA-256 with the one you stored first.

   ```sh
   umask 077
   age -d -i /path/to/age-identity -o restored.sqlite hub-YYYY-MM-DD.sqlite.age
   sqlite3 -batch -bail -readonly restored.sqlite 'PRAGMA integrity_check;'
   sqlite3 -batch -bail -readonly restored.sqlite 'PRAGMA application_id;'
   sqlite3 -batch -bail -readonly restored.sqlite 'SELECT origin FROM hub;'
   ```

   Expect `ok`, `1313363266` and your `HUB_ORIGIN`.
2. Latch the Hub closed, stop it, and keep the current database:

   ```sh
   docker compose exec hub newt-hub control mark-restored-closed /data/control
   docker compose stop hub
   docker compose run --rm --no-deps --entrypoint sqlite3 hub -batch -bail \
     /data/hub.sqlite '.backup /data/pre-restore.sqlite'
   ```

   `mark-restored-closed` sets `closed` and writes
   `/data/control/restored-closed`. While that file exists, `resume-sync` and
   `open` fail with permission denied, and the Hub stays closed even if the
   mode file is overwritten.
3. Copy the checked file in and restore it:

   ```sh
   docker compose run --rm --no-deps -T --entrypoint sh hub \
     -c 'umask 077; cat > /data/verified.sqlite' < restored.sqlite
   docker compose run --rm --no-deps --entrypoint sqlite3 hub -batch -bail \
     /data/hub.sqlite 'PRAGMA synchronous=FULL;' '.restore /data/verified.sqlite' \
     'PRAGMA integrity_check;'
   docker compose run --rm --no-deps --entrypoint rm hub /data/verified.sqlite
   docker compose up -d
   ```

   Require `ok`, then check that `status` prints `closed`.

## Updates and rollback

Before an update, take a [backup](#backups) and check it. Use the
[release guide](RELEASING.md#upgrade-and-rollback) for tagged images. If you
build from source, check out the reviewed commit and run
`docker compose up -d --build`. A newer build migrates the database forward
when it starts. `PRAGMA user_version` shows the schema version.

- **Same schema:** check out the previous known-good commit and run
  `docker compose up -d --build` on the same volume.
- **Schema v8 to v6:** follow the [offline rollback procedure](../deploy/ROLLBACK.md).
  Any Suite `≥ 2` or agile state (genesis, successors including `kind = 8`
  upgrades, wraps, agile or Suite 2 relay messages, Suite 2 join descriptors,
  or pending non-removal inline cutovers) blocks downgrade fail-closed so a v6
  binary can never read unsupported Suite 2 state.
- **Other schema changes:** fix forward. An older build refuses a newer
  schema without changing it.

After any update or rollback, check the mode, HTTPS and a signed sync.

## Health checks and logs

The `synthetic-probe` example checks a running Hub from outside with `curl`.
Pass a CA PEM that you verified separately for that endpoint. It requires
TLS 1.2 with hostname checks against that CA only, and follows no redirects.

```sh
cargo run --locked -p newt-hub-server --example synthetic-probe -- \
  tls https://hub.example.com:8443 /path/to/ca.pem
cargo run --locked -p newt-hub-server --example synthetic-probe -- \
  sync https://hub.example.com:8443 /path/to/ca.pem
```

`tls` expects the Hub's HTTP 400 for an empty challenge. `sync` writes one
encrypted synthetic position and verifies its signed read-back. It needs
the one-reader `dev-seed` collection, so use it only on a synthetic database.
On a Hub with real readers, use `tls`. When the Hub is closed, expect 503 and
a `fenced` event.

The server writes one JSON event per request to stdout: a timestamp, a
server-generated request ID, the route class, HTTP status, duration, byte
counts, a coarse failure class and the record outcome (`found`, `absent`,
`conflict`, `committed` or `receipt_replayed`). A failed transaction never
logs `committed`; a full queue logs `overloaded`. The app never logs client
IP addresses or request contents.

Device attribution is off by default. To turn it on, set
`HUB_LOG_DEVICE_KEY` to a dedicated random key (`openssl rand -hex 32`). The
Hub then logs a pseudonym for each device that changes every UTC day. Never
reuse a protocol, device or backup key for it, and keep it out of source
control. Choose the access and retention of your own log sink.

Watch disk use on the volume, and the rate of 503s.

## Default entrypoint

`deploy/start-hub.sh` runs the Hub behind a trusted proxy and adds a daily
backup. It requires the `/data` mount, and:

| Variable | Purpose |
|---|---|
| `HUB_ORIGIN` | The public HTTPS origin. |
| `HUB_DATASET` | `live` or `synthetic`. Each has its own database, `/data/<dataset>/hub.sqlite`. |
| `HUB_TLS_CERT_PEM`, `HUB_TLS_KEY_PEM` | The listener's chain and key, as PEM text. |
| `HUB_TUNNEL_HOST` | The connector's host name. The Hub trusts `CF-Connecting-IP` only from that host's addresses and uses it only in memory for rate limits. |
| `HUB_BACKUP_RECIPIENT` | The age recipient for backups (`age1pq1...` recommended; classical `age1...` also accepted during rotation). |
| `HUB_R2_ACCOUNT`, `HUB_R2_BUCKET`, `HUB_R2_ACCESS_KEY_ID`, `HUB_R2_SECRET_ACCESS_KEY` | The R2 bucket and an S3 token limited to it. Only the backup process gets the token. |
| `HUB_MAX_RECORDS`, `HUB_ENROLLMENT_CAPACITY`, `HUB_LOG_DEVICE_KEY` | Optional; see above. |

The optional Cloudflare Tunnel connector image (`deploy/tunnel/`) pins
`cloudflared 2026.11.2`, which attempts hybrid post-quantum `X25519MLKEM768`
key exchange to the edge by default and falls back to classical if the egress
path interferes. Set `TUNNEL_POST_QUANTUM=true` on the connector to pass
`--post-quantum` and require post-quantum key exchange without classical
fallback (`false` or unset keeps the default; any other value exits nonzero).
Verify `TUNNEL_POST_QUANTUM=true` in a staging environment on your target host
network before enforcing it in production. Connector post-quantum mode covers
only the tunnel hop between `cloudflared` and the edge, not classical TLS 1.2
client connections to the edge.

The control directory is `/data/control`, and a new one starts closed. Every
15 minutes, once the database holds a collection, the backup process takes
the day's snapshot, checks it, encrypts it, and uploads
`backups/<dataset>/YYYY-MM-DD.sqlite.age` only if that object doesn't exist
yet. It logs `backup_ok` with the object and its SHA-256, or
`backup_exists` when the day's object is already there. Each object is at
most 64 MiB. Expire old objects with a bucket lifecycle rule.

To check a backup, run the drill on a trusted machine with a read-only token
for the bucket in the same `HUB_R2_*` variables. Pass the SHA-256 from the
`backup_ok` event; age doesn't authenticate the sender, so the digest is what
ties the file to your Hub.

```sh
umask 077
export HUB_ORIGIN=https://hub.example.com
deploy/backup.sh drill backups/live/YYYY-MM-DD.sqlite.age \
  /path/to/age-identity /private/drill/hub.sqlite <expected-sha256>
```

The drill refuses a digest mismatch, a wrong key, a wrong origin, a corrupt
file or an existing output. For a `live` object it also writes
`<output>.restored-closed`, a reminder that the copy must stay closed.

To restore a drilled copy into this setup, with the same limits as
[Restore](#restore):

1. Run `newt-hub control mark-restored-closed /data/control`. Do this for
   every live restore, before the copy reaches `/data`.
2. Enter [offline maintenance](#offline-maintenance).
3. Transfer the drilled file to `/data/control/verified.sqlite` and check its
   SHA-256 on both ends. Then, in the maintenance shell:

   ```sh
   sqlite3 -batch -bail /data/<dataset>/hub.sqlite '.backup /data/control/pre-restore.sqlite'
   sqlite3 -batch -bail /data/<dataset>/hub.sqlite \
     'PRAGMA synchronous=FULL;' '.restore /data/control/verified.sqlite' \
     'PRAGMA integrity_check;'
   rm /data/control/verified.sqlite
   ```

   Require `ok`.
4. Leave offline maintenance. A `live` dataset stays in maintenance while
   `/data/control/restored-closed` exists; a `synthetic` one starts
   `closed`.

### Offline maintenance

When `/data/control/offline` exists, the container starts no listener and no
backups; it only waits, so you can work on the volume in a shell. With
`HUB_DATASET=live`, `/data/control/restored-closed` has the same effect.

1. Run `suspend-sync`, then create the marker and sync it:
   `touch /data/control/offline && sync -f /data/control`.
2. Restart the container and make sure the previous one has stopped. Check
   `test -f /run/hub/offline` and that `status` prints `closed`.
3. Do the maintenance. To leave, remove the marker, sync the directory,
   restart, and check the mode.
