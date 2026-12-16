# Hub operations

This guide is for anyone running their own Hub. It covers the origin and TLS,
storage, operator controls, enrollment, restore, updates and rollback, and
health checks. Examples use the
[Compose setup](../README.md#run-with-docker-compose) and `hub.example.com`.
Run the `docker compose` commands from the repository root, with the same
`.env` you started the Hub with.

The image can run in two ways:

- **Direct listener.** Compose starts `newt-hub` itself, which serves HTTPS
  with your certificate. This is the setup the README describes.
- **Default entrypoint.** Without Compose's entrypoint override, the image runs
  `deploy/start-hub.sh`, which runs the Hub behind a separate Cloudflare
  Tunnel connector (`deploy/tunnel/`). See [Default entrypoint](#default-entrypoint).

Set `HUB_LOG_DEVICE_KEY` or `HUB_ENROLLMENT_CAPACITY` in `.env` to enable
device attribution or file-free enrollment. Use the
[Compose override](#compose-override) for operator controls and record limits.

## Origin and TLS

`HUB_ORIGIN` is the HTTPS origin that readers dial. Setup files, signatures
and challenges are bound to it, and the first start binds the database to
it. Later starts refuse a database for another origin, and any database that
holds something other than the Hub's schema, without changing it. Keep the
origin for the life of the database; changing it means a new database and new
enrollments.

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

The Hub keeps its state in one PostgreSQL 17 database and refuses to start
unless `fsync` and `full_page_writes` are on. Compose runs the database as the
`db` service on an internal network with no published port, and keeps it in
the `db-data` volume. New volumes initialize with UTF-8, the `C` locale and
page checksums. Set its password as `HUB_DB_PASSWORD` in `.env`. Compose
puts the password in a URL, so use letters and digits only, for example from
`openssl rand -hex 32`. `docker compose down` keeps the volumes; its
`--volumes` option deletes them.

The server and its tools read the database from `HUB_DATABASE_URL`, as
`postgres://USER:PASSWORD@HOST:PORT/DATABASE` or `key=value` pairs. Never pass
it as an argument, which other local users can read. No message repeats it.

The Hub connects without TLS, so reach the database only over a private
network, such as Compose's internal `db` network.

The first start creates the schema in an empty database and binds it to the
origin. A newer build migrates the schema forward when it starts. One Hub
serves a database. A replacement waits up to 60 seconds for the old session
to release the instance lock before it gives up.

`docker compose stop hub` sends `SIGTERM` through Docker's init process.
The Hub process exits on that signal and closes its PostgreSQL connection.
The Compose database checks for disconnected clients every 250 ms during
statements, including while waiting for a lock. PostgreSQL releases the
session's instance lock, rolls back any uncommitted transaction and
preserves committed writes. To drain requests before a
planned stop, run `suspend-sync` with [operator controls](#operator-controls).

The Hub can connect as the database's owner, as it does with Compose, or as
a role that can only read and write rows. With that split, an owner role
creates and migrates the schema before the Hub starts, on the first install
and on every upgrade. Stop the old Hub first: `migrate` refuses while a Hub
serves the database, because that Hub would run against a schema it doesn't
know.

```sh
HUB_DATABASE_URL=postgres://hub_owner:...@db.example.com/hub \
  newt-hub migrate https://hub.example.com
```

Then, as the owner, grant the Hub's role every table:
`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO hub_app;`.
The Hub refuses to start without these privileges, and changes nothing. The
[Railway grant script](#railway-roles-and-storage) applies these grants.

## Railway

The staged [Railway configuration](../.railway/railway.ts) defines four
single-replica services. Operators manually promote a reviewed commit from
`production` after its checks pass. The GitHub sources have no automatic
deployment triggers. Applying the configuration and deploying the cutover
images require explicit operator approval.

Both volumes pin their region to `us-east4-eqdc4a`. Omitting it can plan a
destructive region change. Stop if the plan changes either volume's region.

| Service | Role and storage |
|---|---|
| `hub-tunnel` | Cloudflare Tunnel connector to the private Hub listener. |
| `hub-server` | HTTPS listener and sync. `hub-data` at `/data` holds the control directory and retains the retired SQLite file through the rollback window. `HUB_DATABASE_URL` authenticates as `hub_app`. `HUB_IMAGE_STAGE` selects its image: `runtime`, or `cutover` from Decision P until the reverse-copy window closes. |
| `hub-db` | Self-managed PostgreSQL 17.11 pinned to the same image digest as Compose and CI. `hub-pg` is a 1 GB volume mounted at `/var/lib/postgresql/data`. |
| `hub-backup` | Separate `backup` image running `backup.sh schedule`. `HUB_BACKUP_DATABASE_URL` authenticates as `hub_backup`. The R2 account, bucket, access key and secret, plus the public `age1pq1…` recipient, belong here. |

Use the database service's `RAILWAY_PRIVATE_DOMAIN` value as the host in
both database URLs. PostgreSQL uses `sslmode=disable` over Railway's
environment-scoped [WireGuard private network](https://docs.railway.com/networking/private-networking).
The hop relies on classical transport encryption for database credentials,
metadata and timing. Readers' encrypted record envelopes and Suite 2 key
wraps retain their end-to-end protection. Keep the database and backup
service free of generated domains, custom domains and TCP proxies.

### Railway roles and storage

On first start, the database image creates `hub` with UTF-8, the `C` locale
and page checksums. Its `PGDATA` is `/var/lib/postgresql/data/pgdata`, a
subdirectory that lets `initdb` run even if the ext4 volume root already
contains `lost+found`. PostgreSQL keeps `fsync`, `synchronous_commit` and
`full_page_writes` on. WAL uses `minimal` with zero WAL senders, for a single
instance without replication or point-in-time recovery.

Set the preserved `POSTGRES_PASSWORD`, `HUB_OWNER_PASSWORD`,
`HUB_APP_PASSWORD` and `HUB_BACKUP_PASSWORD` variables on `hub-db` before
the first start. Use distinct random hex passwords, or percent-encode
reserved characters in connection URLs. The bootstrap administrator is
`postgres`. Keep its credential and the migration
credential out of both runtime services.

- `hub_owner` owns `hub` and runs `newt-hub migrate "$HUB_ORIGIN"` from a
  maintenance environment with its own `HUB_DATABASE_URL`. Stop the Hub
  before running migrations. After each migration, apply the table grants
  below before starting the Hub.
- `hub_app` can use advisory locks and read, insert, update and delete rows
  in Hub tables. It cannot create schema objects or temporary tables in
  `hub`.
- `hub_backup` can select from Hub tables and take a consistent `pg_dump`.
  It cannot write to those tables, create schema objects or create scratch
  databases. Run restore drills on a separate scratch cluster.

As `hub_owner`, run `psql -X -v ON_ERROR_STOP=1 --single-transaction -U hub_owner -d hub -f /usr/local/share/newt-hub/grant-roles.sql`
on `hub-db` after the migration or initial data copy. Authenticate with the
owner credential. [`grant-roles.sql`](../deploy/db/grant-roles.sql) applies
the runtime roles' privileges to newly created tables. Keep PostgreSQL
default privileges unset because they add entries to the catalog the Hub
verifies.

To reapply [`init-roles.sql`](../deploy/db/init-roles.sql) or rotate role
passwords, put the current nonempty role passwords in the environment of a
trusted administrator shell and run
`psql -X -U postgres -d hub -f /docker-entrypoint-initdb.d/init-roles.sql`
on `hub-db`. Use this on the dedicated `hub` database and roles. If existing
Hub objects were created by a different owner, transfer those objects to
`hub_owner` before running future migrations. Update the saved connection
URLs when rotating the app or backup password.

Keep Railway volume backups disabled for `hub-data` and `hub-pg`. Both
mounts declare an empty schedule list. Railway requires operators to remove
any existing schedules in the dashboard before applying that declaration.
Never take manual platform snapshots of `hub-pg`. Use the encrypted logical
backups instead.
The backup job checks every 15 minutes. Its `/data` directory holds the
current container's daily stamp. A redeploy can retry the same UTC day,
and R2's conditional `If-None-Match: *` write preserves the original object.

### Decision P cutover and rollback

Decision P is the operator-approved switch from SQLite to PostgreSQL. Before
it, complete the reader Suite 2 upgrade, hybrid backup and maintenance gates.
Require passing engineering gates on the selected image, including the
full `check.py --suite all` gate. Rehearse the copy, reverse rollback and
encrypted backup restore in an isolated synthetic Railway environment.
Verify latency, compute-cap headroom and the expected service and data
paths. Have the operator present, the affected readers accounted for, the
compatible SQLite rollback image pinned, a verified same-day encrypted
SQLite backup, and a rehearsed [final SQLite snapshot](#final-sqlite-snapshot).
The approved PostgreSQL cutover image must include `newt-hub-migrate` with
`preflight`, `copy`, `verify` and `reverse`: the Dockerfile's `cutover`
stage. A build without that tool cannot perform Decision P. Select it with
a reviewed change to `main` that sets `hub-server`'s `HUB_IMAGE_STAGE` to
`"cutover"` in the [Railway configuration](../.railway/railway.ts), so the
cutover commit builds it. Keep it until the reverse-copy window closes,
since rollback needs `reverse`, then set it back to `"runtime"`.
`tools/test_railway_iac.py` refuses any other stage for `hub-server`.

Prepare the private database's variables and the app URL in advance. Keep
public enrollment paused throughout the cutover. Stage the backup worker
without `HUB_BACKUP_DATABASE_URL` and hold its deployment until the copied
database passes verification. Confirm the Railway plan retains all existing
services and volumes, and rehearse both the cutover and rollback procedures
in a synthetic environment first.

1. Pause pairing and let pending attempts expire. Suspend sync, verify
   `closed` and a fenced request, and take the SQLite Hub offline using
   the [offline marker](#offline-maintenance). Confirm its old listener
   has stopped. While the SQLite backup credentials are still available,
   write the [final SQLite snapshot](#final-sqlite-snapshot), which
   checkpoints the WAL, verifies the database and records its hash, and
   verify it offline.
2. With the marker in place, record any retained backup settings (or mint a
   dedicated R2 token for `hub-backup`, since Cloudflare displays an R2
   secret only once), then remove every `HUB_R2_*` and `HUB_BACKUP_*`
   variable from `hub-server`. Only then advance `production` to the
   reviewed cutover commit and apply the staged Railway configuration.
   Confirm that `hub-server` built the `cutover` image: it has
   `newt-hub-migrate` beside `newt-hub`.
   The database Dockerfile and backup image selection must be present on
   the branch when those services build. After the configuration creates
   `hub-backup`, configure its `HUB_R2_*`, `HUB_BACKUP_RECIPIENT`,
   `HUB_DATASET`, and `HUB_ORIGIN` variables while keeping
   `HUB_BACKUP_DATABASE_URL` unset. Verify that the PostgreSQL Hub stays
   offline and that `hub-db` has an empty `hub` with the split roles, no
   public routes and no platform backup schedules. Verify that the backup
   worker still has no database URL.
3. Run `newt-hub-migrate preflight` on SQLite, then `copy` and `verify`
   against PostgreSQL with `hub_owner` and a fresh connection for readback.
   Require each command's `sqlite_file_sha256` to equal the snapshot's
   `source_sha256`, all 19 logical table digests and row counts to match,
   the roster and wraps to validate, and every collection to be unfenced
   and within its record cap. Preserve the migration receipt and the read-only SQLite original
   outside the serving path. A failed check keeps the Hub offline and the
   SQLite copy authoritative. Leave the backup worker disconnected and
   isolate the failed target database. Use an empty target for a retry.
4. Apply the table grants as `hub_owner`. Remove the offline marker, sync
   the control directory and restart the PostgreSQL Hub in `closed` mode
   with `hub_app`. Verify the origin, current schema, `restore_latch=clear`
   and service readiness.
   Resume to `sync-only` and test reader sync, recovery backup verification
   and both roster-read forms. Re-enable pairing when approved.
5. Provide the backup worker's `HUB_BACKUP_DATABASE_URL` as `hub_backup`
   and start it. Run `backup.sh once` if the scheduler has yet to produce
   the first `backup_ok` receipt. Verify the encrypted PostgreSQL backup
   against that receipt with an offline restore drill. For
   `control retire` and `control retire-collection`, always supply
   `--expected-origin "$HUB_ORIGIN"`.

For any SQLite rollback, suspend sync, keep the offline marker in place,
and stop the PostgreSQL backup service. Use the pinned, Suite 2-compatible
SQLite image with the current approved service variables. Before
`resume-sync`, put the unchanged SQLite file back at
`/data/$HUB_DATASET/hub.sqlite` and compare its hash with the cutover
receipt. After PostgreSQL accepts writes, reverse-copy into a **new** SQLite
file and require matching digests and counts before installing it at that
path. Reopening the old file after writes would discard changes and could
revive retired devices. Restored snapshots stay closed under the
[restore rules](#restore).

Before installing either file, verify there are no SQLite WAL or SHM files
beside the serving path. Restore write permission, verify SQLite integrity,
and bring the Hub up in `closed` mode before resuming sync. Take any SQLite
backups from an operator-managed job during the rollback window.

Record the first PostgreSQL image digest that serves live traffic as the
new rollback floor. Close the reverse-copy window only after a week of
stable service, two consecutive verified PostgreSQL restores and the
required fault gate. After the window, use a compatible PostgreSQL image
at or above the floor and fix forward if the schema has advanced. Retire
the old SQLite artifacts only after operator approval.

#### Final SQLite snapshot

[`sqlite-cutover-snapshot.sh`](../deploy/sqlite-cutover-snapshot.sh) writes
the frozen SQLite database to its own encrypted R2 object. Run it in step 1,
in the offline SQLite `hub-server` container. That image doesn't carry the
script, so pipe it in from the reviewed checkout:

```sh
railway ssh --service hub-server -- bash -s -- snapshot < deploy/sqlite-cutover-snapshot.sh
```

It reads the service's `HUB_DATASET`, `HUB_ORIGIN`, `HUB_BACKUP_RECIPIENT`
and `HUB_R2_*` variables, so it must run before step 2 advances
`production`: the PostgreSQL images have no `sqlite3`, and `hub-server`
then has no R2 variables. It writes nothing unless:

- every variable it reads is set and well formed. It checks these first,
  so a missing variable fails at `configuration` before it touches the
  database;
- `/data/control/offline` and `/run/hub/offline` both exist, so this
  container started offline and its Hub listener never ran;
- the database is a regular file, not a symlink, with no non-empty
  `-journal`, as the migrate tool requires;
- the database, read with its WAL through a read-only connection, passes
  `integrity_check` with application ID 1313363266, schema version 8 and
  `HUB_ORIGIN`. A database refused here keeps its data unchanged;
- `PRAGMA wal_checkpoint(TRUNCATE)` then folds the WAL into the file with
  no reader in the way, leaving no non-empty `-wal` or `-journal`;
- the file is under 64 MiB;
- the recipient is a hybrid `age1pq1…` recipient. SQLite builds that
  install Debian's age 1.1.1 can't encrypt to one. Upgrade the SQLite Hub
  to a build with the pinned age v1.4.0 first, as the hybrid backup gate
  requires.

It encrypts the database file itself, so the plaintext is the file byte
for byte, and uploads it with `If-None-Match: *` to a new key,
`cutover/DATASET/UTCTIME-SHA256.sqlite.age`, named for the time and the
file's SHA-256. The daily job's stamp and `backups/` keys never affect it,
and nothing can replace it. Keep `cutover/` out of any bucket lifecycle
rule until SQLite retirement is approved. It reads the object back and
compares its SHA-256, then prints one receipt:

```json
{"timestamp_unix_ms":1797292800000,"event":"cutover_snapshot_ok","object":"cutover/live/20261215T120000Z-<file sha256>.sqlite.age","sha256":"<ciphertext sha256>","source_sha256":"<file sha256>"}
```

Keep the receipt with the cutover records. A failure prints
`cutover_snapshot_failed` with its stage and, once it has chosen a key,
the object, so you can check whether anything reached R2.
Use only an object from an `ok` receipt. Running again writes a new key.

Then, where the age identity lives, check that the object decrypts to that
exact file. Use the backup image built from the reviewed commit
(`docker build --build-arg HUB_IMAGE_STAGE=backup --tag newt-hub:backup .`),
with the retained R2 settings in the environment:

```sh
docker run --rm -i --user "$(id -u)" -v "$AGE_IDENTITY:/run/age-identity:ro" \
  -e HUB_R2_ACCOUNT -e HUB_R2_BUCKET -e HUB_R2_ACCESS_KEY_ID -e HUB_R2_SECRET_ACCESS_KEY \
  --entrypoint bash newt-hub:backup -s -- verify OBJECT /run/age-identity SHA256 \
  < deploy/sqlite-cutover-snapshot.sh
```

`verify` fetches the object, requires the receipt's ciphertext SHA-256,
decrypts it, and requires the decrypted file's SHA-256 to equal the one in
the key. It prints `cutover_snapshot_verified` or `cutover_verify_failed`
with its stage. Rehearse both commands in the synthetic Railway
environment first, including that the SSH session sees the service's
variables.

## Compose override

Compose reads `compose.override.yaml` next to `compose.yaml` automatically.
This one enables [operator controls](#operator-controls) and sets the record
limit. Its `command` replaces the one in
`compose.yaml`, so it repeats the required flags.

```yaml
services:
  hub:
    command:
      - --origin
      - ${HUB_ORIGIN:?set the public HTTPS origin}
      - --bind
      - "[::]:8443"
      - --cert
      - /tls/cert.pem
      - --key
      - /tls/key.pem
      - --control-dir
      - /data/control
      - --max-records
      - "4096"
```

Apply a change with `docker compose up -d`; `docker compose restart` doesn't
read it.

## Operator controls

Operator controls need a control directory: an existing directory on a
durable volume that the server reads with `--control-dir`. Compose keeps
`/data` in the `hub-data` volume. The directory holds the Hub's mode:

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
server's environment (with Compose, in `.env`) to
the number of collections the Hub may hold (`0` admits no new ones) and
recreate the container (`docker compose up -d`). Remove it to turn enrollment off again. The count includes retired
collections, but not [purged](#purge-a-retired-collection) ones. While enrollment is off, full, paused or `closed`, the endpoint
answers HTTP 503 with CBOR `[1]` (full) or `[2]` (off or paused). A full
Hub answers a purged collection or grant with HTTP 403 instead.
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

These steps need [operator controls](#operator-controls). Export the intended
`HUB_ORIGIN` in your shell. In managed production, always pass
`--expected-origin "$HUB_ORIGIN"` to both retirement commands.

Retire one device's grant without taking the Hub offline. List active grants,
then set `collection` and `device` to the selected 64-hex collection ID and
32-hex device ID.

```sh
docker compose exec -T db psql --username=hub --dbname=hub --tuples-only \
  --command="SELECT encode(collection, 'hex'), encode(scope, 'hex') FROM grants g
   WHERE expires IS NULL AND NOT EXISTS (SELECT 1 FROM retired_devices r
   WHERE r.collection = g.collection AND r.device = g.scope)"
```

```sh
docker compose exec hub newt-hub control retire "$collection" "$device" \
  /data/control --expected-origin "$HUB_ORIGIN"
```

`retire` takes the control directory's lock, so in-flight work finishes
first. It reads the database from `HUB_DATABASE_URL`, requires the current
schema, and never creates or migrates the database. Both retirement commands
check the supplied canonical HTTPS origin inside the fence and refuse a
mismatch before writing any rows. `retire` also refuses an unknown
collection or device and the collection's main Newt (its authority), and
changes nothing when it refuses. Running it
again for the same device is safe. Once it prints `retired`, the Hub refuses
that device's grant with HTTP 403, including challenges issued earlier, and
refuses to enroll the same device ID again. The rest of the collection keeps
syncing with its current key. If a cutover is already fenced, the main Newt
can sign `cutover/abort` first; the device stays retired.

When the main Newt is lost, retire its whole collection:

```sh
docker compose exec hub newt-hub control retire-collection "$collection" \
  /data/control --expected-origin "$HUB_ORIGIN"
```

This retires every device in the collection, fences it, and clears its
cutover, invites and pairing. Every route for that collection then returns
HTTP 403; other collections keep syncing. The collection stays retired, so
its grants and ID can't come back. Each remaining reader forgets it and
enrolls in a fresh collection.

### Purge a retired collection

`purge-collection` deletes a retired collection from the live database. It
keeps only one SHA-256 hash of the collection ID and one of each grant ID
the collection held. The Hub then refuses those IDs for good, including a
saved first-enrollment request, which is otherwise valid to send again.
Other collections keep syncing. A purged collection no longer counts toward
`HUB_ENROLLMENT_CAPACITY`; a retired one does.

The command doesn't check who asked. Before you run it:

1. Verify that the requester controls the collection. If the owner still
   has the main Newt, have them prove it with an action only the main Newt
   can sign, such as a roster change at a time you agree, and check that
   it reached the Hub. If the main Newt is lost, follow the checklist you
   approved for that case. A matching ID, origin or confirmation flag
   proves nothing about the requester.
2. Check the full 64-hex collection ID and the Hub against the intended
   installation. A copy of the database has the same origin.
3. Keep the ID out of tickets, chat and shell history: read it into a
   variable, as below, rather than typing it on the command line.
4. Run `retire-collection` and confirm that it printed `retired`.

Enter the ID twice, each time from the verified source, so a copy mistake
can't pass as a confirmation:

```sh
read -r collection
read -r confirm
docker compose exec hub newt-hub control purge-collection "$collection" \
  /data/control --confirm-collection "$confirm" \
  --expected-origin "$HUB_ORIGIN"
```

Both IDs must be the same 64-hex value. The command takes the control
directory's exclusive lock and the database write lock, so in-flight work
finishes first and requests may briefly get HTTP 503. It refuses a
`restored-closed` control directory and, like `retire`, checks the schema,
origin and restore latch. In the same transaction it requires a valid
roster chain, the retirement fence, no cutover and every current device
retired, then deletes the rows in all 18 collection tables. The `hub`,
`restore_latch` and `schema_migrations` rows stay. Any refusal changes
nothing, and the output never names an ID.

It prints `purged` once the commit is confirmed. Running it again after a
purge also prints `purged`, so if it reports `commit unconfirmed`, run the
same command again. Note the UTC date of each purge. Afterwards a request that
names the collection or one of its grants gets HTTP 403 where it would
otherwise be served. File-free enrollment that is off, paused or `closed`
still answers 503, and a throttled pairing redemption 429. The collection
and its grants can't enroll again.

A purge reaches only the live database:

- Older daily backups, the cutover snapshot and any SQLite copy still hold
  the collection until they expire or you delete them. Never serve one of
  them again: it would bring the collection back without its markers. A
  restore stays closed (see [Restore](#restore)).
- `newt-hub-migrate` refuses to read a database with purge markers, because
  SQLite schema version 8 can't hold them. After the first purge there is
  no reverse copy to SQLite.
- Replacing the database with an empty one loses the markers too. The wipe
  steps below carry them into the new database. Take them only from the
  database that ran the last purge, or that database's daily backup from a
  later UTC day: a backup's snapshot is taken when its job starts, so one
  from the same day or earlier can miss markers. A database that got its
  markers any other way, and its backups, can miss some too. If you can't,
  keep every enrollment closed at that Hub for good, including setup files.
- PostgreSQL may keep deleted rows on disk until it reuses the space.
- The running Hub may keep the collection's roster and grant IDs in
  memory until it restarts. Run `docker compose restart hub` if that matters.

To wipe a Hub that holds one collection, for example after an incident:

1. Run `suspend-sync` and check that `status` is `closed`.
2. Stop the Hub, keep a copy of the database as evidence, and replace the
   database with an empty one:

   ```sh
   docker compose stop hub
   umask 077
   evidence="evidence-$(date -u +%Y%m%dT%H%M%SZ).sql"
   docker compose exec -T db pg_dump --username=hub --dbname=hub > "$evidence" &&
     docker compose exec -T db pg_dump --username=hub --dbname=hub \
       --data-only --table=purged_ids > purged-ids.sql &&
     docker compose exec -T db psql --username=hub --dbname=hub \
       --tuples-only --command 'SELECT count(*) FROM purged_ids' &&
     docker compose exec -T db dropdb --username=hub --force hub &&
     docker compose exec -T db createdb --username=hub hub &&
     docker compose run --rm --no-deps --entrypoint rm hub -f \
       /data/control/restored-closed
   ```

   The database is dropped only after both dumps succeed. The
   last path is the [restore](#restore) latch, if any, which belongs to the
   database you removed. The evidence file holds every row, so keep it
   private and delete it when you are done with it. `purged-ids.sql` holds
   the [purge markers](#purge-a-retired-collection); note the count printed
   before the drop. If the markers you carried don't meet the rule in
   [Purge a retired collection](#purge-a-retired-collection), keep every
   enrollment closed for good instead of step 5. A later wipe of this
   database can't reopen enrollment either.
3. Run `docker compose up -d`. The Hub starts closed with an empty database.
4. Load the markers and check that it prints the same count:

   ```sh
   docker compose exec -T db psql --username=hub --dbname=hub \
     --set ON_ERROR_STOP=1 --single-transaction < purged-ids.sql &&
     docker compose exec -T db psql --username=hub --dbname=hub \
       --tuples-only --command 'SELECT count(*) FROM purged_ids'
   ```

5. Run `open`, forget the old collection on each reader, enroll the main Newt
   first with a new setup file, then the others, and run `pause-enrollment`.

## Backups and restore

### Compose backup profile

Set `HUB_BACKUP_RECIPIENT` to your hybrid `age1pq1…` public recipient in `.env`.
Keep its private identity offline. The profile defaults to the `dir` target
and the `live` dataset. It puts encrypted backups in the `hub-backups`
volume. Set `HUB_DATASET=synthetic` only for generated test data. You can set
`HUB_BACKUP_RETENTION_DAYS` to keep only that many UTC days.

```sh
docker compose --profile backup run --build --rm backup once
```

After the initial build, run the same command without `--build` for an
immediate backup. To schedule backups, run
`docker compose --profile backup up -d --build backup`. Save `object` and
`sha256` from the `backup_ok` event for each snapshot you intend to drill.
Keep a copy of the encrypted backups off the host.

For a Compose drill, use a fresh scratch database name. The default job
connection points to the Compose `db` service and can create scratch
databases there. To drill on a separate scratch cluster, set
`HUB_BACKUP_DATABASE_URL` to a role that can create databases on that cluster,
and put the job on a private network that reaches it. Mount a temporary
read-only copy of the identity, readable by the container's `postgres` user.

```sh
docker compose --profile backup run --rm \
  --volume "$identity:/run/drill-identity:ro" \
  backup drill "$object" /run/drill-identity "$scratch_db" "$sha256"
```

The drill verifies the new database with `db-check` and prints
`restore_drill_ok` on success. A live drill stores its sibling
`<scratch_db>.restored-closed` marker in `hub-backups`. Follow the
[restore rules](#restore) for live snapshots. To verify the database a
running Hub uses, run `docker compose exec hub newt-hub db-check`.

### Standalone backup job

Build the separate job image with `docker build --target backup -t newt-hub-backup .`.
Pass `HUB_BACKUP_DATABASE_URL` in the job's environment, with one explicit
host, user and database on a private network. For backups, the role only
needs `SELECT` on all Hub tables. Keep the age identity offline and give the
job only its hybrid `age1pq1…` recipient in `HUB_BACKUP_RECIPIENT`.
The image runs as `postgres`. Give that user access to the mounted job
directories and, for a drill, read access to the identity file.

Set `HUB_DATASET` to `live` or `synthetic`. Run the image with `once` or
`daily` to attempt today's UTC backup, or with `schedule` to check every
15 minutes. Empty databases are skipped. Save the object name and ciphertext
SHA-256 from `backup_ok` for the drill. `backup_exists` means the day's
object already exists and the run preserved it. Keep the original `backup_ok`
receipt for the digest. Both the dump and its ciphertext must be smaller
than 64 MiB. Failure events give the stage that failed.

| `HUB_BACKUP_TARGET` | Backup destination |
| --- | --- |
| `s3` (default) | Set `HUB_R2_ACCOUNT`, `HUB_R2_BUCKET`, `HUB_R2_ACCESS_KEY_ID` and `HUB_R2_SECRET_ACCESS_KEY` in the job environment. The object is `backups/<dataset>/YYYY-MM-DD.pgdump.age`. Mount `HUB_BACKUP_STATE_DIR` (default `/data`) to persist the `backup-day` stamp. |
| `dir` | Mount `HUB_BACKUP_DIR` (default `/backups`). Files and the stamp are under `<dataset>/`. Set `HUB_BACKUP_RETENTION_DAYS` to a positive count of UTC days to keep in that dataset. |

### Restore

Run `backup.sh drill OBJECT IDENTITY NEW_DB_NAME EXPECTED_SHA256` in the
backup image against a scratch PostgreSQL 17 cluster. Use a scratch role
that can create databases and a fresh name. Keep `fsync` and
`full_page_writes` on and use a backup image that matches the snapshot's
Hub schema. Set `HUB_ORIGIN` to the source Hub's origin and
`HUB_BACKUP_DATABASE_URL` to the scratch connection. Use
the same `backups/<dataset>/YYYY-MM-DD.pgdump.age` object name for either
target, and mount the identity into the drill container. For `live`, set
`HUB_BACKUP_LATCH_DIR` to a mounted directory for the sibling
`<NEW_DB_NAME>.restored-closed` file. The drill checks the ciphertext hash
before decryption, verifies the restored database with `newt-hub db-check`,
and never replaces an existing database or latch file.

`newt-hub db-check [--origin https://HOST]` reads `HUB_DATABASE_URL` and
uses `HUB_ORIGIN` if the flag is omitted. It verifies the current schema,
catalog and origin without changing the database, and reports the schema
version and whether `restore_latch` is clear or closed.

A restore brings back the state at the snapshot. Writes since then are lost,
and the snapshot can revive what readers have since changed or removed, such
as retired devices. The Hub keeps restored data closed: reopening needs the
separately retained suppression evidence in
[SPEC-REF-1](PROTOCOL.md#spec-ref-1--storage-and-supervised-restore), which
this release doesn't keep. Reading positions stay on each reader, so the way
back to service is a fresh database (see the wipe steps above) and new
enrollments.

Two latches keep a restored live copy closed:

- `newt-hub control mark-restored-closed /data/control` sets `closed` and
  writes `/data/control/restored-closed`. While that file exists,
  `resume-sync` and `open` fail with permission denied, and the Hub stays
  closed even if the mode file is overwritten. Run it before restored data
  reaches the Hub. The drill's sibling marker records that the database
  was restored from the `live` dataset. If you attach the database to a
  Hub for inspection, use `mark-restored-closed` on its control directory
  before configuring the database connection.
- A row in the database's `restore_latch` table. A restore writes it in the
  same transaction that loads the data. The Hub, `retire`,
  `retire-collection` and `purge-collection` refuse such a database and
  leave it unchanged.

## Updates and rollback

Use the [release guide](RELEASING.md#upgrade-and-rollback) for tagged images.
If you build from source, check out the reviewed commit and run
`docker compose up -d --build`. Builds that stored data in SQLite
(`/data/hub.sqlite`) can't be updated in place: this build doesn't read
SQLite and would start with an empty database. [Move the
database](#move-a-sqlite-hub-to-postgresql) first. A newer build migrates the
database forward when it starts; with [split roles](#storage), stop the old
Hub and run `newt-hub migrate` as the owner first. The `schema_migrations`
table lists the applied migrations.

- **Same schema:** check out the previous known-good commit and run
  `docker compose up -d --build`.
- **Newer schema:** fix forward. An older build refuses a newer schema
  without changing it.

If you run the [backup profile](#compose-backup-profile), recreate its
scheduler from the same commit or release tag as the Hub: run
`docker compose --profile backup up -d --build backup`, or set
`HUB_BACKUP_IMAGE` to the matching backup image and run
`docker compose --profile backup up -d --pull always backup`. A backup job
older than the schema can skip a database that holds only data it doesn't
know, such as purge markers. A job that already ran today skips until the
next UTC day, so drill the first `backup_ok` from the new job.

After any update or rollback, check the mode, HTTPS and a signed sync.

### PostgreSQL major upgrade in Compose

Use a Hub build qualified for the destination PostgreSQL major, including
its matching backup image. Export the existing `HUB_ORIGIN` in your shell.
This release accepts PostgreSQL 17. The
container suite rehearses the procedure below on a fresh volume with the
pinned 17.11 image.

1. With [operator controls](#operator-controls) enabled, suspend sync and
   confirm the reported mode is `closed`. If you use the configured backup
   profile, stop its scheduler and run `backup once`. It keeps any existing
   snapshot for the current UTC day. The dump in step 2 captures the state
   after `suspend-sync`. Stop the Hub and keep the control volume so it
   stays closed on restart.

   ```sh
   docker compose exec hub newt-hub control suspend-sync /data/control
   # With the backup profile configured:
   docker compose --profile backup stop backup
   docker compose --profile backup run --rm backup once
   docker compose stop hub
   ```

2. Save a custom-format dump and the ordered record digests in a private
   directory. Keep this directory until verification is complete.

   ```sh
   umask 077
   upgrade_dir=$(mktemp -d)
   dump_digests() {
     docker compose exec -T db psql -XAt --username=hub --dbname=hub \
       --set=ON_ERROR_STOP=1 \
       --command="SELECT encode(digest, 'hex') FROM records ORDER BY collection, book"
   }
   docker compose exec -T db pg_dump -Fc --username=hub --dbname=hub \
     > "$upgrade_dir/hub.pgdump"
   dump_digests > "$upgrade_dir/before"
   docker compose stop db
   ```

3. Use the new Hub configuration and a freshly named volume for the new
   cluster. For 17 to 18, set `db.image` to the reviewed PostgreSQL 18
   image pinned by digest. Add a new volume such as `db-data-18` to the
   top-level `volumes` and replace the old `db.volumes` entry with
   `db-data-18:/var/lib/postgresql`. The official 18 image initializes its
   data under `/var/lib/postgresql/18/docker`. Keep the old `db-data`
   volume and its PostgreSQL 17 configuration. If you build from source,
   run `docker compose build hub`, or run
   `docker compose --profile backup build hub backup` if you use the backup
   profile.
   [PostgreSQL image volume layout](https://hub.docker.com/_/postgres)

4. Start only `db`. Restore into the empty `hub` database and run the
   destination Hub image's migrations before starting the listener. Verify
   the schema, origin and clear latch, then compare the digests. Stop here
   if any command fails.

   ```sh
   docker compose up -d --wait db
   docker compose exec -T db pg_restore --exit-on-error --single-transaction \
     --username=hub --dbname=hub < "$upgrade_dir/hub.pgdump"
   docker compose run --rm --no-deps hub migrate "$HUB_ORIGIN"
   docker compose run --rm --no-deps hub db-check
   dump_digests > "$upgrade_dir/after"
   cmp "$upgrade_dir/before" "$upgrade_dir/after"
   ```

5. Start `hub`, confirm `status` is `closed`, and run `resume-sync`. Verify
   a signed sync from a reader. If you use scheduled backups, start the
   matching backup image with `docker compose --profile backup up -d backup`.
   After verification succeeds, delete the unencrypted dump and digest files
   in `"$upgrade_dir"`. Keep the old volume until verification succeeds.
   To roll back before resuming traffic, stop the services and switch back
   to the original Compose configuration and volume.

### Move a SQLite Hub to PostgreSQL

`newt-hub-migrate` copies a SQLite Hub database (schema version 8, from the
last build that stored data in SQLite) into an empty PostgreSQL 17 database,
and back for a rollback. The default image doesn't include it, since it
links SQLite. The cutover image adds it to the runtime image: build with
`--build-arg HUB_IMAGE_STAGE=cutover` and run it with
`--entrypoint newt-hub-migrate`.

1. Wait until no pairing or cutover is in progress, then stop the SQLite Hub
   cleanly. The tool refuses a file with commits in a `-wal` or `-journal`
   file, a schema other than version 8's, a live pairing, an open cutover,
   staged records or a fenced collection.
2. Check the file as `copy` will, including every collection's roster
   chain, wraps and record count against `--max-records` (default 4096).
   This changes nothing:
   `newt-hub-migrate preflight --sqlite /data/hub.sqlite --control-dir /data/control --origin https://hub.example.com`
3. Copy it into a new, empty database:

   ```sh
   HUB_DATABASE_URL=postgres://hub_owner:...@db.example.com/hub \
     newt-hub-migrate copy --sqlite /data/hub.sqlite --control-dir /data/control \
       --origin https://hub.example.com --manifest-out manifest.json
   ```

4. Run `verify` with the same flags, without `--manifest-out`, then start
   the PostgreSQL Hub.

`--control-dir` is the SQLite Hub's control directory. A restored snapshot
the SQLite build latched closed, with `restored-closed` in that directory or
a `.restored-closed` file beside the database, is refused: PostgreSQL keeps
that latch in the database, and a copy can't carry it.

`copy` commits only when PostgreSQL holds the same rows as SQLite and every
collection's roster chain and wraps verify. Otherwise the database stays
empty. If the commit, or a check after it, fails, the error says that
PostgreSQL may hold the copy: run `verify`, and copy again only into a new
empty database. Each command prints a manifest: every table's row count and
the SHA-256 of its rows in one encoding for both stores. `copy` and `reverse`
hold the instance lock, so no Hub serves the database while they run. The
connection string comes only from the variable that `--postgres-url-env`
names (default `HUB_DATABASE_URL`).

To roll back, stop the PostgreSQL Hub and write its state to a new SQLite
file for the SQLite build to serve:
`newt-hub-migrate reverse --sqlite-out /data/hub-rollback.sqlite --origin https://hub.example.com`.
`verify` and `reverse` refuse a busy database as `copy` does, and `reverse`
also refuses a collection over `--max-records`, so wait out any live
pairing first. `reverse` never replaces a file or writes beside a stale
`-wal`, `-shm` or `-journal` file, and refuses a database a restore latched
closed. It holds
the write lock until the file appears, so `retire` can't change the
database meanwhile. `verify`, `reverse` and `digest` refuse a database that
holds [purge markers](#purge-a-retired-collection), since SQLite can't hold
them. `newt-hub-migrate digest` prints the manifest of either
store.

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

Watch the database's disk use, and the rate of 503s.

## Default entrypoint

`deploy/start-hub.sh` runs the Hub behind a trusted proxy. It requires the
`/data` mount, which holds the control directory, and:

| Variable | Purpose |
|---|---|
| `HUB_ORIGIN` | The public HTTPS origin. |
| `HUB_DATASET` | `live` or `synthetic`. A `live` Hub stays offline while `/data/control/restored-closed` exists. |
| `HUB_DATABASE_URL` | The database; see [Storage](#storage). |
| `HUB_TLS_CERT_PEM`, `HUB_TLS_KEY_PEM` | The listener's chain and key, as PEM text. |
| `HUB_TUNNEL_HOST` | The connector's host name. The Hub trusts `CF-Connecting-IP` only from that host's addresses and uses it only in memory for rate limits. |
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

The control directory is `/data/control`, and a new one starts closed.

### Offline maintenance

When `/data/control/offline` exists, the container starts no listener; it
only waits, so you can work on the volume in a shell. With
`HUB_DATASET=live`, `/data/control/restored-closed` has the same effect.

1. Run `suspend-sync`, then create the marker and sync it:
   `touch /data/control/offline && sync -f /data/control`.
2. Restart the container and make sure the previous one has stopped. Check
   `test -f /run/hub/offline` and that `status` prints `closed`.
3. Do the maintenance. To leave, remove the marker, sync the directory,
   restart, and check the mode.
