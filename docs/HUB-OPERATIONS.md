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
The Hub refuses to start without these privileges, and changes nothing.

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

To wipe a Hub that holds one collection, for example after an incident:

1. Run `suspend-sync` and check that `status` is `closed`.
2. Stop the Hub, keep a copy of the database as evidence, and replace the
   database with an empty one:

   ```sh
   docker compose stop hub
   umask 077
   evidence="evidence-$(date -u +%Y%m%dT%H%M%SZ).sql"
   docker compose exec -T db pg_dump --username=hub --dbname=hub > "$evidence" &&
     docker compose exec -T db dropdb --username=hub --force hub &&
     docker compose exec -T db createdb --username=hub hub &&
     docker compose run --rm --no-deps --entrypoint rm hub -f \
       /data/control/restored-closed
   ```

   The database is dropped only after the dump to a new file succeeds. The
   last path is the [restore](#restore) latch, if any, which belongs to the
   database you removed. The evidence file holds every row, so keep it
   private and delete it when you are done with it.
3. Run `docker compose up -d`. The Hub starts closed with an empty database.
4. Run `open`, forget the old collection on each reader, enroll the main Newt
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
  same transaction that loads the data. The Hub, `retire` and
  `retire-collection` refuse such a database and leave it unchanged.

## Updates and rollback

Use the [release guide](RELEASING.md#upgrade-and-rollback) for tagged images.
If you build from source, check out the reviewed commit and run
`docker compose up -d --build`. Builds that stored data in SQLite
(`/data/hub.sqlite`) can't be updated in place: this build doesn't read
SQLite and would start with an empty database. A newer build migrates the
database forward when it starts; with [split roles](#storage), stop the old
Hub and run `newt-hub migrate` as the owner first. The `schema_migrations`
table lists the applied migrations.

- **Same schema:** check out the previous known-good commit and run
  `docker compose up -d --build`.
- **Newer schema:** fix forward. An older build refuses a newer schema
  without changing it.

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
