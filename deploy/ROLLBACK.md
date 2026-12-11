# Offline rollback from SQLite v8 to v6

1. Rehearse on a disposable synthetic volume with the exact candidate and
   retained v6 binaries. Confirm both primary and promoted readers can read
   their saved positions through the v6 binary after downgrade.
2. Run `newt-hub control pause-enrollment /data/control` and
   `newt-hub control pause-pairing /data/control`. Let outstanding pairing
   attempts expire. Run `newt-hub control suspend-sync /data/control` and
   verify mode is `closed`.
   With Compose, run control commands through `docker compose exec hub`; they
   need [operator controls](../docs/HUB-OPERATIONS.md#operator-controls).
   Take a [backup](../docs/HUB-OPERATIONS.md#backups) and check it. Then stop
   the listener so nothing else opens the database:
   - With Compose, run `docker compose stop hub`.
   - With the image's default entrypoint, enter
     [offline maintenance](../docs/HUB-OPERATIONS.md#offline-maintenance),
     which stops both the listener and the backup scheduler.

   Check the database path before continuing.
3. Run the v8 binary against the existing database. With Compose:

   ```sh
   docker compose run --rm --no-deps --entrypoint newt-hub hub \
     downgrade-v6 /data/hub.sqlite
   ```

   From the offline maintenance shell, run
   `newt-hub downgrade-v6 /data/<dataset>/hub.sqlite`.

   The command requires exclusive SQLite access and refuses an unexpected
   version, schema, rollback journal or failed integrity check. Active file-free
   pairing, pending Merkle cutovers, committed Merkle rotations, pending
   non-removal inline cutovers (such as an in-progress `kind = 8` upgrade),
   collections above 200 live records, and any Suite `≥ 2` or agile records
   (Suite 2 genesis, successors including `kind = 8` upgrades, wraps, agile or
   Suite 2 relay messages including `≤ 2,048 B` `PairingHello`/`PairStart`/
   `Evidence` and messages over 2,048 B, or Suite 2 join descriptors) block
   rollback fail-closed without modifying the database.
   A committed Merkle rotation or Suite 2 record requires a Hub version that
   supports its roster, wraps and manifest. On failure,
   keep the Hub offline and investigate. Keep the database and any SQLite
   sidecars together on the same volume. SQLite may have committed changes in the WAL.
4. Start the v6 build on the same volume. With Compose, check out the v6
   commit, remove flags it doesn't accept from `compose.override.yaml` (v6
   has no `--max-records`), and run `docker compose up -d --build`. With the default
   entrypoint, deploy the v6 image with the offline marker still present,
   confirm that no v8 container still runs, then remove
   `/data/control/offline`, sync the control directory, and restart. Verify
   the SQLite version and integrity and confirm the Hub starts in `closed`
   mode. Then run `newt-hub control resume-sync /data/control` and verify
   signed sync and backups before reopening enrollment. Existing device
   grants and records survive. After upgrading again to a build with
   `pause-pairing`, run `newt-hub control resume-pairing /data/control` when
   ready to allow pairing. Readers must open a fresh pairing code.
