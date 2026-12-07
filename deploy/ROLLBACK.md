# Offline rollback from SQLite v8 to v6

1. Rehearse on a disposable synthetic volume with the exact candidate and
   retained v6 binaries. Confirm both primary and promoted readers can read
   their saved positions through the v6 binary after downgrade.
2. Pause enrollment and let outstanding pairing attempts expire. Run
   `newt-hub control suspend-sync /data/control` and verify mode is `closed`.
   For Railway, follow the maintenance entry procedure in
   [Backup and offline restore](../docs/HUB-OPERATIONS.md#backup-and-offline-restore).
   Persist `/data/control/offline`, redeploy the v8 image, wait for the previous
   deployment to show `REMOVED`, and verify `/run/hub/offline` in the maintenance
   container. This stops both the listener and backup scheduler. Take a
   verified backup of the current database. Check the mounted dataset and
   database path before continuing.
3. From the offline maintenance shell, run the v8 binary against the existing
   database. For example, on the synthetic dataset:

   ```sh
   newt-hub downgrade-v6 /data/synthetic/hub.sqlite
   ```

   The command requires exclusive SQLite access and refuses an unexpected
   version, schema, rollback journal or failed integrity check. Active file-free
   pairing, pending Merkle cutovers, committed Merkle rotations and collections
   above 200 live records block rollback.
   A committed Merkle rotation requires a Hub version that supports its roster and
   manifest. On failure,
   keep the Hub offline and investigate. Keep the database and any SQLite
   sidecars together on the same volume. SQLite may have committed changes in the WAL.
4. Deploy the approved v6 image on the same volume with the offline marker
   still present. Confirm that the v8 deployment is removed and the v6
   deployment is in maintenance. Remove `/data/control/offline`, sync the
   control directory, and redeploy v6. Verify SQLite version and integrity
   and confirm the Hub starts in `closed` mode. When authorized, run
   `newt-hub control resume-sync /data/control` and verify signed Sync reads
   and backup operation before reopening enrollment. Existing device grants and
   records survive. Readers must open a fresh pairing code after upgrading to
   v8 again.
