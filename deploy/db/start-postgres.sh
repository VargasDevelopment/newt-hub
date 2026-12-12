#!/bin/bash
set -euo pipefail

# A failed init script leaves PG_VERSION behind. Check the secrets before
# initdb so a missing variable can be fixed and the container restarted.
if [[ ! -s "$PGDATA/PG_VERSION" ]]; then
    : "${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD}" "${HUB_OWNER_PASSWORD:?set HUB_OWNER_PASSWORD}"
    : "${HUB_APP_PASSWORD:?set HUB_APP_PASSWORD}" "${HUB_BACKUP_PASSWORD:?set HUB_BACKUP_PASSWORD}"
fi
exec docker-entrypoint.sh "$@"
