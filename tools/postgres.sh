#!/bin/sh
# Export the pinned PostgreSQL 17 test binaries (the Dockerfile's postgres
# stage) to .tools/postgres, where the storage tests and tools/check.py find
# them. Hosts that already have PostgreSQL 17 can set NEWT_HUB_PG_BIN to its
# bin directory instead.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
out=$root/.tools/postgres
rm -rf "$out.partial"
docker build --target postgres-dist --output "type=local,dest=$out.partial" "$root"
rm -rf "$out"
mv "$out.partial" "$out"
"$out/bin/postgres" --version
