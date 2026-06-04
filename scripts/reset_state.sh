#!/usr/bin/env bash
# Wipe run artefacts (findings + checkpoint DB) so a fresh pentest run starts clean.
set -euo pipefail

cd "$(dirname "$0")/.."

echo "[reset] removing findings/*"
rm -rf findings
mkdir -p findings

echo "[reset] removing pentest.db"
rm -f pentest.db pentest.db-journal pentest.db-wal pentest.db-shm

echo "[reset] done."
