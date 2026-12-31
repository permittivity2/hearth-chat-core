#!/bin/bash
# A reproducible zip of everything under DIR: sorted entries, one fixed timestamp (SOURCE_DATE_EPOCH) in UTC, files
# 0644 and directories 0755, no extra attributes (Info-ZIP -X), no directory entries (-D). Linux and macOS alike.
#   SOURCE_DATE_EPOCH=... tools/rzip.sh DIR OUT.zip
set -euo pipefail
DIR=${1:?DIR}
OUT=${2:?OUT.zip}
: "${SOURCE_DATE_EPOCH:?set SOURCE_DATE_EPOCH (the commit time: git log -1 --format=%ct)}"
export TZ=UTC
if date -u -d "@0" +%Y >/dev/null 2>&1; then
  STAMP=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)
else
  STAMP=$(date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)
fi
case "$OUT" in /*) ;; *) OUT="$(pwd)/$OUT" ;; esac
find "$DIR" -type d -exec chmod 0755 {} +
find "$DIR" -type f -exec chmod 0644 {} +
find "$DIR" -exec touch -h -t "$STAMP" {} +
rm -f "$OUT"
(cd "$DIR" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | zip -X -D -q -9 "$OUT" -@)
