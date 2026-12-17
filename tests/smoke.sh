#!/bin/sh
set -eu
BIN=${1:-./thmark}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
printf 'THREESCORE test payload\n' > "$TMP/sample.bin"
"$BIN" mark "$TMP/sample.bin" >/dev/null
[ -s "$TMP/sample.bin.threescore.png" ]
"$BIN" verify "$TMP/sample.bin" >/dev/null
cp "$TMP/sample.bin" "$TMP/renamed.bin"
"$BIN" verify "$TMP/renamed.bin" "$TMP/sample.bin.threescore.png" >/dev/null
printf 'tamper' >> "$TMP/sample.bin"
if "$BIN" verify "$TMP/sample.bin" >/dev/null 2>&1; then
  echo 'tampered artifact unexpectedly verified' >&2; exit 1
fi
cp "$TMP/sample.bin.threescore.png" "$TMP/corrupt.png"
printf '\001' | dd of="$TMP/corrupt.png" bs=1 seek=50 conv=notrunc 2>/dev/null
if "$BIN" verify "$TMP/renamed.bin" "$TMP/corrupt.png" >/dev/null 2>&1; then
  echo 'corrupt seal unexpectedly verified' >&2; exit 1
fi
echo 'THREESCORE smoke tests passed'
