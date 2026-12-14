#!/usr/bin/env bash
# Opt-in. A sparse file still requires reading and decoding 4 GiB.
set -euo pipefail
umask 077
zaip=${ZAIP:-./bin/zaip}
case "$zaip" in
  /*) ;;
  */*) zaip="$PWD/$zaip" ;;
esac
tmp=$(mktemp -d "${TMPDIR:-/tmp}/zaip-zip64.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
printf zaip-zip64 >expected
# Leave a hole, followed by ten non-zero bytes beyond the unsigned 32-bit range.
dd if=expected of=sparse.bin bs=1048576 seek=4096 2>/dev/null
test "$(wc -c < sparse.bin)" -eq 4294967306
"$zaip" keygen reader.key >reader.pub
"$zaip" pack large.zip.age sparse.bin -R reader.pub --json >packed.json
"$zaip" ls large.zip.age -i reader.key --json >list.json
grep -q '"size":"4294967306"' list.json
"$zaip" test large.zip.age -i reader.key --json >verified.json
blob=("$zaip" blob large.zip.age sparse.bin -i reader.key --offset 4294967296
  --length 10 --max-decode 4294967306)
"${blob[@]}" --plan --json >plan.json
grep -q '"encrypted":true' plan.json
grep -q '"scope":"metadata"' plan.json
grep -q '"offset":"4294967296"' plan.json
grep -q '"length":"10"' plan.json
grep -q '"access":"sequential"' plan.json
grep -q '"decode_bytes":"4294967306"' plan.json
grep -q '"max_decode":"4294967306"' plan.json
grep -q '"fits_budget":true' plan.json
"${blob[@]}" --raw >actual
cmp expected actual
echo 'PASS  Encrypted ZIP64, 4 GiB boundary, decode plan and exact ten-byte recovery'
