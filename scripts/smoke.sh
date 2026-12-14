#!/usr/bin/env bash
# End-to-end exercise using only the local binary and ordinary Unix utilities.
set -euo pipefail
umask 077
zaip=${ZAIP:-./bin/zaip}
case "$zaip" in
  /*) ;;
  */*) zaip="$PWD/$zaip" ;;
esac
tmp=$(mktemp -d "${TMPDIR:-/tmp}/zaip-smoke.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
mkdir -p logs/worker
printf 'ok\r\nneedle one\nneedle two\n' > logs/worker/agent.log
"$zaip" keygen reader.key >reader.pub
"$zaip" pack logs.zip.age logs/ --recipients-file reader.pub --json >packed.json
"$zaip" inspect logs.zip.age --json >locked.json
grep -q '"locked":true' locked.json
if grep -q 'agent.log' locked.json; then echo 'Locked archive disclosed a path' >&2; exit 1; fi

"$zaip" glob logs.zip.age 'logs/**/*.log' -i reader.key --json >paths.json
grep -q 'logs/worker/agent.log' paths.json
"$zaip" schema --json >schema.json
grep -q '"batchable":true' schema.json
"$zaip" grep logs.zip.age 'needle' --glob '**/*.log' -C1 --refs --max-output 1024 -i reader.key --json >hits.json
test "$(wc -c <hits.json)" -le 1024
grep -q '"complete":true' hits.json
grep -q '"offset":"4"' hits.json
grep -q '"before":\["ok"\]' hits.json
grep -q '"ref":"r1_' hits.json
status=0
"$zaip" grep logs.zip.age 'needle' --limit 1 -i reader.key --json >partial.json || status=$?
test "$status" -eq 3
grep -q '"complete":false' partial.json

"$zaip" blob logs.zip.age logs/worker/agent.log -i reader.key --offset 4 --length 6 --raw >found
printf needle >expected
cmp expected found
"$zaip" batch logs.zip.age -i reader.key --jsonl >batch.jsonl <<'JSONL'
{"cmd":"inspect","args":["--details"]}
{"cmd":"blob","args":["logs/worker/agent.log","--offset","4","--length","6","--plan"]}
JSONL
test "$(wc -l <batch.jsonl)" -eq 2
grep -q '"uncompressed_bytes":"26"' batch.jsonl
grep -q '"decode_bytes":"10"' batch.jsonl
"$zaip" test logs.zip.age -i reader.key --json >verified.json
"$zaip" unpack logs.zip.age -i reader.key -d extracted --json >unpacked.json
cmp logs/worker/agent.log extracted/logs/worker/agent.log
echo 'PASS  Schema, encrypted queries, bounded context, references, batch, blob, test and unpack'
