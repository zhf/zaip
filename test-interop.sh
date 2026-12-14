#!/usr/bin/env bash
# Run from the project root with age, age-keygen, zip and unzip on PATH.
set -euo pipefail
umask 077

zaip=${ZAIP:-./zaip}
case "$zaip" in
    /*) ;;
    */*) zaip=$PWD/$zaip ;;
esac
for tool in "$zaip" age age-keygen zip unzip; do
    command -v "$tool" >/dev/null || { echo "Missing $tool" >&2; exit 1; }
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/zaip-interop.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
mkdir notes
printf 'needle in an encrypted archive\n' > notes/private-marker.txt

# A zaip identity and archive must work in the standalone age and unzip CLIs.
"$zaip" keygen agent.key >public.txt
age-keygen -y agent.key >derived.txt
cmp public.txt derived.txt
"$zaip" pack sealed.zip.age notes/ --recipients-file public.txt --json >pack.json
"$zaip" inspect sealed.zip.age --json >locked.json
grep -Eq '"locked"[[:space:]]*:[[:space:]]*true' locked.json
if grep -Eq 'private-marker|needle|AGE-SECRET-KEY' locked.json; then
    echo 'Locked inspection exposed private data' >&2
    exit 1
fi
"$zaip" test sealed.zip.age --identity agent.key --json >verified.json
age -d -i agent.key -o opened.zip sealed.zip.age
unzip -tqq opened.zip
unzip -p opened.zip notes/private-marker.txt >actual.txt
cmp notes/private-marker.txt actual.txt

# Read a ZIP produced and encrypted entirely outside zaip.
age-keygen -o external.key 2>keygen.log
age-keygen -y external.key >external.pub
zip -q file.zip notes/private-marker.txt
age -R external.pub -o external.zip.age file.zip
"$zaip" grep external.zip.age needle --identity external.key --json >matches.json
grep -q 'private-marker.txt' matches.json
grep -q 'needle' matches.json
"$zaip" unpack external.zip.age -d freshdir --identity external.key >unpack.log
cmp notes/private-marker.txt freshdir/notes/private-marker.txt
"$zaip" decrypt external.zip.age result.zip --identity external.key >decrypt.log
cmp file.zip result.zip

# Re-wrapping preserves every byte of the original ZIP.
"$zaip" encrypt file.zip wrapped.zip.age --recipient "$(cat external.pub)" >encrypt.log
age -d -i external.key -o original.zip wrapped.zip.age
cmp file.zip original.zip
if "$zaip" decrypt wrapped.zip.age denied.zip --identity agent.key --json >denied.json 2>denied.log; then
    echo 'An unrelated identity unexpectedly decrypted the archive' >&2
    exit 1
fi
test ! -e denied.zip
echo 'zaip, age and Info-ZIP interoperability checks passed'
