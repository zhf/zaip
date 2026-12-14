package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

func TestContractMatchReferences(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "other.zip", queryZipBytes(t, queryTestFile{"worker.log", "another file", zip.Deflate}))
	const match = "授权失败"
	put(t, "run.zip", queryZipBytes(t, queryTestFile{"worker.log", "ok\r\n>>" + match + "<<\n", zip.Deflate}))
	pub := perform(t, 0, "keygen", "reader.key")["recipient"].(string)
	perform(t, 0, "encrypt", "run.zip", "run.zip.age", "-r", pub)
	perform(t, 0, "keygen", "other.key")
	for _, archive := range []string{"run.zip", "run.zip.age"} {
		auth := []string{}
		if archive != "run.zip" {
			auth = []string{"-i", "reader.key"}
		}
		search := perform(t, 0, append([]string{"grep", archive, match, "--refs", "-C1"}, auth...)...)
		ref := search["matches"].([]any)[0].(result)["ref"].(string)
		payload, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(ref, refKind))
		if err != nil || bytes.Contains(payload, []byte("worker.log")) || bytes.Contains(payload, []byte(match)) {
			t.Fatal("unexpected reference encoding")
		}
		args := append([]string{"blob", archive, "--ref", ref}, auth...)
		data := perform(t, 0, args...)
		if data["offset"] != "6" || data["length"] != "12" || data["content"] != base64.StdEncoding.EncodeToString([]byte(match)) {
			t.Fatal(data)
		}
		var out, diag bytes.Buffer
		if status := run(append(args, "--raw"), &out, &diag); status != 0 || diag.Len() != 0 || out.String() != match {
			t.Fatal("ref raw failed", status)
		}
		if perform(t, 6, append(args, "--max-decode", "12")...)["code"] != "DECODE_LIMIT_EXCEEDED" {
			t.Fatal("ref bypassed budget")
		}
		for _, bad := range [][]string{{"--offset", "0"}, {"--length", "1"}, {"worker.log"}, {"--plan"}} {
			perform(t, 2, append(args, bad...)...)
		}
		for _, token := range []string{"invalid", ref[:15] + "!" + ref[16:], ref[:len(ref)-1]} {
			if e := perform(t, 2, append([]string{"blob", archive, "--ref", token}, auth...)...); e["code"] != "STALE_REF" {
				t.Fatal(e)
			}
		}
		if archive != "run.zip" {
			if perform(t, 4, "blob", archive, "--ref", ref)["code"] != "KEY_REQUIRED" ||
				perform(t, 4, "blob", archive, "--ref", ref, "-i", "other.key")["code"] != "AUTH_FAILED" {
				t.Fatal("ref bypassed credentials")
			}
		}
		if e := perform(t, 2, "blob", "other.zip", "--ref", ref); e["code"] != "STALE_REF" {
			t.Fatal(e)
		}
	}
}

func TestContractReferenceStaleness(t *testing.T) {
	t.Chdir(t.TempDir())
	data := queryZipBytes(t, queryTestFile{"a", "prefix hit", zip.Store}, queryTestFile{"b", "unchanged", zip.Deflate})
	put(t, "a.zip", data)
	info, err := os.Stat("a.zip")
	if err != nil {
		t.Fatal(err)
	}
	ref := perform(t, 0, "grep", "a.zip", "hit", "--refs")["matches"].([]any)[0].(result)["ref"].(string)
	offset, err := readFixtureZip(t, data).File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	data[offset+7] ^= 1
	// Keep directory metadata and file time unchanged to exercise the digest check.
	put(t, "a.zip", data)
	if err := os.Chtimes("a.zip", info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	if status := run([]string{"blob", "a.zip", "--ref", ref, "--raw"}, &out, &diag); status != 2 || out.Len() != 0 || !strings.Contains(diag.String(), "STALE_REF") {
		t.Fatal("damaged bytes returned", status, diag.String())
	}
	put(t, "a.zip", queryZipBytes(t, queryTestFile{"a", "prefix hit", zip.Store}, queryTestFile{"a", "duplicate", zip.Store}))
	if e := perform(t, 2, "blob", "a.zip", "--ref", ref); e["code"] != "STALE_REF" {
		t.Fatal(e)
	}
	dup := perform(t, 0, "grep", "a.zip", "hit", "--refs")["matches"].([]any)[0].(result)["ref"].(string)
	if e := perform(t, 2, "blob", "a.zip", "--ref", dup); e["code"] != "AMBIGUOUS_ENTRY" {
		t.Fatal(e)
	}
}

func TestReferenceRangeBinding(t *testing.T) {
	z := zipForQuery(t, queryTestFile{"a", "hit hit", zip.Store})
	v := &archiveView{z: z}
	args := queryOptions{MaxDecode: 7, Ref: v.matchRef(0, 4, []byte("hit"))}
	got, err := v.query("blob", nil, args)
	if err != nil || got.(result)["offset"] != "4" {
		t.Fatal(got, err)
	}
	for _, tok := range []string{v.matchRef(0, 5, []byte("hit")), v.matchRef(2, 0, nil), v.matchRef(0, -1, nil),
		v.matchRef(0, 0, []byte("HIT"))} {
		args.Ref = tok
		if _, err := v.query("blob", nil, args); err != staleRef {
			t.Fatalf("invalid range: %v", err)
		}
	}
}
