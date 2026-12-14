package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"testing"
)

func boundedCall(t *testing.T, status, limit int, args ...string) ([]byte, result) {
	t.Helper()
	var out, diag bytes.Buffer
	if limit > 0 {
		args = append(args, "--max-output", strconv.Itoa(limit))
	}
	got := run(append(args, "--json"), &out, &diag)
	var envelope result
	if got != status || diag.Len() != 0 || (limit >= minOutput && out.Len() > limit) ||
		!bytes.HasSuffix(out.Bytes(), []byte("\n")) || bytes.Count(out.Bytes(), []byte("\n")) != 1 ||
		json.Unmarshal(out.Bytes(), &envelope) != nil || envelope["schema"] != "zaip.v1" ||
		envelope["complete"] != (status == 0) || envelope["ok"] != (status == 0 || status == 3) {
		t.Fatalf("limit %d: got exit %d, %d bytes, %q, %q", limit, got, out.Len(), out.String(), diag.String())
	}
	if status == 0 || status == 3 {
		return out.Bytes(), envelope["data"].(result)
	}
	return out.Bytes(), envelope["error"].(result)
}

func TestContractMaxOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	name := "a\"<&>\t中"
	put(t, "a.zip", queryZipBytes(t,
		queryTestFile{name, "hit <\t&\"中\nhit " + strings.Repeat(">", 200), zip.Deflate},
		queryTestFile{strings.Repeat("b", 400), "hit", zip.Store}))
	pub := perform(t, 0, "keygen", "reader.key")["recipient"].(string)
	perform(t, 0, "encrypt", "a.zip", "a.zip.age", "-r", pub)
	for _, archive := range []string{"a.zip", "a.zip.age"} {
		for _, args := range [][]string{
			{"ls", archive}, {"glob", archive, "*"}, {"grep", archive, "hit"},
			{"blob", archive, name, "--length", "7"}, {"blob", archive, name, "--plan"},
		} {
			if archive == "a.zip.age" {
				args = append(args, "-i", "reader.key")
			}
			full, _ := boundedCall(t, 0, 0, args...)
			exact, _ := boundedCall(t, 0, len(full), args...)
			if !bytes.Equal(exact, full) {
				t.Fatalf("exact bound changed %s", args[0])
			}
			if args[0] == "blob" {
				_, failure := boundedCall(t, 6, len(full)-1, args...)
				if failure["code"] != "OUTPUT_LIMIT_EXCEEDED" {
					t.Fatal(failure)
				}
				continue
			}
			_, body := boundedCall(t, 3, 512, args...)
			field := "entries"
			if args[0] == "grep" {
				field = "matches"
			}
			rows := body[field].([]any)
			if body["stop_reason"] != "output_limit" || len(rows) != 1 || rows[0].(result)["path"] != name {
				t.Fatal(body)
			}
		}
	}
	_, e := boundedCall(t, 4, minOutput, "ls", "a.zip.age")
	if e["code"] != "KEY_REQUIRED" {
		t.Fatal(e)
	}
	boundedCall(t, 2, minOutput-1, "ls", "missing.zip")
	boundedCall(t, 2, minOutput, "grep", "a.zip", "hit", "--unknown")
	boundedCall(t, 6, minOutput, "inspect", "a.zip")
	var out, diag bytes.Buffer
	if run([]string{"ls", "a.zip", "--max-output", "300"}, &out, &diag) != 2 || out.Len() != 0 {
		t.Fatal("accepted --max-output without --json")
	}
}

func TestOutputLimitBeforeDecode(t *testing.T) {
	z := zipForQuery(t, queryTestFile{"log", "example", zip.Deflate})
	z.RegisterDecompressor(zip.Deflate, func(io.Reader) io.ReadCloser {
		t.Fatal("decoder opened for an impossible limit")
		return nil
	})
	for _, cmd := range []string{"grep", "blob"} {
		_, err := query(z, cmd, []string{"log"}, queryOptions{MaxDecode: 20, MaxOutput: minOutput, Length: 7, Limit: 1})
		if err != outputLimit {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
}
