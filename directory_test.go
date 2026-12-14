package main

import (
	"archive/zip"
	"bytes"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestContractDirectoryPages(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "a.zip", queryZipBytes(t, queryTestFile{"logs/a", "one", zip.Store},
		queryTestFile{"elsewhere", "two", zip.Deflate}, queryTestFile{"logs/b", "three", zip.Store},
		queryTestFile{"logs/c", "four", zip.Deflate}))
	pub := perform(t, 0, "keygen", "reader.key")["recipient"].(string)
	perform(t, 0, "encrypt", "a.zip", "a.zip.age", "-r", pub)
	for _, args := range [][]string{{"ls", "a.zip", "--glob", "logs/*"}, {"glob", "a.zip.age", "logs/*", "-i", "reader.key"}} {
		want := perform(t, 0, args...)["entries"]
		first := perform(t, 3, append(args, "--limit", "1")...)
		cursor := first["next_cursor"].(string)
		if first["stop_reason"] != "result_limit" {
			t.Fatal(first)
		}
		tail := perform(t, 0, append(args, "--cursor", cursor, "--limit", "2")...)
		if tail["next_cursor"] != nil || !reflect.DeepEqual(append(first["entries"].([]any), tail["entries"].([]any)...), want) {
			t.Fatal(first, tail)
		}
		for _, stale := range [][]string{
			{"ls", "a.zip", "--glob", "*", "--cursor", cursor},
			{"glob", "a.zip", "logs/*", "--cursor", cursor},
			append(args, "--cursor", cursor+"z"),
		} {
			if err := perform(t, 2, stale...); err["code"] != "STALE_CURSOR" {
				t.Fatal(err)
			}
		}
		if args[1] == "a.zip.age" {
			perform(t, 4, "glob", "a.zip.age", "logs/*", "--cursor", cursor)
		}
	}
	page := perform(t, 3, "ls", "a.zip", "--limit", "1")
	put(t, "a.zip", queryZipBytes(t, queryTestFile{"changed", "one", zip.Store}))
	if perform(t, 2, "ls", "a.zip", "--cursor", page["next_cursor"].(string))["code"] != "STALE_CURSOR" {
		t.Fatal("cursor survived archive replacement")
	}
}

func TestDirectoryOutputRollback(t *testing.T) {
	t.Chdir(t.TempDir())
	entries := []queryTestFile{}
	for _, c := range "abcdef" {
		entries = append(entries, queryTestFile{strings.Repeat(string(c), 50), "", zip.Store})
	}
	put(t, "a.zip", queryZipBytes(t, entries...))
	want := perform(t, 0, "ls", "a.zip")["entries"]
	var got []any
	args := []string{"ls", "a.zip"}
	for i := 0; i < 6; i++ {
		var out, diag bytes.Buffer
		status := run(append(args, "--json", "--max-output", "442"), &out, &diag)
		if (status != 0 && status != 3) || out.Len() > 442 {
			t.Fatalf("unexpected page %d %v", status, out.Len())
		}
		body := perform(t, status, append(args, "--max-output", "442")...)
		got = append(got, body["entries"].([]any)...)
		if status == 0 {
			break
		}
		if body["stop_reason"] != "output_limit" {
			t.Fatal(body)
		}
		args = []string{"ls", "a.zip", "--cursor", body["next_cursor"].(string)}
	}
	if !reflect.DeepEqual(want, got) {
		t.Fatal("missing or repeated rows", got)
	}
}

func TestContractInspectDetails(t *testing.T) {
	t.Chdir(t.TempDir())
	payload := queryZipBytes(t, queryTestFile{"logs/", "", zip.Store}, queryTestFile{"logs/a", "1234", zip.Deflate}, queryTestFile{"b", "56", zip.Store})
	z := readFixtureZip(t, payload)
	off, err := z.File[1].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	payload[off] = 7 // broken entry body must not require any decompression
	put(t, "a.zip", payload)
	pub := perform(t, 0, "keygen", "reader.key")["recipient"].(string)
	perform(t, 0, "encrypt", "a.zip", "a.zip.age", "-r", pub)
	if !reflect.DeepEqual(perform(t, 0, "inspect", "a.zip.age", "--details"), perform(t, 0, "inspect", "a.zip.age")) {
		t.Fatal("locked details leaked")
	}
	for _, args := range [][]string{{"inspect", "a.zip"}, {"inspect", "a.zip.age", "-i", "reader.key"}} {
		if perform(t, 0, args...)["files"] != nil {
			t.Fatal("changed default inspection")
		}
		_, m := boundedCall(t, 0, 600, append(args, "--details")...)
		if m["scope"] != "metadata" || m["files"] != float64(2) || m["directories"] != float64(1) || m["uncompressed_bytes"] != "6" ||
			!reflect.DeepEqual(m["top_level"], []any{"logs", "b"}) || m["methods"].(result)["store"] != float64(2) {
			t.Fatal(m)
		}
	}
}

func TestInspectUntrustedSizes(t *testing.T) {
	z := zipForQuery(t, queryTestFile{"safe", "", zip.Store}, queryTestFile{"other", "", zip.Store})
	for _, f := range z.File {
		f.UncompressedSize64 = math.MaxUint64
	}
	z.File[0].Name = "../unsafe"
	z.File[1].Name = strings.Repeat("a", 257)
	view := archiveView{z: z}
	m := view.inspect(true)
	if m["uncompressed_bytes"] != "36893488147419103230" || m["unsafe_paths"] != 1 || m["top_level_truncated"] != true ||
		len(m["top_level"].([]string)) != 0 {
		t.Fatal(m)
	}
}
