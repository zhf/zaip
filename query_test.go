package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
)

type queryTestFile struct {
	name, data string
	method     uint16
}

func queryZipBytes(t *testing.T, entries ...queryTestFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, entry := range entries {
		f, err := w.CreateHeader(&zip.FileHeader{Name: entry.name, Method: entry.method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(entry.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func zipForQuery(t *testing.T, entries ...queryTestFile) *zip.Reader {
	t.Helper()
	return readFixtureZip(t, queryZipBytes(t, entries...))
}

func TestQueryGrepAndBlob(t *testing.T) {
	prefix := strings.Repeat("x", 65530) + "\r\n"
	data := prefix + "授权失败 reason\r\nlast"
	z := zipForQuery(t,
		queryTestFile{"app/deep/run.log", data, zip.Deflate},
		queryTestFile{"extra.log", "授权失败", zip.Store},
		queryTestFile{"app/data.bin", "\x00\xff", zip.Store},
	)
	q := queryOptions{Glob: "app/**/*.log", Limit: 10, MaxDecode: int64(len(data))}
	r, err := query(z, "grep", []string{"^授权失败"}, q)
	if err != nil {
		t.Fatal(err)
	}
	result := r.(map[string]any)
	hits := result["matches"].([]map[string]any)
	if result["complete"] != true || len(hits) != 1 {
		t.Fatalf("unexpected result %#v", r)
	}
	if h := hits[0]; h["path"] != "app/deep/run.log" || h["line"] != 2 || h["offset"] != "65532" || h["length"] != "12" {
		t.Fatalf("unexpected hit %#v", h)
	}
	q.Glob, q.Offset, q.Length, q.Raw = "", 65532, 12, true
	r, err = query(z, "blob", []string{"app/deep/run.log"}, q)
	if err != nil || string(r.([]byte)) != "授权失败" {
		t.Fatalf("blob result %v, %v", r, err)
	}

	q.Offset, q.Length, q.Raw = 0, 4, false
	r, err = query(z, "blob", []string{"app/data.bin"}, q)
	if err != nil {
		t.Fatal(err)
	}
	b := r.(map[string]any)
	raw := []byte{0, 255}
	if b["length"] != "2" || b["eof"] != true || b["content"] != base64.StdEncoding.EncodeToString(raw) || b["sha256"] != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatalf("unexpected binary result %#v", b)
	}
}

func TestQueryBudgets(t *testing.T) {
	z := zipForQuery(t, queryTestFile{"a", "abcde\n", zip.Deflate}, queryTestFile{"b", "abcde\n", zip.Store})
	q := queryOptions{Limit: 1, MaxDecode: 3}
	for _, c := range []struct {
		cmd  string
		args []string
		want string
	}{
		{"ls", nil, "result_limit"},
		{"glob", []string{"*"}, "result_limit"},
		{"grep", []string{"^abc$"}, "decode_limit"},
	} {
		r, err := query(z, c.cmd, c.args, q)
		if err != nil {
			t.Fatal(err)
		}
		result := r.(map[string]any)
		if result["complete"] != false || result["stop_reason"] != c.want {
			t.Fatalf("expected partial result, got %#v", r)
		}
		if c.cmd == "grep" && len(result["matches"].([]map[string]any)) != 0 {
			t.Fatalf("matched a partial line %#v", result)
		}
	}
	q.Offset, q.Length, q.Raw = 4, 2, true
	if _, err := query(z, "blob", []string{"a"}, q); err == nil || err.Error() != "DECODE_LIMIT_EXCEEDED" {
		t.Fatalf("unexpected error for over-budget sequential read %v", err)
	}
	r, err := query(z, "blob", []string{"b"}, q)
	if err != nil || string(r.([]byte)) != "e\n" {
		t.Fatalf("short direct read failed %v, %v", r, err)
	}
}

func TestQuerySkippedAndAmbiguous(t *testing.T) {
	z := zipForQuery(t,
		queryTestFile{"dir/huge.log", strings.Repeat("a", 1<<20) + "abc", zip.Deflate},
		queryTestFile{"dir/b.bin", "\x00", zip.Store},
		queryTestFile{"same", "abc", zip.Deflate},
		queryTestFile{"same", "xyz", zip.Deflate},
	)
	q := queryOptions{Limit: 50, MaxDecode: 4 << 20}
	r, err := query(z, "grep", []string{"abc"}, q)
	if err != nil {
		t.Fatal(err)
	}
	result := r.(map[string]any)
	if result["complete"] != false || result["skipped_entries"] != 2 || len(result["matches"].([]map[string]any)) != 1 {
		t.Fatalf("unexpected incomplete result %#v", r)
	}
	for _, c := range []struct{ cmd, arg string }{
		{"blob", "same"}, {"blob", "missing"}, {"blob", "../a"}, {"blob", "a\\b"},
		{"glob", "["}, {"grep", "["},
	} {
		if _, err := query(z, c.cmd, []string{c.arg}, q); err == nil {
			t.Fatalf("accepted %s %q", c.cmd, c.arg)
		}
	}
}

func TestBlobPlanDamagedDeflate(t *testing.T) {
	data := queryZipBytes(t, queryTestFile{"log", "0123456789abcdef", zip.Deflate})
	z := readFixtureZip(t, data)
	start, err := z.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	data[start] = 0x07 // Reserved Deflate block type. Leave the ZIP headers intact.
	q := queryOptions{Plan: true, Offset: 12, Length: 4, MaxDecode: 16}
	got, err := queryBlob(z, "log", q)
	if err != nil || got.(result)["decode_bytes"] != "16" {
		t.Fatalf("metadata plan failed: %v, %v", got, err)
	}
	q.Plan = false
	if _, err := queryBlob(z, "log", q); err == nil {
		t.Fatal("read succeeded despite damaged Deflate payload")
	}
}

func TestBlobPlanStoreHeaderOnly(t *testing.T) {
	data := queryZipBytes(t, queryTestFile{"log", "stored data", zip.Store})
	src := bytes.NewReader(data)
	z, err := zip.NewReader(src, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	start, err := z.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	// After loading the directory, make only the local header readable.
	src.Reset(data[:start])
	q := queryOptions{Plan: true, Offset: 7, Length: 4, MaxDecode: 4}
	got, err := queryBlob(z, "log", q)
	if err != nil || got.(result)["access"] != "direct" {
		t.Fatalf("expected a direct plan from headers alone: %v, %v", got, err)
	}
	q.Plan = false
	if _, err := queryBlob(z, "log", q); err == nil {
		t.Fatal("read succeeded without the stored payload")
	}
}

func TestBlobPlanSizeChecks(t *testing.T) {
	z := zipForQuery(t, queryTestFile{"log", "abc", zip.Deflate}, queryTestFile{"stored", "abc", zip.Store})
	q := queryOptions{Plan: true, Offset: math.MaxInt64 - 2, Length: 8, MaxDecode: math.MaxInt64 - 1}
	z.File[0].UncompressedSize64 = math.MaxInt64
	got, err := queryBlob(z, "log", q)
	if err != nil {
		t.Fatal(err)
	}
	plan := got.(result)
	if plan["length"] != "2" || plan["decode_bytes"] != "9223372036854775807" || plan["fits_budget"] != false {
		t.Fatalf("unexpected plan at signed ZIP64 limit: %v", plan)
	}
	q.Offset = 0
	z.File[0].UncompressedSize64++
	z.File[1].CompressedSize64++
	for _, planning := range []bool{true, false} {
		q.Plan = planning
		if _, err := queryBlob(z, "log", q); err == nil || classify(err).code != "BAD_QUERY" {
			t.Fatalf("unrepresentable ZIP64 size: %v", err)
		}
		if _, err := queryBlob(z, "stored", q); !errors.Is(err, zip.ErrFormat) {
			t.Fatalf("mismatched Store sizes: %v", err)
		}
	}
}
