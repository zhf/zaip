package main

import (
	"archive/zip"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestContractGrepContext(t *testing.T) {
	t.Chdir(t.TempDir())
	const lines = "hit一\r\n二 hit\r\n\r\nlast hit"
	put(t, "log.zip", queryZipBytes(t, queryTestFile{"log", lines, zip.Deflate}, queryTestFile{"more", "hit", zip.Store}))
	pub := perform(t, 0, "keygen", "reader.key")["recipient"].(string)
	perform(t, 0, "encrypt", "log.zip", "log.zip.age", "-r", pub)
	for _, args := range [][]string{{"grep", "log.zip", "hit"}, {"grep", "log.zip.age", "hit", "-i", "reader.key"}} {
		got := perform(t, 0, append(args, "-C", "2")...)
		hits := got["matches"].([]any)
		plain := perform(t, 0, append(args, "--context", "0")...)["matches"].([]any)
		if len(hits) != 4 || len(plain) != len(hits) {
			t.Fatal(got)
		}
		for i, want := range []struct {
			before, after []any
			offset        int
		}{
			{[]any{}, []any{"二 hit", ""}, 0},
			{[]any{"hit一"}, []any{"", "last hit"}, len("hit一\r\n二 ")},
			{[]any{"二 hit", ""}, []any{}, len(lines) - 3},
			{[]any{}, []any{}, 0},
		} {
			hit := hits[i].(result)
			if !reflect.DeepEqual(hit["before"], want.before) || !reflect.DeepEqual(hit["after"], want.after) ||
				hit["context_truncated"] != false || hit["offset"] != strconv.Itoa(want.offset) {
				t.Fatalf("%d: %v", i, hit)
			}
			for _, key := range []string{"before", "after", "context_truncated"} {
				delete(hit, key)
			}
			if !reflect.DeepEqual(hit, plain[i]) {
				t.Fatal("context changed hit", hit, plain[i])
			}
		}
		p := perform(t, 3, append(args, "-C1", "--limit", "1")...)
		if p["stop_reason"] != "result_limit" || !reflect.DeepEqual(p["matches"].([]any)[0].(result)["after"], []any{"二 hit"}) {
			t.Fatal(p)
		}
		_, partial := boundedCall(t, 3, 430, append(args, "-C2")...)
		if partial["stop_reason"] != "output_limit" || len(partial["matches"].([]any)) != 1 {
			t.Fatal(partial)
		}
	}
	for _, n := range []string{"-1", "33"} {
		perform(t, 2, "grep", "log.zip", "hit", "-C", n)
	}
}

func TestGrepInterruptedContext(t *testing.T) {
	for _, tc := range []struct {
		tail   string
		budget int64
		reason string
	}{
		{"partial line\n", 8, "decode_limit"},
		{"\x00\n", 64, "skipped_entries"},
		{strings.Repeat("a", 1<<20+1), 2 << 20, "skipped_entries"},
		{strings.Repeat("中", 180), 2000, ""},
	} {
		z := zipForQuery(t, queryTestFile{"log", "hit\n" + tc.tail, zip.Deflate})
		data, err := query(z, "grep", []string{"hit"}, queryOptions{Limit: 10, Context: 1, MaxDecode: tc.budget})
		if err != nil {
			t.Fatal(err)
		}
		body := data.(result)
		reason, _ := body["stop_reason"].(string)
		hit := body["matches"].([]result)[0]
		after := hit["after"].([]string)
		if reason != tc.reason || body["complete"] != (tc.reason == "") || hit["context_truncated"] != true ||
			(tc.reason != "" && len(after) != 0) || (tc.reason == "" && (len(after) != 1 || !utf8.ValidString(after[0]) || len(after[0]) != 510)) {
			t.Fatal(body)
		}
	}
}
