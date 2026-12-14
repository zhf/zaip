package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"testing"
)

// Exercise the same JSON and exit-status boundary an agent consumes.
func perform(t *testing.T, want int, args ...string) map[string]any {
	t.Helper()
	var out, diag bytes.Buffer
	status := run(append(args, "--json"), &out, &diag)
	if bytes.Contains(out.Bytes(), []byte("AGE-SECRET-KEY-")) || bytes.Contains(diag.Bytes(), []byte("AGE-SECRET-KEY-")) {
		t.Fatal("private key leaked")
	}
	var reply map[string]any
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil || status != want || diag.Len() != 0 {
		t.Fatalf("%s: exit %d (want %d), stdout %q, stderr %q", args[0], status, want, out.String(), diag.String())
	}
	success := status == 0 || status == 3
	if reply["schema"] != "zaip.v1" || reply["ok"] != success || reply["complete"] != (status == 0) {
		t.Fatalf("%s: inconsistent status %d and envelope %v", args[0], status, reply)
	}
	payload, other := "data", "error"
	if !success {
		payload, other = other, payload
	}
	body, ok := reply[payload].(map[string]any)
	if !ok || reply[other] != nil {
		t.Fatalf("%s: expected %s in %v", args[0], payload, reply)
	}
	return body
}

func TestContractQueryCoverage(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "log.txt", []byte("ok\nerror A\nerror B\n"))
	perform(t, 0, "pack", "run.zip", "log.txt")
	for _, tc := range []struct {
		pattern      string
		options      []string
		status, hits int
		reason       string
	}{
		{"absent", nil, 0, 0, ""},
		{"error", []string{"--max-decode", "3"}, 3, 0, "decode_limit"},
		{"error", []string{"--limit", "1"}, 3, 1, "result_limit"},
	} {
		args := append([]string{"grep", "run.zip", tc.pattern}, tc.options...)
		data := perform(t, tc.status, args...)
		hits, ok := data["matches"].([]any)
		reason, _ := data["stop_reason"].(string)
		if !ok || len(hits) != tc.hits || reason != tc.reason {
			t.Fatalf("%v: unexpected coverage %v", args, data)
		}
	}
}

func TestContractGrepToBlob(t *testing.T) {
	t.Chdir(t.TempDir())
	const prefix, target = "开始\r\nstatus 🔎 ", "授权失败"
	put(t, "worker.log", []byte(prefix+target+"\r\n"))
	perform(t, 0, "pack", "run.zip", "worker.log")
	pub := perform(t, 0, "keygen", "agent.key")["recipient"].(string)
	perform(t, 0, "encrypt", "run.zip", "run.zip.age", "-r", pub)

	for _, archive := range []string{"run.zip", "run.zip.age"} {
		encrypted := archive == "run.zip.age"
		var auth []string
		if encrypted {
			auth = []string{"--identity", "agent.key"}
		}
		search := perform(t, 0, append([]string{"grep", archive, target, "--glob", "*.log"}, auth...)...)
		hits, ok := search["matches"].([]any)
		if !ok || len(hits) != 1 || search["encrypted"] != encrypted {
			t.Fatalf("%s: unexpected search %v", archive, search)
		}
		hit := hits[0].(map[string]any)
		if hit["line"] != float64(2) || hit["offset"] != strconv.Itoa(len(prefix)) || hit["length"] != strconv.Itoa(len(target)) {
			t.Fatalf("%s: invalid byte range %v", archive, hit)
		}

		// Pass the machine-readable hit directly into blob without recalculating positions.
		args := []string{"blob", archive, hit["path"].(string), "--offset", hit["offset"].(string), "--length", hit["length"].(string)}
		blob := perform(t, 0, append(args, auth...)...)
		if blob["encoding"] != "base64" || blob["content"] != base64.StdEncoding.EncodeToString([]byte(target)) || blob["encrypted"] != encrypted {
			t.Fatalf("%s: unexpected blob %v", archive, blob)
		}
	}
}

func TestContractBlobPlan(t *testing.T) {
	t.Chdir(t.TempDir())
	const contents = "0123456789abcdef"
	put(t, "run.zip", queryZipBytes(t, queryTestFile{"stored", contents, zip.Store}, queryTestFile{"log", contents, zip.Deflate}))
	pub := perform(t, 0, "keygen", "reader.key")["recipient"].(string)
	perform(t, 0, "encrypt", "run.zip", "run.zip.age", "-r", pub)
	for _, archive := range []string{"run.zip", "run.zip.age"} {
		encrypted := archive == "run.zip.age"
		for _, tc := range []struct {
			path, access           string
			offset, length, budget int
			actual, cost           int
		}{
			{"stored", "direct", 12, 4, 4, 4, 4},
			{"stored", "direct", 12, 4, 3, 4, 4},
			{"log", "sequential", 3, 1, 3, 1, 4},
			{"log", "sequential", 12, 4, 4, 4, 16},
			{"log", "sequential", 14, 8, 16, 2, 16},
			{"log", "sequential", 16, 1, 1, 0, 0},
			{"log", "sequential", 1, 0, 1, 0, 0},
			{"stored", "direct", 1, 0, 1, 0, 0},
		} {
			args := []string{"blob", archive, tc.path, "--offset", strconv.Itoa(tc.offset),
				"--length", strconv.Itoa(tc.length), "--max-decode", strconv.Itoa(tc.budget)}
			if encrypted {
				args = append(args, "-i", "reader.key")
			}
			want := result{
				"path": tc.path, "offset": strconv.Itoa(tc.offset), "length": strconv.Itoa(tc.actual),
				"access": tc.access, "decode_bytes": strconv.Itoa(tc.cost), "max_decode": strconv.Itoa(tc.budget),
				"fits_budget": tc.cost <= tc.budget, "encrypted": encrypted, "scope": "metadata",
			}
			if got := perform(t, 0, append(args, "--plan")...); !maps.Equal(got, want) {
				t.Fatalf("%v: plan %v, want %v", args, got, want)
			}
			if tc.cost > tc.budget {
				if refusal := perform(t, 6, args...); refusal["code"] != "DECODE_LIMIT_EXCEEDED" {
					t.Fatalf("%v: unexpected refusal %v", args, refusal)
				}
				continue
			}
			slice := []byte(contents[tc.offset : tc.offset+tc.actual])
			want = result{
				"path": tc.path, "offset": strconv.Itoa(tc.offset), "length": strconv.Itoa(tc.actual),
				"encoding": "base64", "content": base64.StdEncoding.EncodeToString(slice),
				"sha256": fmt.Sprintf("%x", sha256.Sum256(slice)), "eof": tc.offset+tc.actual == len(contents),
				"encrypted": encrypted, "scope": "accessed_data",
			}
			if got := perform(t, 0, args...); !maps.Equal(got, want) {
				t.Fatalf("%v: blob %v, want %v", args, got, want)
			}
		}
	}
	defaults := perform(t, 0, "blob", "run.zip", "log", "--plan")
	if defaults["offset"] != "0" || defaults["length"] != "16" || defaults["max_decode"] != "67108864" {
		t.Fatalf("unexpected plan defaults %v", defaults)
	}
	locked := perform(t, 4, "blob", "run.zip.age", "log", "--plan")
	if !maps.Equal(locked, result{"code": "KEY_REQUIRED", "message": needKey.msg}) {
		t.Fatalf("unexpected locked plan response %v", locked)
	}
}

func TestContractBlobPlanErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "run.zip", queryZipBytes(t, queryTestFile{"log", "abc", zip.Deflate},
		queryTestFile{"dup", "x", zip.Store}, queryTestFile{"dup", "y", zip.Deflate}))
	for _, tc := range []struct {
		path   string
		flags  []string
		status int
		code   string
	}{
		{"missing", nil, 1, "ENTRY_NOT_FOUND"},
		{"dup", nil, 2, "AMBIGUOUS_ENTRY"},
		{"../log", nil, 2, "BAD_QUERY"},
		{"log", []string{"--offset", "4"}, 2, "BAD_QUERY"},
		{"log", []string{"--offset", "-1"}, 2, "USAGE"},
		{"log", []string{"--length", "-1"}, 2, "USAGE"},
		{"log", []string{"--length", "1048577"}, 2, "USAGE"},
		{"log", []string{"--max-decode", "0"}, 2, "USAGE"},
	} {
		args := append([]string{"blob", "run.zip", tc.path}, tc.flags...)
		read := perform(t, tc.status, args...)
		plan := perform(t, tc.status, append(args, "--plan")...)
		if read["code"] != tc.code || !maps.Equal(plan, read) {
			t.Fatalf("%v: plan %v, read %v", args, plan, read)
		}
	}
	if got := perform(t, 2, "grep", "run.zip", "a", "--plan"); got["code"] != "USAGE" {
		t.Fatalf("unexpected grep error %v", got)
	}
	// Omit --json here so the independent --json/--raw conflict cannot mask a bug.
	var out, diag bytes.Buffer
	if status := run([]string{"blob", "run.zip", "log", "--plan", "--raw"}, &out, &diag); status != 2 || out.Len() != 0 || !bytes.Contains(diag.Bytes(), []byte("USAGE")) {
		t.Fatalf("plan with raw: exit %d, stdout %q, stderr %q", status, out.String(), diag.String())
	}
}
