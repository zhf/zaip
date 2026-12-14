package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
)

func runBatch(t *testing.T, input string, stdout, stderr io.Writer, args ...string) int {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "requests")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.WriteString(input); err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old }()
	return run(append([]string{"batch"}, args...), stdout, stderr)
}

func batchCall(t *testing.T, want int, input string, args ...string) []result {
	t.Helper()
	var out, diag bytes.Buffer
	if got := runBatch(t, input, &out, &diag, args...); got != want || diag.Len() != 0 {
		t.Fatalf("batch exit %d want %d: stdout %q, stderr %q", got, want, out.String(), diag.String())
	}
	var replies []result
	for out.Len() > 0 {
		line, err := out.ReadBytes('\n')
		var reply result
		if err != nil || json.Unmarshal(line, &reply) != nil || reply["schema"] != "zaip.v1" {
			t.Fatalf("invalid JSONL: %q", line)
		}
		replies = append(replies, reply)
	}
	return replies
}

func TestContractBatch(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "log.zip", queryZipBytes(t, queryTestFile{"log", "one\ntwo", zip.Deflate}))
	pub := perform(t, 0, "keygen", "reader.key")["recipient"].(string)
	perform(t, 0, "encrypt", "log.zip", "log.zip.age", "-r", pub)
	const input = `{"id":"first","cmd":"blob","args":["log","--length","3"]}
{"cmd":"blob","args":["missing"]}
{"id":"last","cmd":"blob","args":["log","--offset","4"]}`
	for _, args := range [][]string{{"log.zip"}, {"log.zip.age", "--jsonl", "-i", "reader.key"}} {
		r := batchCall(t, 3, input, args...)
		if len(r) != 3 || r[0]["id"] != "first" || r[1]["id"] != "2" || r[2]["id"] != "last" ||
			r[0]["data"].(result)["content"] != "b25l" || r[1]["error"].(result)["code"] != "ENTRY_NOT_FOUND" ||
			r[2]["data"].(result)["content"] != "dHdv" || r[2]["data"].(result)["encrypted"] != (args[0] == "log.zip.age") {
			t.Fatal(r)
		}
	}
	if e := batchCall(t, 4, input, "log.zip.age"); len(e) != 1 || e[0]["error"].(result)["code"] != "KEY_REQUIRED" {
		t.Fatal(e)
	}
	for _, flag := range [][]string{{"--passphrase-fd", "0"}, {"--max-requests", "1001"}, {"--json"}, {"--max-output", "199"}} {
		batchCall(t, 2, input, append([]string{"log.zip"}, flag...)...)
	}
}

func TestBatchReadOnlyAndMalformed(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "log.zip", queryZipBytes(t, queryTestFile{"log", "hit", zip.Store}))
	const invalid = `{"cmd":"unpack","args":["-d","unsafe"]}
invalid json
{"cmd":"batch"}
{"cmd":"blob","args":["log","--raw"]}
{"cmd":"ls","args":["other.zip"]}
{"cmd":"ls","args":["--identity","reader.key"]}
{"cmd":"ls","args":["--passphrase-fd","0"]}
{"cmd":"ls","args":["--json=false"]}
{"cmd":"inspect","extra":1}
{"cmd":"inspect"}{}
{"id":"bad id","cmd":"inspect"}
{"cmd":"inspect"}
`
	r := batchCall(t, 3, invalid, "log.zip")
	if len(r) != 12 || r[11]["ok"] != true {
		t.Fatal(r)
	}
	for i, reply := range r[:11] {
		if reply["id"] != strconv.Itoa(i+1) || reply["error"].(result)["code"] != "USAGE" {
			t.Fatal(reply)
		}
	}
	mustBeAbsent(t, "unsafe")
}

func TestBatchBudgets(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "log.zip", queryZipBytes(t, queryTestFile{"log", "one\ntwo", zip.Deflate}))
	const input = `{"cmd":"blob","args":["log","--plan"]}
{"cmd":"blob","args":["log","--offset","4","--max-decode","6"]}
{"cmd":"blob","args":["log","--offset","4","--length","1"]}
{"cmd":"grep","args":["two","--max-decode","100"]}
{"cmd":"blob","args":["log","--length","1"]}
{"cmd":"ls"}
`
	r := batchCall(t, 3, input, "log.zip", "--max-decode", "7")
	if len(r) != 6 || r[0]["data"].(result)["fits_budget"] != true || r[1]["error"].(result)["code"] != "DECODE_LIMIT_EXCEEDED" ||
		r[2]["ok"] != true || r[3]["data"].(result)["stop_reason"] != "decode_limit" || r[3]["data"].(result)["decoded_bytes"] != "2" ||
		r[4]["error"].(result)["code"] != "DECODE_LIMIT_EXCEEDED" || r[5]["ok"] != true {
		t.Fatal(r)
	}
	r = batchCall(t, 6, input, "log.zip", "--max-requests", "2")
	if len(r) != 3 || r[2]["error"].(result)["code"] != "BATCH_LIMIT_EXCEEDED" {
		t.Fatal(r)
	}
	r = batchCall(t, 6, strings.Repeat("a", maxRequestLine)+"\n"+input, "log.zip")
	if len(r) != 1 || r[0]["error"].(result)["code"] != "BATCH_LIMIT_EXCEEDED" {
		t.Fatal(r)
	}
	r = batchCall(t, 3, "{\"cmd\":\"blob\",\"args\":[\"log\",\"--max-output\",\"200\"]}\n", "log.zip")
	if r[0]["error"].(result)["code"] != "OUTPUT_LIMIT_EXCEEDED" {
		t.Fatal(r)
	}

	a := archiveView{z: zipForQuery(t, queryTestFile{"log", "data", zip.Store})}
	limits := options{maxRequests: 3, queryOptions: queryOptions{MaxOutput: 300, MaxDecode: 20}}
	var out bytes.Buffer
	if code := a.batch(strings.NewReader("{\"cmd\":\"ls\"}\n{\"cmd\":\"ls\"}\n"), &out, limits); code != 6 ||
		out.Len() > 300 || bytes.Count(out.Bytes(), []byte("\n")) != 1 || !json.Valid(out.Bytes()) {
		t.Fatal(code, out.String())
	}
}

type batchSink func([]byte) (int, error)

func (f batchSink) Write(p []byte) (int, error) { return f(p) }

func TestBatchReusesUnlockedArchive(t *testing.T) {
	t.Chdir(t.TempDir())
	pub := perform(t, 0, "keygen", "agent.key")["recipient"].(string)
	put(t, "log", []byte("prefix\nhit\n"))
	perform(t, 0, "pack", "log.zip.age", "log", "-r", pub)
	input := "{\"cmd\":\"grep\",\"args\":[\"hit\",\"--refs\"]}\n" +
		"{\"cmd\":\"grep\",\"args\":[\"prefix\",\"-C1\"]}\n"
	count := 0
	sink := batchSink(func(b []byte) (int, error) {
		var r result
		if err := json.Unmarshal(b, &r); err != nil || r["ok"] != true {
			t.Fatalf("failed read %d", count)
		}
		hit := r["data"].(result)["matches"].([]any)[0].(result)
		if count == 0 {
			if hit["ref"] == nil {
				t.Fatal(hit)
			}
			for _, name := range []string{"agent.key", "log.zip.age"} {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
		} else if hit["after"].([]any)[0] != "hit" {
			t.Fatal(hit)
		}
		count++
		return len(b), nil
	})
	if status := runBatch(t, input, sink, io.Discard, "log.zip.age", "-i", "agent.key"); status != 0 || count != 2 {
		t.Fatal("expected two reads from the same unlocked archive", status, count)
	}
}

func TestBatchStopsOnWriteFailure(t *testing.T) {
	a := archiveView{z: zipForQuery(t, queryTestFile{"log", "hit", zip.Store})}
	o := options{maxRequests: 10, queryOptions: queryOptions{MaxDecode: 20, MaxOutput: 1000}}
	in := strings.NewReader("{\"cmd\":\"inspect\"}\n{\"cmd\":\"grep\",\"args\":[\"hit\"]}\n")
	out := batchSink(func([]byte) (int, error) { return 0, io.ErrClosedPipe })
	if code := a.batch(in, out, o); code != 1 || a.lines != nil {
		t.Fatalf("output failure did not stop work: %d", code)
	}
}

func TestBatchErrorOutputLimit(t *testing.T) {
	a := archiveView{z: zipForQuery(t)}
	o := options{maxRequests: 10, queryOptions: queryOptions{MaxDecode: 20, MaxOutput: 1024}}
	var out bytes.Buffer
	code := a.batch(strings.NewReader("{\"cmd\":\"grep\",\"args\":[\"--unknown\",\"--max-output\",\"137\"]}\n"), &out, o)
	if code != 3 || out.Len() > 137 || !json.Valid(out.Bytes()) {
		t.Fatal(code, out.String())
	}
}
