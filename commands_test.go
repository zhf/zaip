package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestContractSchemaAndHelp(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "worker.log", []byte("INFO ok\r\nERROR 授权失败\n"))
	s := perform(t, 0, "schema")
	catalog := s["commands"].(result)
	var help, diag bytes.Buffer
	if run([]string{"--help"}, &help, &diag) != 0 || !strings.Contains(help.String(), "zaip "+s["version"].(string)) || diag.Len() != 0 {
		t.Fatal("missing version or usage")
	}
	// Keep the order so later examples have the archives and identities they need.
	names := strings.Fields("keygen pack encrypt decrypt inspect ls glob grep blob batch test unpack schema")
	if len(catalog) != len(names) {
		t.Fatal("every command needs a tested example")
	}
	for _, name := range names {
		entry := catalog[name].(result)
		if !strings.Contains(help.String(), "zaip "+name) {
			t.Fatal(name, "not in command list")
		}
		var usage bytes.Buffer
		if status := run([]string{"help", name}, &usage, &diag); status != 0 || diag.Len() != 0 {
			t.Fatal(name, status)
		}
		for flag := range entry["flags"].(result) {
			if !strings.Contains(usage.String(), "--"+flag) {
				t.Fatal(name, "missing", flag)
			}
		}
		var args []string
		for _, v := range entry["example"].([]any) {
			args = append(args, v.(string))
		}
		if !strings.Contains(usage.String(), "zaip "+strings.Join(args, " ")) {
			t.Fatal("missing help example", name)
		}
		if name == "batch" {
			replies := batchCall(t, 0, "{\"cmd\":\"inspect\"}\n", args[1:]...)
			if len(replies) != 1 || replies[0]["ok"] != true {
				t.Fatal(replies)
			}
			continue
		}
		var out bytes.Buffer
		var reply result
		if status := run(args, &out, &diag); status != 0 || json.Unmarshal(out.Bytes(), &reply) != nil || reply["ok"] != true || diag.Len() != 0 {
			t.Fatalf("example %s failed with %d", name, status)
		}
		data := reply["data"].(result)
		for field := range data {
			if entry["data_fields"].(result)[field] == nil {
				t.Fatalf("%s undocumented field %s", name, field)
			}
		}
		if name == "keygen" {
			put(t, "reader.pub", []byte(data["recipient"].(string)+"\n"))
		}
		if name == "blob" && data["decode_bytes"] != "27" {
			t.Fatal(data)
		}
		if name == "grep" {
			m := data["matches"].([]any)[0].(result)
			if m["ref"] == nil || m["before"].([]any)[0] != "INFO ok" {
				t.Fatal(m)
			}
		}
	}
	for _, tc := range []struct{ cmd, flag, want string }{
		{"ls", "limit", "50"}, {"grep", "limit", "50"}, {"grep", "context", "0"}, {"grep", "refs", "false"},
		{"blob", "length", "4096"}, {"blob", "offset", "0"}, {"blob", "max-decode", "67108864"},
		{"grep", "max-decode", "67108864"}, {"blob", "plan", "false"}, {"blob", "max-output", "0"},
		{"test", "max-bytes", "137438953472"}, {"unpack", "max-bytes", "137438953472"},
		{"batch", "max-requests", "100"}, {"batch", "max-decode", "268435456"}, {"batch", "max-output", "8388608"},
	} {
		flag := catalog[tc.cmd].(result)["flags"].(result)[tc.flag].(result)
		if flag["default"] != tc.want {
			t.Fatal(tc, flag)
		}
	}
	for _, e := range []*failure{usageError, needKey, authError, staleCursor, staleRef, outputLimit, batchLimit} {
		if s["errors"].(result)[e.code] != float64(e.status) {
			t.Fatal(e.code)
		}
	}
	boundedCall(t, 6, 256, "schema")
}
