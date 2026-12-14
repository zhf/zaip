package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func secretCall(t *testing.T, code int, password string, args ...string) map[string]any {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err = w.WriteString(password + "\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	orig := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = orig }()
	resp := perform(t, code, append(args, "--passphrase-fd", "0")...)
	b, _ := json.Marshal(resp)
	if password != "" && bytes.Contains(b, []byte(password)) {
		t.Fatal("passphrase in response")
	}
	return resp
}
func put(t *testing.T, name string, b []byte) {
	t.Helper()
	if err := os.WriteFile(name, b, 0600); err != nil {
		t.Fatal(err)
	}
}
func get(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func mustBeAbsent(t *testing.T, names ...string) {
	t.Helper()
	temp, _ := filepath.Glob(".zaip-*")
	for _, name := range append(names, temp...) {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Fatalf("unexpected output %q", name)
		}
	}
}

func TestEncryptedQueriesAndRecovery(t *testing.T) {
	t.Chdir(t.TempDir())
	pub := perform(t, 0, "keygen", "agent.key")["recipient"].(string)
	perform(t, 0, "keygen", "wrong.key")
	if st, err := os.Stat("agent.key"); err != nil || st.Mode().Perm()&0077 != 0 {
		t.Fatal("identity permissions")
	}
	put(t, "sensitive.txt", []byte("secret marker 授权失败\n"))
	perform(t, 0, "pack", "private.zip.age", "sensitive.txt", "--recipient", pub)
	content := get(t, "private.zip.age")
	if !bytes.HasPrefix(content, []byte(ageMagic)) || bytes.Contains(content, []byte("sensitive.txt")) || bytes.Contains(content, []byte("secret marker")) {
		t.Fatal("unencrypted content")
	}
	locked := perform(t, 0, "inspect", "private.zip.age")
	if locked["locked"] != true || locked["entries"] != nil || locked["authenticated"] != false {
		t.Fatal(locked)
	}
	if perform(t, 4, "ls", "private.zip.age")["code"] != "KEY_REQUIRED" {
		t.Fatal("missing identity")
	}
	if perform(t, 4, "unpack", "private.zip.age", "-d", "bad", "-i", "wrong.key")["code"] != "AUTH_FAILED" {
		t.Fatal("incorrect key accepted")
	}
	mustBeAbsent(t, "bad")
	perform(t, 0, "test", "private.zip.age", "-i", "agent.key")
	perform(t, 0, "inspect", "private.zip.age", "-i", "agent.key")
	perform(t, 0, "ls", "private.zip.age", "-i", "agent.key")
	perform(t, 0, "glob", "private.zip.age", "*.txt", "-i", "agent.key")
	m := perform(t, 0, "grep", "private.zip.age", "授权失败", "-i", "agent.key")["matches"].([]any)[0].(map[string]any)
	if m["offset"] != "14" || m["length"] != "12" {
		t.Fatal(m)
	}
	var raw, stderr bytes.Buffer
	status := run([]string{"blob", "private.zip.age", "sensitive.txt", "-i", "agent.key", "--offset", "14", "--length", "12", "--raw"}, &raw, &stderr)
	if status != 0 || raw.String() != "授权失败" || stderr.Len() > 0 {
		t.Fatalf("raw failed: %v", status)
	}
	perform(t, 0, "unpack", "private.zip.age", "-d", "out", "-i", "agent.key")
	if !bytes.Equal(get(t, "sensitive.txt"), get(t, "out/sensitive.txt")) {
		t.Fatal("different contents")
	}
	perform(t, 0, "decrypt", "private.zip.age", "plain.zip", "-i", "agent.key")
	perform(t, 0, "encrypt", "plain.zip", "sealed.zip.age", "-r", pub)
	perform(t, 0, "decrypt", "sealed.zip.age", "restored.zip", "-i", "agent.key")
	if !bytes.Equal(get(t, "plain.zip"), get(t, "restored.zip")) {
		t.Fatal("ZIP changed")
	}
	perform(t, 5, "inspect", "plain.zip", "-i", "agent.key")
	perform(t, 1, "decrypt", "private.zip.age", "plain.zip", "-i", "agent.key")
	perform(t, 1, "keygen", "agent.key")
	perform(t, 0, "test", "private.zip.age", "-i", "agent.key")
}

func TestPassphraseAndNoFallback(t *testing.T) {
	t.Chdir(t.TempDir())
	put(t, "a.txt", []byte("test content"))
	const password = "a test-only passphrase / 测试 "
	secretCall(t, 0, password, "pack", "pw.zip.age", "a.txt")
	secretCall(t, 4, "this is the wrong passphrase", "decrypt", "pw.zip.age", "wrong.zip")
	secretCall(t, 0, password, "unpack", "pw.zip.age", "-d", "recovered")
	if !bytes.Equal(get(t, "a.txt"), get(t, "recovered/a.txt")) {
		t.Fatal("round-trip failed")
	}
	secretCall(t, 4, "", "pack", "empty.zip.age", "a.txt")
	perform(t, 4, "pack", "missing.zip.age", "a.txt")
	perform(t, 4, "pack", "missing.zip.age", "a.txt", "--passphrase")
	perform(t, 2, "pack", "plain.zip", "a.txt", "--passphrase")
	perform(t, 2, "pack", "plain.zip", "a.txt", "--encrypt")
	perform(t, 2, "pack", "plain.zip", "a.txt", "--recipients-file=")
	perform(t, 2, "pack", "bad.zip.age", "a.txt", "--recipient", "AGE-SECRET-KEY-INVALID")
	perform(t, 2, "pack", "bad.zip.age", "a.txt", "--passphrase", "--recipient", "bad")
	perform(t, 2, "inspect", "pw.zip.age", "--passphrase", "-i", "bogus")
	perform(t, 2, "pack", "plain.zip", "a.txt", "--passphrase-fd=-1")
	mustBeAbsent(t, "empty.zip.age", "wrong.zip", "missing.zip.age", "plain.zip", "bad.zip.age")
}

func TestAuthenticatedEnvelopeTampering(t *testing.T) {
	t.Chdir(t.TempDir())
	pub := perform(t, 0, "keygen", "key")["recipient"].(string)
	b := make([]byte, 400_000)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	put(t, "source", b)
	perform(t, 0, "pack", "data.zip.age", "source", "-r", pub)
	original := get(t, "data.zip.age")
	for i, at := range []int{len(original) / 2, len(original) - 1, -1} {
		edited := bytes.Clone(original)
		if at >= 0 {
			edited[at] ^= 0x40
		} else {
			edited = edited[:len(edited)-5]
		}
		name := fmt.Sprintf("changed%d.zip.age", i)
		put(t, name, edited)
		perform(t, 4, "test", name, "-i", "key")
		perform(t, 4, "unpack", name, "-i", "key", "-d", "bad")
		status := 4
		if i == 0 {
			status = 5
		}
		perform(t, status, "decrypt", name, "-i", "key", "restored.zip")
		mustBeAbsent(t, "bad", "restored.zip")
	}
}

func TestMultipleRecipientsAndCleanFailures(t *testing.T) {
	t.Chdir(t.TempDir())
	a := perform(t, 0, "keygen", "a.key")["recipient"].(string)
	b := perform(t, 0, "keygen", "b.key")["recipient"].(string)
	put(t, "public.txt", []byte("# team\n"+a+"\n"+b+"\n"))
	put(t, "data", []byte("plain"))
	perform(t, 0, "pack", "shared.zip.age", "data", "-R", "public.txt")
	for _, key := range []string{"a.key", "b.key"} {
		perform(t, 0, "test", "shared.zip.age", "-i", key)
	}
	perform(t, 1, "pack", "failed.zip.age", "data", "missing", "-r", a)
	mustBeAbsent(t, "failed.zip.age")
	perform(t, 0, "pack", "plain.zip", "data")
	perform(t, 0, "test", "plain.zip")
	perform(t, 6, "unpack", "shared.zip.age", "-i", "a.key", "-d", "bad", "--max-bytes", "2")
	mustBeAbsent(t, "bad")
}
