package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func readFixtureZip(t *testing.T, data []byte) *zip.Reader {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func TestZipSourceExclusionsAndRoundTrip(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("tree/empty", 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"tree/test.txt": "hello", "tree/空": "", "private.key": "private", "tree/.temp": "partial"} {
		if err := os.WriteFile(name, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link("private.key", "tree/alias"); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	forbidden := []string{"private.key", "tree/.temp", "absent.zip.age"}
	if err := packZip(&b, []string{"."}, forbidden); err != nil {
		t.Fatal(err)
	}
	z := readFixtureZip(t, b.Bytes())
	if len(z.File) != 4 {
		t.Fatalf("unexpected entry count %d", len(z.File))
	}
	if err := testZip(z, 5); err != nil {
		t.Fatal(err)
	}
	if err := unpackZip(z, "out", 4); !errors.Is(err, errZipBudget) {
		t.Fatalf("expected size error, got %v", err)
	}
	if err := unpackZip(z, "out", 5); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"out/tree/test.txt": "hello", "out/tree/空": ""} {
		if data, err := os.ReadFile(name); err != nil || string(data) != body {
			t.Fatalf("read %v: %q %v", name, data, err)
		}
	}
	if st, err := os.Stat("out/tree/empty"); err != nil || !st.IsDir() {
		t.Fatal("empty directory not restored")
	}
	if err := unpackZip(z, "out", 5); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected no-overwrite error, got %v", err)
	}
	for _, inputs := range [][]string{{"private.key"}, {"tree/alias"}, {"tree", "tree"}, {"secret-absent"}} {
		err := packZip(io.Discard, inputs, forbidden)
		if err == nil || strings.Contains(err.Error(), inputs[0]) {
			t.Fatalf("did not reject or leaked input path: %v", err)
		}
	}
}

func TestZipRejectSymlinkInput(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Symlink("private.key", "link"); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	if !errors.Is(packZip(io.Discard, []string{"link"}, nil), errZipUnsafe) {
		t.Fatal("accepted link")
	}
}

func TestZipRejectUnsafeEntries(t *testing.T) {
	for _, names := range [][]string{{"../outside"}, {"/absolute"}, {"x\\child"}, {"a/./b"}, {"C:/file"}, {"a", "a"}, {"a", "a/"}, {"a", "a/b"}, {"a/b", "a"}, {"a//b"}} {
		z := &zip.Reader{}
		for _, name := range names {
			z.File = append(z.File, &zip.File{FileHeader: zip.FileHeader{Name: name}})
		}
		if err := testZip(z, 9999); !errors.Is(err, errZipUnsafe) {
			t.Fatalf("unsafe names %v: got %v", names, err)
		}
	}
	for _, mode := range []os.FileMode{os.ModeSymlink, os.ModeDevice, os.ModeNamedPipe} {
		f := &zip.File{FileHeader: zip.FileHeader{Name: "bad"}}
		f.SetMode(mode | 0600)
		if err := testZip(&zip.Reader{File: []*zip.File{f}}, 9999); !errors.Is(err, errZipUnsafe) {
			t.Fatalf("unsafe mode %v: got %v", mode, err)
		}
	}
}

func TestZipDamagedEntryRollsBack(t *testing.T) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for _, name := range []string{"a", "b"} {
		dst, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(dst, "stored data"); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	z := readFixtureZip(t, b.Bytes())
	offset, err := z.File[1].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	b.Bytes()[offset] ^= 1
	if err := testZip(z, 22); !errors.Is(err, zip.ErrChecksum) {
		t.Fatalf("expected corrupt file, got %v", err)
	}
	dest := filepath.Join(t.TempDir(), "unpacked")
	if err := unpackZip(z, dest, 22); !errors.Is(err, zip.ErrChecksum) {
		t.Fatalf("expected corrupt file, got %v", err)
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial destination retained")
	}
}

func TestZipUntrustedHeaders(t *testing.T) {
	f := &zip.File{FileHeader: zip.FileHeader{Name: "data", Flags: 1}}
	z := &zip.Reader{File: []*zip.File{f}}
	if err := testZip(z, 4096); !errors.Is(err, errZipEncrypted) {
		t.Fatalf("encrypted ZIP member accepted: %v", err)
	}
	f.Flags = 0
	f.UncompressedSize64 = ^uint64(0)
	if err := testZip(z, 4096); !errors.Is(err, errZipBudget) {
		t.Fatalf("oversized ZIP64 member accepted: %v", err)
	}

	// CreateRaw emits exactly the supplied CRC, in this case a false zero.
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	dst, err := w.CreateRaw(&zip.FileHeader{
		Name: "test", Method: zip.Store, CompressedSize64: 3, UncompressedSize64: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(dst, "abc"); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := testZip(readFixtureZip(t, b.Bytes()), 3); !errors.Is(err, zip.ErrChecksum) {
		t.Fatalf("zeroed CRC accepted: %v", err)
	}
}

// The first read waits for a second worker to reach the underlying archive.
// This proves overlap without benchmarking wall-clock performance.
type zipReadBarrier struct {
	io.ReaderAt
	reads atomic.Int32
	ready chan struct{}
}

func (r *zipReadBarrier) ReadAt(p []byte, off int64) (int, error) {
	if r.ready != nil {
		switch r.reads.Add(1) {
		case 1:
			select {
			case <-r.ready:
			case <-time.After(5 * time.Second):
				return 0, errors.New("no concurrent ZIP validation")
			}
		case 2:
			close(r.ready)
		}
	}
	return r.ReaderAt.ReadAt(p, off)
}

func TestZipConcurrentValidation(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for i := range 24 {
		f, err := zw.CreateHeader(&zip.FileHeader{Name: strconv.Itoa(i), Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, "integrity"); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	src := &zipReadBarrier{ReaderAt: bytes.NewReader(b.Bytes())}
	z, err := zip.NewReader(src, int64(b.Len()))
	if err != nil {
		t.Fatal(err)
	}
	src.ready = make(chan struct{})
	if err := testZip(z, 1<<20); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 7, 23} {
		off, err := z.File[i].DataOffset()
		if err != nil {
			t.Fatal(err)
		}
		b.Bytes()[off] ^= 1
		if err := testZip(z, 1<<20); !errors.Is(err, zip.ErrChecksum) {
			t.Fatalf("missed corruption in entry %d: %v", i, err)
		}
		b.Bytes()[off] ^= 1
	}
}
