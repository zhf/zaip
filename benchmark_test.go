package main

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// Isolate the query cost. Packing, ZIP open, age and CLI startup stay outside
// the timed loop. The deliberately repetitive input is a regression fixture.
func benchmarkArchive(b *testing.B, method uint16) (*zip.Reader, int64) {
	b.Helper()
	var raw bytes.Buffer
	zw := zip.NewWriter(&raw)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: "event.log", Method: method})
	if err != nil {
		b.Fatal(err)
	}
	payload := strings.Repeat("INFO regular log entry 00000000\n", 32768) + "ERROR final event\n"
	if _, err := w.Write([]byte(payload)); err != nil {
		b.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		b.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(raw.Bytes()), int64(raw.Len()))
	if err != nil {
		b.Fatal(err)
	}
	return z, int64(len(payload))
}

func BenchmarkQueryGrep(b *testing.B) {
	z, n := benchmarkArchive(b, zip.Deflate)
	q := queryOptions{Limit: 10, MaxDecode: n}
	b.ReportAllocs()
	b.SetBytes(n)
	for b.Loop() {
		result, err := query(z, "grep", []string{"^ERROR"}, q)
		if err != nil {
			b.Fatal(err)
		}
		if len(result.(map[string]any)["matches"].([]map[string]any)) != 1 {
			b.Fatal("expected a single hit")
		}
	}
}

func BenchmarkBlobTail(b *testing.B) {
	for _, tc := range []struct {
		name   string
		method uint16
	}{{"Store", zip.Store}, {"Deflate", zip.Deflate}} {
		b.Run(tc.name, func(b *testing.B) {
			z, n := benchmarkArchive(b, tc.method)
			q := queryOptions{Offset: n - 4096, Length: 4096, MaxDecode: n}
			b.ReportAllocs()
			for b.Loop() {
				p, err := planZipRange(z.File[0], &q)
				if err != nil {
					b.Fatal(err)
				}
				data, err := p.read()
				if err != nil || len(data) != 4096 || !bytes.HasSuffix(data, []byte("ERROR final event\n")) {
					b.Fatalf("bad tail: %v", err)
				}
			}
		})
	}
}
