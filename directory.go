package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"strings"
)

const cursorKind = "c1_"

var staleCursor = fail(2, "STALE_CURSOR", "The cursor does not match this archive and query. Restart the listing.")

type pagePosition struct {
	index, skipped int
}

// Keep the position after each accepted row. Output limits can evict a tail
// after scanning, and the next page must start before any evicted entry.
type listingPage struct {
	archive   *archiveView
	filter    [32]byte
	positions []pagePosition
}

func (p *listingPage) resume(token string) (pagePosition, error) {
	if token == "" {
		return pagePosition{}, nil
	}
	b := p.archive.openToken(cursorKind, token, 32)
	if b == nil || [16]byte(b[16:]) != [16]byte(p.filter[:16]) {
		return pagePosition{}, staleCursor
	}
	index, skipped := binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:])
	if index == 0 || index >= uint64(len(p.archive.z.File)) || skipped >= index {
		return pagePosition{}, staleCursor
	}
	return pagePosition{int(index), int(skipped)}, nil
}

func (p *listingPage) cursor(n int) string {
	pos := p.positions[n-1]
	b := binary.BigEndian.AppendUint64(nil, uint64(pos.index))
	b = binary.BigEndian.AppendUint64(b, uint64(pos.skipped))
	return p.archive.token(cursorKind, append(b, p.filter[:16]...))
}

func (q queryOptions) listing(cmd, pattern string) *listingPage {
	return &listingPage{archive: q.archive, filter: sha256.Sum256([]byte(cmd + "\x00" + pattern))}
}

// Inspect the directory only. ZIP64 sizes are untrusted and even two sizes
// can overflow a uint64 total. Keep the sample of top-level names bounded.
func (a *archiveView) inspect(details bool) result {
	m := result{"format": "zip", "encrypted": a.encrypted, "locked": false, "entries": len(a.z.File), "authenticated": a.encrypted, "scope": "metadata"}
	if !details {
		return m
	}
	var packed, expanded, size big.Int
	dirs, unsafe, special := 0, 0, 0
	methods := map[string]int{"store": 0, "deflate": 0, "other": 0}
	top := []string{}
	seen := make(map[string]bool)
	truncated := false
	for _, f := range a.z.File {
		packed.Add(&packed, size.SetUint64(f.CompressedSize64))
		expanded.Add(&expanded, size.SetUint64(f.UncompressedSize64))
		if f.Mode().IsDir() {
			dirs++
		} else if !f.Mode().IsRegular() {
			special++
		}
		switch f.Method {
		case zip.Store:
			methods["store"]++
		case zip.Deflate:
			methods["deflate"]++
		default:
			methods["other"]++
		}
		name := strings.TrimSuffix(f.Name, "/")
		if !validZipPath(name) {
			unsafe++
			continue
		}
		first, _, _ := strings.Cut(name, "/")
		if seen[first] {
			continue
		}
		if len(top) == 10 || len(first) > 256 {
			truncated = true
			continue
		}
		top = append(top, first)
		seen[first] = true
	}
	m["compressed_bytes"], m["uncompressed_bytes"] = packed.String(), expanded.String()
	m["directories"], m["files"], m["special_entries"] = dirs, len(a.z.File)-dirs-special, special
	m["methods"], m["unsafe_paths"] = methods, unsafe
	m["top_level"], m["top_level_truncated"] = top, truncated
	return m
}
