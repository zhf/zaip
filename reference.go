package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
)

var staleRef = fail(2, "STALE_REF", "The match reference is invalid or stale. Repeat the search.")

// A revision describes the open file and its central directory. Computing it
// is lazy and shared by a batch. No host path or credential enters the hash.
// This is a change detector, not a signature or a checksum of all ZIP data.
func (a *archiveView) revisionID() []byte {
	if a.revision != nil {
		return a.revision
	}
	h := sha256.New()
	var word [8]byte
	put := func(n uint64) {
		binary.BigEndian.PutUint64(word[:], n)
		h.Write(word[:])
	}
	putString := func(s string) {
		put(uint64(len(s)))
		h.Write([]byte(s))
	}
	if a.encrypted {
		putString("age")
	} else {
		putString("zip")
	}
	put(uint64(a.size))
	put(uint64(a.modified))
	putString(a.z.Comment)
	for _, f := range a.z.File {
		putString(f.Name)
		put(uint64(f.Method)<<48 | uint64(f.Flags)<<32 | uint64(f.CRC32))
		put(f.CompressedSize64)
		put(f.UncompressedSize64)
		put(uint64(f.ExternalAttrs)<<32 | uint64(f.ModifiedDate)<<16 | uint64(f.ModifiedTime))
		putString(f.Comment)
		put(uint64(len(f.Extra)))
		h.Write(f.Extra)
	}
	a.revision = h.Sum(nil)
	return a.revision
}

// Encode fixed-width values and a checksum. Tokens are untrusted locators,
// never authorization. The caller still validates every decoded field.
func (a *archiveView) checksum(kind string, payload []byte) [32]byte {
	h := sha256.New()
	h.Write(a.revisionID())
	h.Write([]byte(kind))
	h.Write(payload)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

func (a *archiveView) token(kind string, payload []byte) string {
	sum := a.checksum(kind, payload)
	return kind + base64.RawURLEncoding.EncodeToString(append(payload, sum[:16]...))
}

func (a *archiveView) openToken(kind, token string, size int) []byte {
	codec := base64.RawURLEncoding.Strict()
	if !strings.HasPrefix(token, kind) || len(token) != len(kind)+codec.EncodedLen(size+16) {
		return nil
	}
	b, err := codec.DecodeString(token[len(kind):])
	if err != nil || len(b) != size+16 {
		return nil
	}
	sum := a.checksum(kind, b[:size])
	if [16]byte(b[size:]) != [16]byte(sum[:16]) {
		return nil
	}
	return b[:size]
}

const refKind = "r1_"

func (a *archiveView) matchRef(index int, offset int64, match []byte) string {
	b := make([]byte, 0, 24+32+16)
	b = binary.BigEndian.AppendUint64(b, uint64(index))
	b = binary.BigEndian.AppendUint64(b, uint64(offset))
	b = binary.BigEndian.AppendUint64(b, uint64(len(match)))
	digest := sha256.Sum256(match)
	return a.token(refKind, append(b, digest[:]...))
}

func (q *queryOptions) resolveMatch() (string, [32]byte, error) {
	if q.archive == nil || q.Plan {
		return "", [32]byte{}, usageError
	}
	b := q.archive.openToken(refKind, q.Ref, 24+32)
	if b == nil {
		return "", [32]byte{}, staleRef
	}
	index := binary.BigEndian.Uint64(b)
	start := binary.BigEndian.Uint64(b[8:])
	n := binary.BigEndian.Uint64(b[16:])
	if index >= uint64(len(q.archive.z.File)) {
		return "", [32]byte{}, staleRef
	}
	f := q.archive.z.File[index]
	if start > f.UncompressedSize64 || n > f.UncompressedSize64-start {
		return "", [32]byte{}, staleRef
	}
	q.Offset, q.Length = int64(start), int64(n)
	if !q.validBlobOptions() {
		return "", [32]byte{}, staleRef
	}
	return f.Name, [32]byte(b[24:]), nil
}
