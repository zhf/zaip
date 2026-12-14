package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bmatcuk/doublestar/v4"
)

const maxContext = 32

type queryOptions struct {
	Glob, Ref, Cursor                    string
	Limit, Context                       int
	Offset, Length, MaxDecode, MaxOutput int64
	Raw, Plan, Refs, Details             bool

	archive     *archiveView
	id          string
	batchDecode *int64
}

func (q *queryOptions) decodeBudget() int64 {
	if q.batchDecode != nil {
		return min(q.MaxDecode, *q.batchDecode)
	}
	return q.MaxDecode
}

func (q *queryOptions) validBlobOptions() bool {
	return !(q.Raw && q.Plan) && q.Offset >= 0 && q.Length >= 0 && q.Length <= 1<<20 && q.MaxDecode > 0
}

func query(z *zip.Reader, cmd string, args []string, q queryOptions) (any, error) {
	if q.archive == nil && (q.Refs || q.Ref != "" || cmd == "ls" || cmd == "glob") {
		q.archive = &archiveView{z: z}
	}
	if cmd == "blob" && q.Ref != "" && len(args) == 0 && !q.Plan {
		return queryBlob(z, "", q)
	}
	if q.Ref != "" || (q.Refs && cmd != "grep") || (cmd == "ls" && len(args) != 0) || (cmd != "ls" && len(args) != 1) {
		return nil, fmt.Errorf("wrong number of query arguments")
	}
	if (q.Raw || q.Plan) && cmd != "blob" {
		return nil, usageError
	}
	if q.Glob != "" && cmd != "ls" && cmd != "grep" {
		return nil, fmt.Errorf("--glob requires ls or grep")
	}
	if cmd == "blob" {
		return queryBlob(z, args[0], q)
	}
	if q.Limit < 1 || q.Limit > 1000 {
		return nil, fmt.Errorf("limit must be between 1 and 1000")
	}
	pattern := q.Glob
	switch cmd {
	case "glob":
		pattern = args[0]
		if pattern == "" {
			return nil, fmt.Errorf("empty glob pattern")
		}
	case "ls", "grep":
	default:
		return nil, fmt.Errorf("unknown query")
	}
	if pattern != "" && (!doublestar.ValidatePattern(pattern) || strings.Contains(pattern, "\\") || strings.HasPrefix(pattern, "/")) {
		return nil, fmt.Errorf("invalid archive glob")
	}

	var re *regexp.Regexp
	var reader *bufio.Reader
	if cmd == "grep" {
		if q.MaxDecode <= 0 || q.Context < 0 || q.Context > maxContext {
			return nil, usageError
		}
		var err error
		re, err = regexp.Compile(args[0])
		if err != nil {
			return nil, fmt.Errorf("invalid regular expression")
		}
	}

	rows := queryRows{items: []result{}, limit: q.MaxOutput}
	field := "entries"
	if cmd == "grep" {
		field = "matches"
	}
	var start pagePosition
	if cmd != "grep" {
		rows.page = q.listing(cmd, pattern)
		var err error
		start, err = rows.page.resume(q.Cursor)
		if err != nil {
			return nil, err
		}
	}
	m := q.metadata(result{field: []result{}, "skipped_entries": start.skipped})
	if cmd == "grep" {
		m["decoded_bytes"] = "0"
	}
	if q.MaxOutput > 0 {
		rows.base = encodedSize(m, q.id)
		if rows.base > q.MaxOutput {
			return nil, outputLimit
		}
	}
	budget := q.decodeBudget()
	remaining, skipped := budget, start.skipped
	if q.batchDecode != nil && cmd == "grep" {
		defer func() { *q.batchDecode -= budget - remaining }()
	}
	reason := ""
	for index := start.index; index < len(z.File); index++ {
		f := z.File[index]
		name := strings.TrimSuffix(f.Name, "/")
		if pattern != "" {
			match, err := doublestar.Match(pattern, name)
			if err != nil {
				return nil, fmt.Errorf("invalid archive glob")
			}
			if !match {
				continue
			}
		}
		if strings.Contains(name, "\\") || !fs.ValidPath(name) || name == "." {
			skipped++
			continue
		}
		if cmd != "grep" {
			if len(rows.items) == q.Limit {
				reason = "result_limit"
				break
			}
			if !rows.add(result{
				"path": f.Name, "dir": f.FileInfo().IsDir(),
				"size": strconv.FormatUint(f.UncompressedSize64, 10),
			}) {
				reason = "output_limit"
				break
			}
			rows.page.positions = append(rows.page.positions, pagePosition{index + 1, skipped})
			continue
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if remaining <= 0 {
			reason = "decode_limit"
			break
		}
		if !f.Mode().IsRegular() || f.Flags&1 != 0 || (f.Method != zip.Deflate && f.Method != zip.Store) {
			skipped++
			continue
		}
		if reader == nil {
			if q.archive != nil && q.archive.lines != nil {
				reader = q.archive.lines
			} else {
				reader = bufio.NewReaderSize(nil, 1<<20)
				if q.archive != nil {
					q.archive.lines = reader
				}
			}
		}
		stop, err := scanZipEntry(f, index, reader, re, &rows, &q, &remaining)
		if err != nil {
			return nil, err
		}
		if stop == "skip" {
			skipped++
		} else if stop != "" {
			reason = stop
			break
		}
	}
	if reason == "" && skipped != 0 {
		reason = "skipped_entries"
	}
	m["skipped_entries"] = skipped
	if cmd == "grep" {
		m["decoded_bytes"] = strconv.FormatInt(budget-remaining, 10)
	}
	return rows.finish(m, field, reason, q.id)
}

// Keep offsets in uncompressed bytes, including CRLF. A budget boundary is
// never treated as the end of a line, which would create false regexp hits.
func scanZipEntry(f *zip.File, index int, reader *bufio.Reader, re *regexp.Regexp, rows *queryRows, q *queryOptions, remaining *int64) (string, error) {
	rc, err := f.Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	cut := f.UncompressedSize64 > uint64(*remaining)
	input := &io.LimitedReader{R: rc, N: *remaining}
	if !cut && input.N < math.MaxInt64 {
		input.N++ // permit EOF and CRC verification at an exact budget boundary
	}
	start := input.N
	defer func() { *remaining -= start - input.N }()
	reader.Reset(input)
	window := grepWindow{rows: rows, history: make([]contextLine, q.Context)}
	var offset int64
	for line := 1; ; line++ {
		buf, err := reader.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			return window.finish("skip"), nil
		}
		if err != nil && err != io.EOF {
			return "", err
		}
		if err == io.EOF {
			if cut {
				return window.finish("decode_limit"), nil
			}
			if len(buf) == 0 {
				return window.finish(""), nil
			}
		}
		// Strip line endings only from the display and regexp input.
		body := buf
		if n := len(body); n > 0 && body[n-1] == '\n' {
			body = body[:n-1]
		}
		if n := len(body); n > 0 && body[n-1] == '\r' {
			body = body[:n-1]
		}
		if !utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
			return window.finish("skip"), nil
		}
		if q.Context > 0 && !window.advance(body) {
			return "output_limit", nil
		}
		if !window.limited {
			if loc := re.FindIndex(body); loc != nil {
				preview := clipLine(body, max(0, loc[0]-128))
				row := result{
					"path": f.Name, "line": line,
					"offset": strconv.FormatInt(offset+int64(loc[0]), 10),
					"length": strconv.Itoa(loc[1] - loc[0]),
					"text":   preview.text, "text_truncated": preview.clipped,
				}
				if q.Refs {
					row["ref"] = q.archive.matchRef(index, offset+int64(loc[0]), body[loc[0]:loc[1]])
				}
				if !window.match(row) {
					return "output_limit", nil
				}
				window.limited = len(rows.items)+len(window.pending) == q.Limit
			}
		}
		if window.limited && len(window.pending) == 0 {
			return "result_limit", nil
		}
		window.remember()
		offset += int64(len(buf))
		if err == io.EOF {
			return window.finish(""), nil
		}
	}
}

func queryBlob(z *zip.Reader, name string, q queryOptions) (any, error) {
	var expected [32]byte
	if q.Ref != "" {
		var err error
		name, expected, err = q.resolveMatch()
		if err != nil {
			return nil, err
		}
	}
	if !fs.ValidPath(name) || name == "." || strings.Contains(name, "\\") {
		return nil, fmt.Errorf("invalid archive path")
	}
	var entry *zip.File
	for _, f := range z.File {
		if f.Name == name {
			if entry != nil {
				return nil, fmt.Errorf("ambiguous archive path")
			}
			entry = f
		}
	}
	if entry == nil || !entry.Mode().IsRegular() {
		return nil, fmt.Errorf("regular file not found")
	}
	p, err := planZipRange(entry, &q)
	if err != nil {
		return nil, err
	}
	if q.Plan {
		access := "sequential"
		if p.direct != nil {
			access = "direct"
		}
		return q.metadata(result{
			"complete": true, "path": name, "offset": strconv.FormatInt(p.offset, 10),
			"length": strconv.FormatInt(p.length, 10), "access": access,
			"decode_bytes": strconv.FormatInt(p.decodeBytes, 10),
			"max_decode":   strconv.FormatInt(p.maxDecode, 10), "fits_budget": p.fitsBudget(),
		}), nil
	}
	// The Base64 alphabet and the hex digest never need JSON escaping.
	// Measure their exact sizes before reading even a single payload byte.
	var m result
	if !q.Raw {
		m = q.metadata(result{
			"complete": true, "path": name, "offset": strconv.FormatInt(p.offset, 10),
			"length": strconv.FormatInt(p.length, 10), "eof": p.offset+p.length == int64(entry.UncompressedSize64),
			"encoding": "base64", "content": "", "sha256": "",
		})
		if q.MaxOutput > 0 && encodedSize(m, q.id)+64+int64(base64.StdEncoding.EncodedLen(int(p.length))) > q.MaxOutput {
			return nil, outputLimit
		}
	}
	// Charge failed reads too. A partial decode cannot be retried for free.
	if q.batchDecode != nil && p.fitsBudget() {
		*q.batchDecode -= p.decodeBytes
	}
	data, err := p.read()
	if err != nil {
		if q.Ref != "" && p.fitsBudget() {
			return nil, staleRef
		}
		return nil, err
	}
	var digest [32]byte
	if q.Ref != "" || !q.Raw {
		digest = sha256.Sum256(data)
		if q.Ref != "" && digest != expected {
			return nil, staleRef
		}
	}
	if q.Raw {
		return data, nil
	}
	m["sha256"] = fmt.Sprintf("%x", digest)
	m["content"] = base64.StdEncoding.EncodeToString(data)
	return m, nil
}

type zipRange struct {
	entry                  *zip.File
	direct                 io.ReaderAt
	offset, length         int64
	decodeBytes, maxDecode int64
}

func (p zipRange) fitsBudget() bool { return p.decodeBytes <= p.maxDecode }

func planZipRange(f *zip.File, q *queryOptions) (zipRange, error) {
	if !q.validBlobOptions() {
		return zipRange{}, usageError
	}
	if f.Flags&1 != 0 || (f.Method != zip.Store && f.Method != zip.Deflate) {
		return zipRange{}, fmt.Errorf("unsupported ZIP entry")
	}
	if f.UncompressedSize64 > math.MaxInt64 || uint64(q.Offset) > f.UncompressedSize64 {
		return zipRange{}, fmt.Errorf("invalid offset or entry size")
	}
	// Clamp before adding the prefix, so even a ZIP64 range cannot overflow.
	n := min(q.Length, int64(f.UncompressedSize64)-q.Offset)
	p := zipRange{entry: f, offset: q.Offset, length: n, decodeBytes: n, maxDecode: q.decodeBudget()}
	if f.Method == zip.Store {
		// Preserve the early return for empty or already unaffordable reads.
		// Explicit plans still need to establish the access method.
		if !q.Plan && (n == 0 || !p.fitsBudget()) {
			return p, nil
		}
		if f.CompressedSize64 != f.UncompressedSize64 {
			return zipRange{}, zip.ErrFormat
		}
		// OpenRaw reads the local header. Keep the same reader for execution.
		raw, err := f.OpenRaw()
		if err != nil {
			return zipRange{}, err
		}
		p.direct, _ = raw.(io.ReaderAt)
	}
	if p.direct == nil && n > 0 {
		p.decodeBytes += p.offset
	}
	return p, nil
}

func (p zipRange) read() ([]byte, error) {
	if !p.fitsBudget() {
		return nil, fmt.Errorf("DECODE_LIMIT_EXCEEDED")
	}
	if p.length == 0 {
		return []byte{}, nil
	}
	if p.direct != nil {
		b := make([]byte, p.length)
		count, err := p.direct.ReadAt(b, p.offset)
		if err != nil && err != io.EOF {
			return nil, err
		}
		if int64(count) != p.length {
			return nil, io.ErrUnexpectedEOF
		}
		return b, nil
	}
	r, err := p.entry.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if _, err := io.CopyN(io.Discard, r, p.offset); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(r, p.length))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != p.length {
		return nil, io.ErrUnexpectedEOF
	}
	return b, nil
}
