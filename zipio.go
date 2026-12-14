package main

import (
	"archive/zip"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const zipEntryLimit = 1_000_000

var (
	errZipBudget    = errors.New("archive exceeds the allowed size or entry count")
	errZipUnsafe    = errors.New("unsafe archive path, file type, or name collision")
	errZipEncrypted = errors.New("ZIP entry encryption is unsupported, use a .zip.age envelope")
	errZipSource    = errors.New("could not read a requested source")
	errZipOutput    = errors.New("could not write ZIP data")
)

// Reject alternate separators and drive or stream prefixes on every host.
// Directory markers are removed by the caller.
func validZipPath(name string) bool {
	return name != "." && fs.ValidPath(name) && filepath.IsLocal(name) &&
		!strings.ContainsAny(name, "\\:\x00") && strings.Count(name, "/") < 128
}

// packZip streams into the caller's writer. Never include a temporary output,
// credential file, or a hard link to one, even when packing the current tree.
// The caller must discard the output on failure.
func packZip(w io.Writer, inputs []string, forbidden []string) error {
	if len(inputs) == 0 {
		return errZipSource
	}
	blocked := make(map[string]bool)
	var identities []os.FileInfo
	for _, name := range forbidden {
		if name == "" {
			continue
		}
		abs, err := filepath.Abs(name)
		if err != nil {
			return errZipSource
		}
		blocked[abs] = true
		if st, err := os.Stat(abs); err == nil {
			identities = append(identities, st)
		} else if !errors.Is(err, os.ErrNotExist) {
			return errZipSource
		}
	}
	zw := zip.NewWriter(w)
	seen := make(map[string]bool)
	for _, input := range inputs {
		top, err := filepath.Abs(input)
		if err != nil || input == "" {
			return errZipSource
		}
		base := filepath.Dir(top)
		if filepath.Clean(input) == "." || base == top {
			base = top
		}
		err = filepath.WalkDir(top, func(src string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return errZipSource
			}
			st, err := d.Info()
			if err != nil {
				return errZipSource
			}
			omit := blocked[src]
			for _, key := range identities {
				omit = omit || os.SameFile(st, key)
			}
			if omit {
				if src == top {
					return errZipUnsafe
				}
				if st.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !st.IsDir() && !st.Mode().IsRegular() {
				return errZipUnsafe
			}
			if src == base {
				return nil
			}
			rel, err := filepath.Rel(base, src)
			name := filepath.ToSlash(rel)
			if err != nil || !validZipPath(name) || seen[name] {
				return errZipUnsafe
			}
			if len(seen) >= zipEntryLimit {
				return errZipBudget
			}
			seen[name] = true
			h, err := zip.FileInfoHeader(st)
			if err != nil {
				return errZipSource
			}
			h.Name = name
			if st.IsDir() {
				h.Name += "/"
				if _, err := zw.CreateHeader(h); err != nil {
					return errZipOutput
				}
				return nil
			}
			f, err := os.Open(src)
			if err != nil {
				return errZipSource
			}
			defer f.Close()
			// Check the opened handle as well as the directory entry.
			actual, err := f.Stat()
			if err != nil || !actual.Mode().IsRegular() || !os.SameFile(st, actual) {
				return errZipUnsafe
			}
			h.Method = zip.Deflate
			out, err := zw.CreateHeader(h)
			if err != nil {
				return errZipOutput
			}
			if n, err := io.Copy(out, f); err != nil || n != st.Size() {
				return errZipSource
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return errZipOutput
	}
	return nil
}

// Validate before creating a destination. Subtract sizes to avoid overflow
// from ZIP64 sizes. A file cannot also be a parent, regardless of entry order.
func checkZipTree(z *zip.Reader, maxBytes int64) error {
	if maxBytes < 0 || len(z.File) > zipEntryLimit {
		return errZipBudget
	}
	left := uint64(maxBytes)
	dirs := make(map[string]bool, len(z.File))
	for _, f := range z.File {
		if f.Flags&1 != 0 {
			return errZipEncrypted
		}
		if f.Method != zip.Store && f.Method != zip.Deflate {
			return zip.ErrAlgorithm
		}
		isDir := strings.HasSuffix(f.Name, "/")
		name := strings.TrimSuffix(f.Name, "/")
		if _, exists := dirs[name]; exists || !validZipPath(name) {
			return errZipUnsafe
		}
		if isDir {
			if f.Mode().Type() != os.ModeDir || f.UncompressedSize64 != 0 || f.CRC32 != 0 {
				return errZipUnsafe
			}
		} else if !f.Mode().IsRegular() {
			return errZipUnsafe
		}
		dirs[name] = isDir
		if f.UncompressedSize64 > left {
			return errZipBudget
		}
		left -= f.UncompressedSize64
	}
	for name := range dirs {
		for p := path.Dir(name); p != "."; p = path.Dir(p) {
			if dir, found := dirs[p]; found && !dir {
				return errZipUnsafe
			}
		}
	}
	return nil
}

// Require actual EOF even when the final read hits the exact byte budget.
// archive/zip checks CRC at EOF but can skip it for a zero CRC without a
// descriptor. Explicitly check that case as well.
func copyZipEntry(dst io.Writer, f *zip.File) error {
	src, err := f.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	crc := crc32.NewIEEE()
	if f.CRC32 == 0 {
		dst = io.MultiWriter(dst, crc)
	}
	want := int64(f.UncompressedSize64)
	n, err := io.Copy(dst, io.LimitReader(src, want))
	if err != nil {
		return err
	}
	var extra [1]byte
	k, err := src.Read(extra[:])
	if err != nil && err != io.EOF {
		return err
	}
	if n != want || k != 0 || err != io.EOF {
		return zip.ErrFormat
	}
	if f.CRC32 == 0 && crc.Sum32() != 0 {
		return zip.ErrChecksum
	}
	return nil
}

func testZip(z *zip.Reader, maxBytes int64) error {
	if err := checkZipTree(z, maxBytes); err != nil {
		return err
	}
	// Claim work only after finishing the previous entry. The same lock
	// protects assignment and cancellation, leaving no pending job queue.
	var workers sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	next := 0
	for range min(runtime.GOMAXPROCS(0), 8, len(z.File)) {
		workers.Go(func() {
			for {
				mu.Lock()
				if firstErr != nil || next == len(z.File) {
					mu.Unlock()
					return
				}
				f := z.File[next]
				next++
				mu.Unlock()

				if err := copyZipEntry(io.Discard, f); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
			}
		})
	}
	workers.Wait()
	return firstErr
}

// Require a new private directory in an existing, caller-controlled parent.
// No existing files or directories are merged. Roll back on read/write error.
func unpackZip(z *zip.Reader, destination string, maxBytes int64) (result error) {
	if err := checkZipTree(z, maxBytes); err != nil {
		return err
	}
	dest := filepath.Clean(destination)
	name := filepath.Base(dest)
	if name == "." || !filepath.IsLocal(name) {
		return errZipUnsafe
	}
	parent, err := os.OpenRoot(filepath.Dir(dest))
	if err != nil {
		return err
	}
	defer parent.Close()
	if err := parent.Mkdir(name, 0700); err != nil {
		return err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, parent.RemoveAll(name))
		}
	}()
	root, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, f := range z.File {
		local := filepath.FromSlash(strings.TrimSuffix(f.Name, "/"))
		if f.Mode().IsDir() {
			if err := root.MkdirAll(local, 0700); err != nil {
				return err
			}
			continue
		}
		if err := root.MkdirAll(filepath.Dir(local), 0700); err != nil {
			return err
		}
		out, err := root.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600|f.Mode().Perm()&0100)
		if err != nil {
			return err
		}
		if err := errors.Join(copyZipEntry(out, f), out.Close()); err != nil {
			return err
		}
	}
	return nil
}
