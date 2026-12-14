package main

import (
	"archive/zip"
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/age"
)

// Create, sync and close a private file before atomically publishing it.
// A same-directory hard link fails if another process wins the destination.
func publish(dest string, write func(*os.File) error) error {
	if _, err := os.Lstat(dest); err == nil {
		return existsError
	} else if !os.IsNotExist(err) {
		return writeError
	}
	f, err := os.CreateTemp(filepath.Dir(dest), ".zaip-*")
	if err != nil {
		return writeError
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := write(f); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return writeError
	}
	if err := f.Close(); err != nil {
		return writeError
	}
	if err := os.Link(f.Name(), dest); err != nil {
		if errors.Is(err, os.ErrExist) {
			return existsError
		}
		return writeError
	}
	return nil
}

func (o options) create(cmd string, args []string) (any, error) {
	dest := args[0]
	if cmd == "encrypt" {
		dest = args[1]
	}
	target := strings.ToLower(dest)
	sealed := strings.HasSuffix(target, ".zip.age")
	if !sealed && (!strings.HasSuffix(target, ".zip") || cmd == "encrypt" || o.usesPassword() || o.usesPublicKeys() || o.encrypt) {
		return nil, fail(2, "FORMAT_CONFLICT", "Use .zip.age for encryption and .zip for plain ZIP.")
	}
	var rs []age.Recipient
	var err error
	if sealed {
		if o.encrypt && !o.usesPublicKeys() && !o.usesPassword() {
			o.passphrase = true
		}
		rs, err = o.getRecipients()
		if err != nil {
			return nil, err
		}
	}
	var src *os.File
	if cmd == "encrypt" {
		src, err = os.Open(args[0])
		if err != nil {
			return nil, inputError
		}
		defer src.Close()
		st, err := src.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return nil, inputError
		}
		if _, err := openZip(src, st.Size()); err != nil {
			return nil, err
		}
	}
	err = publish(dest, func(f *os.File) error {
		var w io.Writer = f
		var enc io.WriteCloser
		if sealed {
			var err error
			enc, err = age.Encrypt(f, rs...)
			if err != nil {
				return fail(1, "ENCRYPT_FAILED", "Could not start age encryption. Check recipient compatibility.")
			}
			w = enc
		}
		if src != nil {
			if _, err := io.Copy(w, src); err != nil {
				return writeError
			}
		} else {
			forbidden := []string{dest, f.Name()}
			if o.recipientsFile != "" {
				forbidden = append(forbidden, o.recipientsFile)
			}
			if err := packZip(w, args[1:], forbidden); err != nil {
				return err
			}
		}
		if enc != nil {
			// Without Close, the final authenticated chunk would be missing.
			if err := enc.Close(); err != nil {
				return writeError
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result{"output": dest, "encrypted": sealed}, nil
}

func openZip(r io.ReaderAt, size int64) (*zip.Reader, error) {
	z, err := zip.NewReader(r, size)
	if err != nil {
		return nil, corrupt
	}
	for _, entry := range z.File {
		if entry.Flags&1 != 0 || entry.Method == 99 {
			return nil, errZipEncrypted
		}
	}
	return z, nil
}

const ageMagic = "age-encryption.org/v1\n"

func (o options) access(cmd string, args []string, stdout io.Writer) (any, error) {
	f, err := os.Open(args[0])
	if err != nil {
		return nil, inputError
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, inputError
	}
	var r io.ReaderAt = f
	size := st.Size()
	var head [len(ageMagic)]byte
	_, _ = f.ReadAt(head[:], 0)
	encrypted := string(head[:]) == ageMagic
	if encrypted {
		if cmd == "inspect" && !o.hasIdentity() {
			// A public prefix is a hint, not a verified envelope.
			return result{"encrypted": true, "locked": true, "format": "age", "authenticated": false}, nil
		}
		ids, err := o.getIdentities()
		if err != nil {
			return nil, err
		}
		r, size, err = age.DecryptReaderAt(f, size, ids...)
		if err != nil {
			return nil, authError
		}
	} else if cmd == "decrypt" || o.hasIdentity() || strings.HasSuffix(strings.ToLower(args[0]), ".age") {
		return nil, fail(5, "EXPECTED_AGE", "Expected a binary age envelope. Refusing plaintext input.")
	}
	z, err := openZip(r, size)
	if err != nil {
		return nil, err
	}
	switch cmd {
	case "decrypt":
		if !strings.HasSuffix(strings.ToLower(args[1]), ".zip") {
			return nil, usageError
		}
		err := publish(args[1], func(out *os.File) error {
			if n, err := io.Copy(out, io.NewSectionReader(r, 0, size)); err != nil || n != size {
				return fail(5, "DECRYPT_FAILED", "Could not authenticate and write the entire ZIP.")
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		return result{"output": args[1], "encrypted": false}, nil
	case "test", "unpack":
		// Authenticate even unused ZIP bytes, including comments and padding.
		if encrypted {
			if n, err := io.Copy(io.Discard, io.NewSectionReader(r, 0, size)); err != nil || n != size {
				return nil, authError
			}
		}
		if cmd == "test" {
			err = testZip(z, o.maxBytes)
		} else {
			err = unpackZip(z, o.dest, o.maxBytes)
		}
		if err != nil {
			return nil, err
		}
		data := result{"entries": len(z.File), "encrypted": encrypted, "scope": "archive"}
		if cmd == "unpack" {
			data["output"] = o.dest
		}
		return data, nil
	default:
		view := &archiveView{z: z, encrypted: encrypted, size: st.Size(), modified: st.ModTime().UnixNano()}
		if cmd == "batch" {
			return view.batch(os.Stdin, stdout, o), nil
		}
		return view.query(cmd, args[1:], o.queryOptions)
	}
}

// One read-only archive per invocation. Batch requests run serially and
// reuse the directory, revision digest and bounded grep buffer.
type archiveView struct {
	z              *zip.Reader
	encrypted      bool
	size, modified int64
	revision       []byte
	lines          *bufio.Reader
}

func (a *archiveView) query(cmd string, args []string, q queryOptions) (any, error) {
	if cmd == "inspect" {
		return a.inspect(q.Details), nil
	}
	q.archive = a
	return query(a.z, cmd, args, q)
}
