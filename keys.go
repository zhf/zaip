package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
	"golang.org/x/term"
)

// Passphrases are only accepted from a terminal or an explicitly supplied FD.
// Never pass parsing errors from credentials through to machine output.
func (o options) password(confirm bool) (string, error) {
	var secret []byte
	var err error
	if o.fd >= 0 {
		var f *os.File
		if o.fd == 0 {
			f = os.Stdin
		} else {
			f = os.NewFile(uintptr(o.fd), "passphrase input")
			if f == nil {
				return "", usageError
			}
			defer f.Close()
		}
		if term.IsTerminal(int(f.Fd())) {
			return "", fail(2, "INSECURE_INPUT", "Use --passphrase for hidden terminal input.")
		}
		// Read only one line and bound the size even on an untrusted pipe.
		secret, err = bufio.NewReaderSize(f, 4098).ReadSlice('\n')
		if err != nil && err != io.EOF {
			return "", badPassword
		}
		secret = bytes.TrimSuffix(bytes.TrimSuffix(secret, []byte("\n")), []byte("\r"))
	} else {
		if o.json || !term.IsTerminal(int(os.Stdin.Fd())) {
			return "", needKey
		}
		read := func(label string) ([]byte, error) {
			fmt.Fprint(os.Stderr, label)
			p, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			return p, err
		}
		secret, err = read("Passphrase: ")
		if err != nil {
			return "", badPassword
		}
		if confirm {
			repeat, err := read("Confirm passphrase: ")
			defer clear(repeat)
			if err != nil || !bytes.Equal(secret, repeat) {
				clear(secret)
				return "", fail(2, "PASSPHRASE_MISMATCH", "The two passphrases differ.")
			}
		}
	}
	defer clear(secret)
	if len(secret) == 0 || len(secret) > 4096 {
		return "", badPassword
	}
	return string(secret), nil
}

func (o options) usesPassword() bool   { return o.passphrase || o.fd >= 0 }
func (o options) usesPublicKeys() bool { return o.recipientsFile != "" || len(o.recipients) > 0 }
func (o options) hasIdentity() bool    { return o.usesPassword() || o.identity != "" }

func (o options) getRecipients() ([]age.Recipient, error) {
	if o.usesPassword() {
		if o.usesPublicKeys() {
			return nil, usageError
		}
		secret, err := o.password(true)
		if err != nil {
			return nil, err
		}
		r, err := age.NewScryptRecipient(secret)
		if err != nil {
			return nil, badPassword
		}
		return []age.Recipient{r}, nil
	}
	if !o.usesPublicKeys() {
		return nil, needKey
	}
	var out []age.Recipient
	if o.recipientsFile != "" {
		f, err := os.Open(o.recipientsFile)
		if err != nil {
			return nil, badRecipient
		}
		defer f.Close()
		out, err = age.ParseRecipients(f)
		if err != nil {
			return nil, badRecipient
		}
	}
	for _, s := range o.recipients {
		if strings.ContainsAny(s, "\r\n") {
			return nil, badRecipient
		}
		rs, err := age.ParseRecipients(strings.NewReader(s))
		if err != nil || len(rs) != 1 {
			return nil, badRecipient
		}
		out = append(out, rs[0])
	}
	if len(out) == 0 {
		return nil, badRecipient
	}
	return out, nil
}

func (o options) getIdentities() ([]age.Identity, error) {
	if o.usesPassword() {
		if o.identity != "" {
			return nil, usageError
		}
		secret, err := o.password(false)
		if err != nil {
			return nil, err
		}
		id, err := age.NewScryptIdentity(secret)
		if err != nil {
			return nil, badPassword
		}
		id.SetMaxWorkFactor(18) // age's default cost, never accept larger requests
		return []age.Identity{id}, nil
	}
	if o.identity == "" {
		return nil, needKey
	}
	f, err := os.Open(o.identity)
	if err != nil {
		return nil, badIdentity
	}
	defer f.Close()
	ids, err := age.ParseIdentities(f)
	if err != nil {
		return nil, badIdentity
	}
	return ids, nil
}

// Generate a native hybrid age identity. Only its public recipient is returned.
func keygen(path string) (any, error) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, fail(1, "KEYGEN_FAILED", "Could not generate a key.")
	}
	err = publish(path, func(w *os.File) error {
		_, err := io.WriteString(w, id.String()+"\n")
		return err
	})
	if err != nil {
		return nil, err
	}
	return result{"recipient": id.Recipient().String()}, nil
}
