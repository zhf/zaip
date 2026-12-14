// zaip is a ZIP CLI with authenticated age encryption and bounded agent queries.
package main

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

const usage = `
Run zaip help COMMAND for options and an example or zaip schema --json for automation.
Read encrypted archives with --identity KEY_FILE, --passphrase for a hidden
terminal prompt, or --passphrase-fd N for a pipe (0 = stdin). For encryption,
choose a passphrase OR one or more age public recipients. Use --json for
noninteractive, versioned output. Numeric sizes are decimal bytes.
--max-decode bounds grep/blob (default 64 MiB), --max-bytes bounds test/unpack
(default 128 GiB). Blob default 4096 bytes, maximum 1 MiB. No overwrites.
Use blob --plan to check the access method and decode cost from metadata.
A valid plan exits 0 even when fits_budget is false.
JSON queries accept --max-output N to limit the entire reply including LF.
`

type result = map[string]any
type failure struct {
	status    int
	code, msg string
}

func (f *failure) Error() string                 { return f.msg }
func fail(status int, code, msg string) *failure { return &failure{status, code, msg} }

var (
	usageError   = fail(2, "USAGE", "Invalid arguments. Run zaip --help for usage.")
	needKey      = fail(4, "KEY_REQUIRED", "Supply a recipient for encryption, an identity for reading, or a passphrase via terminal or --passphrase-fd.")
	badRecipient = fail(2, "INVALID_RECIPIENT", "Use a valid age public recipient or recipients file.")
	badIdentity  = fail(4, "INVALID_IDENTITY", "Cannot read an age identity file.")
	badPassword  = fail(4, "INVALID_PASSPHRASE", "Provide one nonempty passphrase of at most 4096 bytes.")
	authError    = fail(4, "AUTH_FAILED", "Cannot authenticate this archive. Check the credentials and the integrity of the file.")
	corrupt      = fail(5, "INVALID_ZIP", "The archive is damaged or is not a ZIP file.")
	existsError  = fail(1, "OUTPUT_EXISTS", "Choose an output that does not already exist.")
	inputError   = fail(1, "READ_FAILED", "Cannot read the requested input.")
	writeError   = fail(1, "WRITE_FAILED", "Cannot create or complete the output.")
)

func classify(err error) *failure {
	var f *failure
	switch {
	case errors.As(err, &f):
		return f
	case errors.Is(err, errZipBudget) || err.Error() == "DECODE_LIMIT_EXCEEDED":
		return fail(6, "DECODE_LIMIT_EXCEEDED", "Processing would exceed the configured limit.")
	case errors.Is(err, errZipEncrypted):
		return fail(7, "UNSUPPORTED_ENCRYPTION", "Use an age-wrapped ZIP. ZIP entry encryption is unsupported.")
	case errors.Is(err, errZipUnsafe):
		return fail(5, "UNSAFE_ENTRY", "Rejected an unsafe entry, duplicate name or unsupported file type.")
	case errors.Is(err, errZipSource):
		return inputError
	case errors.Is(err, errZipOutput):
		return writeError
	case errors.Is(err, os.ErrExist):
		return existsError
	case errors.Is(err, zip.ErrAlgorithm):
		return fail(7, "UNSUPPORTED_METHOD", "Unsupported ZIP compression method.")
	case errors.Is(err, zip.ErrFormat), errors.Is(err, zip.ErrChecksum), errors.Is(err, io.ErrUnexpectedEOF):
		return corrupt
	}
	switch err.Error() {
	case "regular file not found":
		return fail(1, "ENTRY_NOT_FOUND", "No matching regular file.")
	case "ambiguous archive path":
		return fail(2, "AMBIGUOUS_ENTRY", "More than one matching file.")
	case "invalid regular expression", "invalid archive glob", "invalid archive path", "empty glob pattern", "invalid offset or entry size", "unsupported ZIP entry":
		return fail(2, "BAD_QUERY", err.Error())
	}
	return fail(1, "IO_ERROR", "Archive access failed. Check integrity and filesystem permissions.")
}

type options struct {
	queryOptions
	nested, jsonl                  bool
	maxRequests                    int
	json, passphrase, encrypt      bool
	identity, recipientsFile, dest string
	recipients                     []string
	fd                             int
	maxBytes                       int64
}

func (o *options) parse(cmd string, argv []string) ([]string, error) {
	c := lookupCommand(cmd)
	if c == nil || (o.nested && !c.batchable) {
		return nil, usageError
	}
	flags := c.flags(o)
	minN, maxN := c.minArgs, c.maxArgs
	if flags.Parse(argv) != nil {
		return nil, usageError
	}
	if cmd == "batch" && (!o.jsonl || o.fd == 0 || o.maxRequests < 1 || o.maxRequests > 1000 || o.MaxDecode <= 0 || o.MaxOutput < minBatchOutput) {
		return nil, usageError
	}
	// Empty, disabled or conflicting credential flags must never turn a
	// requested encrypted write into an ordinary ZIP.
	if (flags.Changed("cursor") && o.Cursor == "") || (flags.Changed("max-output") && (!o.json || o.MaxOutput < minOutput)) ||
		(flags.Changed("passphrase-fd") && o.fd < 0) || (flags.Changed("identity") && o.identity == "") ||
		(flags.Changed("recipients-file") && o.recipientsFile == "") || (flags.Changed("encrypt") && !o.encrypt) ||
		(flags.Changed("passphrase") && !o.passphrase) || (o.passphrase && o.fd >= 0) ||
		(o.usesPassword() && (o.identity != "" || o.usesPublicKeys())) ||
		(o.json && o.Raw) || (cmd == "unpack" && o.dest == "") || o.maxBytes < 0 ||
		(flags.Lookup("limit") != nil && (o.Limit < 1 || o.Limit > 1000)) ||
		(cmd == "grep" && (o.MaxDecode <= 0 || o.Context < 0 || o.Context > maxContext)) || (cmd == "blob" && !o.validBlobOptions()) {
		return nil, usageError
	}
	if flags.Changed("ref") {
		if o.Ref == "" || o.Plan || flags.Changed("offset") || flags.Changed("length") {
			return nil, usageError
		}
		minN, maxN = 1, 1
	}
	if o.nested {
		minN--
		maxN--
	}
	args := flags.Args()
	if len(args) < minN || len(args) > maxN {
		return nil, usageError
	}
	return args, nil
}

func (o options) execute(cmd string, args []string, stdout io.Writer) (any, error) {
	switch cmd {
	case "schema":
		return schema(), nil
	case "keygen":
		return keygen(args[0])
	case "pack", "encrypt":
		return o.create(cmd, args)
	default:
		return o.access(cmd, args, stdout)
	}
}

func run(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 || argv[0] == "--help" || argv[0] == "help" || argv[0] == "-h" {
		name := ""
		if len(argv) > 1 && argv[0] == "help" {
			name = argv[1]
		}
		return help(stdout, name)
	}
	if argv[0] == "--version" {
		fmt.Fprintln(stdout, "zaip", version)
		return 0
	}
	if len(argv) == 2 && (argv[1] == "--help" || argv[1] == "-h") && lookupCommand(argv[0]) != nil {
		return help(stdout, argv[0])
	}
	args := argv
	if i := slices.Index(args, "--"); i >= 0 {
		args = args[:i]
	}
	machine := argv[0] == "batch" || slices.Contains(args, "--json") || slices.Contains(args, "--json=true")
	o := options{fd: -1}
	operands, err := o.parse(argv[0], argv[1:])
	// A parse error may precede the output flag. In that case the short
	// usage response must fit even the smallest valid limit.
	if err != nil && slices.ContainsFunc(args, func(arg string) bool {
		return arg == "--max-output" || strings.HasPrefix(arg, "--max-output=")
	}) {
		o.MaxOutput = minOutput
	}
	var data any
	if err == nil {
		machine = machine || o.json
		o.json = machine
		if machine && o.Raw {
			return writeResponse(stdout, nil, usageError, "", true, o.MaxOutput)
		}
		data, err = o.execute(argv[0], operands, stdout)
		if status, ok := data.(batchExit); ok {
			return int(status)
		}
	}
	if err != nil && !machine {
		e := classify(err)
		fmt.Fprintf(stderr, "zaip: %s: %s\n", e.code, e.msg)
		return e.status
	}
	if raw, ok := data.([]byte); ok && err == nil {
		if _, err := stdout.Write(raw); err != nil {
			return 1
		}
		return 0
	}
	if argv[0] == "keygen" && !machine {
		if _, err := fmt.Fprintln(stdout, data.(result)["recipient"]); err != nil {
			return 1
		}
		return 0
	}
	return writeResponse(stdout, data, err, "", machine, o.MaxOutput)
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
