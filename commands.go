package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/pflag"
)

const version = "0.1.0"

type commandDef struct {
	name, operands, summary string
	minArgs, maxArgs        int
	batchable               bool
	example                 []string
	fields                  map[string]string
}

// Registration, validation, help and schema all consume this catalog. Fields
// describe possible JSON data members, including optional ones.
var commands = []commandDef{
	{"keygen", "PRIVATE.key", "Create an age identity and return its public recipient.", 1, 1, false,
		[]string{"agent.key"}, map[string]string{"recipient": "string"}},
	{"pack", "OUT INPUT...", "Pack a new ZIP or age-encrypted .zip.age file.", 2, 1 << 20, false,
		[]string{"run.zip", "worker.log"}, writeFields()},
	{"encrypt", "IN.zip OUT.zip.age", "Encrypt an existing ZIP without changing its bytes.", 2, 2, false,
		[]string{"run.zip", "sealed.zip.age", "-R", "reader.pub"}, writeFields()},
	{"decrypt", "IN.zip.age OUT.zip", "Authenticate and restore the original ZIP.", 2, 2, false,
		[]string{"sealed.zip.age", "restored.zip", "-i", "agent.key"}, writeFields()},
	{"inspect", "ARCHIVE", "Inspect archive metadata or check lock status.", 1, 1, true,
		[]string{"run.zip", "--details"}, map[string]string{
			"format": "string", "entries": "integer", "scope": "string", "locked": "boolean", "authenticated": "boolean", "encrypted": "boolean",
			"directories": "integer", "files": "integer", "special_entries": "integer", "unsafe_paths": "integer", "methods": "object",
			"compressed_bytes": "decimal", "uncompressed_bytes": "decimal", "top_level": "string[]", "top_level_truncated": "boolean"}},
	{"ls", "ARCHIVE", "List entries in directory order.", 1, 1, true,
		[]string{"run.zip", "--limit", "5"}, listingFields()},
	{"glob", "ARCHIVE GLOB", "List matching archive paths.", 2, 2, true,
		[]string{"run.zip", "worker.log"}, listingFields()},
	{"grep", "ARCHIVE REGEX", "Find the first match on each UTF-8 line.", 2, 2, true,
		[]string{"run.zip", "ERROR", "-C", "1", "--refs"}, map[string]string{
			"matches": "match[]", "decoded_bytes": "decimal", "skipped_entries": "integer", "stop_reason": "string", "encrypted": "boolean", "scope": "string"}},
	{"blob", "ARCHIVE (PATH | --ref TOKEN)", "Read an exact byte range or plan its cost.", 2, 2, true,
		[]string{"run.zip", "worker.log", "--offset", "15", "--length", "12", "--plan"}, map[string]string{
			"path": "string", "offset": "decimal", "length": "decimal", "eof": "boolean", "encoding": "string", "content": "base64", "sha256": "hex",
			"encrypted": "boolean", "scope": "string", "access": "string", "decode_bytes": "decimal", "max_decode": "decimal", "fits_budget": "boolean"}},
	{"batch", "ARCHIVE", "Read JSONL requests on stdin and emit one response per line.", 1, 1, false,
		[]string{"run.zip", "--jsonl"}, map[string]string{"*": "see requested command"}},
	{"test", "ARCHIVE", "Authenticate the whole archive and verify ZIP entries.", 1, 1, false,
		[]string{"run.zip"}, map[string]string{"entries": "integer", "encrypted": "boolean", "scope": "string"}},
	{"unpack", "ARCHIVE -d NEW_DIRECTORY", "Extract to a new directory.", 1, 1, false,
		[]string{"run.zip", "-d", "extracted"}, map[string]string{"output": "string", "entries": "integer", "encrypted": "boolean", "scope": "string"}},
	{"schema", "", "Describe commands, flags, response fields and error codes.", 0, 0, false,
		[]string{}, map[string]string{"version": "string", "commands": "object", "types": "object", "errors": "object", "batch": "object"}},
}

func listingFields() map[string]string {
	return map[string]string{"entries": "entry[]", "skipped_entries": "integer", "next_cursor": "string", "stop_reason": "string", "encrypted": "boolean", "scope": "string"}
}

func writeFields() map[string]string {
	return map[string]string{"output": "string", "encrypted": "boolean"}
}

func lookupCommand(name string) *commandDef {
	for i := range commands {
		if commands[i].name == name {
			return &commands[i]
		}
	}
	return nil
}

func (c *commandDef) flags(o *options) *pflag.FlagSet {
	f := pflag.NewFlagSet(c.name, pflag.ContinueOnError)
	f.SetOutput(io.Discard)
	if c.name == "batch" || o.nested {
		o.json = true
	} else {
		f.BoolVar(&o.json, "json", false, "Write one compact JSON response without prompts")
	}
	if c.batchable || c.name == "schema" {
		f.Int64Var(&o.MaxOutput, "max-output", 0, "Cap the JSON response in bytes including LF (minimum 128, omitted for no cap)")
	}
	if !o.nested && c.name != "keygen" && c.name != "schema" {
		if c.name == "pack" || c.name == "encrypt" {
			f.BoolVar(&o.encrypt, "encrypt", false, "Require encryption and prompt if needed")
			f.StringArrayVarP(&o.recipients, "recipient", "r", nil, "Age public recipient (repeatable)")
			f.StringVarP(&o.recipientsFile, "recipients-file", "R", "", "File of public recipients")
		} else {
			f.StringVarP(&o.identity, "identity", "i", "", "Age identity file")
		}
		if c.name != "batch" {
			f.BoolVarP(&o.passphrase, "passphrase", "p", false, "Read a hidden terminal passphrase")
		}
		f.IntVar(&o.fd, "passphrase-fd", -1, "Read a passphrase from a pipe (0 for stdin except in batch)")
	}
	if c.name == "ls" || c.name == "glob" || c.name == "grep" {
		f.IntVar(&o.Limit, "limit", 50, "Maximum rows, 1–1000")
	}
	if c.name == "ls" || c.name == "grep" {
		f.StringVar(&o.Glob, "glob", "", "Restrict paths to a glob")
	}
	if c.name == "grep" || c.name == "blob" {
		f.Int64Var(&o.MaxDecode, "max-decode", 64<<20, "Positive decoded byte budget")
	}
	switch c.name {
	case "inspect":
		f.BoolVar(&o.Details, "details", false, "Include declared sizes, methods, paths and type counts")
	case "ls", "glob":
		f.StringVar(&o.Cursor, "cursor", "", "Resume with next_cursor from the same listing")
	case "grep":
		f.BoolVar(&o.Refs, "refs", false, "Include opaque references for blob --ref")
		f.IntVarP(&o.Context, "context", "C", 0, fmt.Sprintf("Lines before and after each hit, 0–%d", maxContext))
	case "blob":
		f.StringVar(&o.Ref, "ref", "", "Read an exact hit instead of specifying a path and range")
		f.Int64Var(&o.Offset, "offset", 0, "Zero-based uncompressed byte offset")
		f.Int64Var(&o.Length, "length", 4096, "Bytes to retrieve, 0–1048576")
		f.BoolVar(&o.Plan, "plan", false, "Check access and budget fit without decoding the entry")
		if !o.nested {
			f.BoolVar(&o.Raw, "raw", false, "Write exact bytes, excludes --json and --plan")
		}
	case "batch":
		f.BoolVar(&o.jsonl, "jsonl", true, "Use noninteractive JSON Lines")
		f.IntVar(&o.maxRequests, "max-requests", 100, "Maximum requests, 1–1000")
		f.Int64Var(&o.MaxOutput, "max-output", 8<<20, "Aggregate output bytes including line endings, minimum 200")
		f.Int64Var(&o.MaxDecode, "max-decode", 256<<20, "Aggregate decoded byte budget")
	case "test", "unpack":
		f.Int64Var(&o.maxBytes, "max-bytes", 128<<30, "Maximum expanded archive bytes")
		if c.name == "unpack" {
			f.StringVarP(&o.dest, "dest", "d", "", "New destination directory (required)")
		}
	}
	return f
}

func (c *commandDef) exampleArgs() []string {
	args := append([]string{c.name}, c.example...)
	if c.name != "batch" {
		args = append(args, "--json")
	}
	return args
}

func help(w io.Writer, name string) int {
	if name != "" && lookupCommand(name) == nil {
		name = ""
	}
	fmt.Fprintf(w, "zaip %s   ZIP archives with age encryption\n\n", version)
	for i := range commands {
		c := &commands[i]
		if name != "" && name != c.name {
			continue
		}
		f := c.flags(&options{})
		fmt.Fprintf(w, "  zaip %s\n      %s\n", strings.TrimSpace(c.name+" "+c.operands), c.summary)
		if name != "" {
			f.SetOutput(w)
			f.PrintDefaults()
			fmt.Fprintln(w, "\nExample\n  zaip", strings.Join(c.exampleArgs(), " "))
			return 0
		}
		var flags []string
		f.VisitAll(func(flag *pflag.Flag) {
			switch flag.Name {
			case "json", "identity", "passphrase", "passphrase-fd", "max-output":
				return
			}
			s := "--" + flag.Name
			if flag.Shorthand != "" {
				s = "-" + flag.Shorthand + "/" + s
			}
			flags = append(flags, s)
		})
		if len(flags) > 0 {
			fmt.Fprintln(w, "     ", strings.Join(flags, " "))
		}
	}
	fmt.Fprint(w, usage)
	return 0
}

func schema() result {
	catalog := result{}
	for i := range commands {
		c := &commands[i]
		flags := result{}
		c.flags(&options{}).VisitAll(func(f *pflag.Flag) {
			info := result{"type": f.Value.Type(), "default": f.DefValue, "description": f.Usage}
			if f.Shorthand != "" {
				info["short"] = f.Shorthand
			}
			flags[f.Name] = info
		})
		catalog[c.name] = result{"operands": c.operands, "description": c.summary, "example": c.exampleArgs(), "batchable": c.batchable, "flags": flags, "data_fields": c.fields}
	}
	return result{
		"version": version, "commands": catalog,
		"batch": result{"max_line_bytes": fmt.Sprint(maxRequestLine), "default_request_output": fmt.Sprint(defaultRequestOutput), "request": result{"cmd": "string", "id": "string", "args": "string[]"}},
		"types": result{
			"response": result{"schema": "zaip.v1", "id": "string", "ok": "boolean", "complete": "boolean", "error": "error", "data": "object"},
			"error":    result{"code": "string", "message": "string"},
			"match":    result{"path": "string", "line": "integer", "offset": "decimal", "length": "decimal", "text": "string", "text_truncated": "boolean", "before": "string[]", "after": "string[]", "context_truncated": "boolean", "ref": "string"},
			"entry":    result{"path": "string", "size": "decimal", "dir": "boolean"},
			"decimal":  "decimal string of bytes",
		},
		"errors": map[string]int{
			"ENTRY_NOT_FOUND": 1, "OUTPUT_EXISTS": 1, "READ_FAILED": 1, "WRITE_FAILED": 1, "IO_ERROR": 1, "KEYGEN_FAILED": 1, "ENCRYPT_FAILED": 1,
			"USAGE": 2, "BAD_QUERY": 2, "AMBIGUOUS_ENTRY": 2, "STALE_REF": 2, "STALE_CURSOR": 2, "FORMAT_CONFLICT": 2, "INVALID_RECIPIENT": 2, "INSECURE_INPUT": 2, "PASSPHRASE_MISMATCH": 2,
			"KEY_REQUIRED": 4, "INVALID_IDENTITY": 4, "INVALID_PASSPHRASE": 4, "AUTH_FAILED": 4,
			"INVALID_ZIP": 5, "UNSAFE_ENTRY": 5, "EXPECTED_AGE": 5, "DECRYPT_FAILED": 5,
			"DECODE_LIMIT_EXCEEDED": 6, "OUTPUT_LIMIT_EXCEEDED": 6, "BATCH_LIMIT_EXCEEDED": 6,
			"UNSUPPORTED_ENCRYPTION": 7, "UNSUPPORTED_METHOD": 7,
		},
	}
}
