# zaip CLI contract

Use `zaip COMMAND ... --json` for automation or `batch` for a JSONL stream. Place the command first. Quote patterns so the shell leaves them intact. For operands starting with a dash, put options before `--` and pass the operands after it. Top-level `--help`, `help` and `--version` return plain text. Run `zaip help grep` or `zaip grep --help` for command-specific flags and an example.

## Commands

| Invocation after `zaip` | Options and behavior |
|---|---|
| `keygen PRIVATE.key` | Writes a fresh hybrid age identity. Returns the public key as `data.recipient` or plain text without `--json`. |
| `pack OUT INPUT...` | Recursively packs ZIP/ZIP64 with Deflate. Use `.zip` for plaintext or `.zip.age` with write credentials. A directory keeps its basename. Passing `.` packs its contents. |
| `encrypt IN.zip OUT.zip.age` | Wraps existing ZIP bytes with write credentials. The source remains in place. |
| `decrypt IN.zip.age OUT.zip` | Authenticates and reproduces the plaintext ZIP. Use `test` to check entry CRCs. |
| `schema` | Describe commands, flags, examples, defaults, result fields and error codes. |
| `inspect ARCHIVE` | Reports format, encryption, authentication and lock status. An open ZIP includes its entry count and scope `metadata`. Use `--details` for a directory summary. |
| `ls ARCHIVE` | Optional `--glob PATTERN`, `--limit N` and `--cursor TOKEN`. Returns `entries` with `path`, `size` and `dir`. |
| `glob ARCHIVE PATTERN` | Same list shape, with `--limit N` and `--cursor TOKEN`. Match the entire slash-separated path. Use `**` to span directories. |
| `grep ARCHIVE REGEX` | Go regexp, first hit per matching UTF-8 line. Accepts `--glob PATTERN`, `--limit N`, `-C N`, `--refs` and `--max-decode N`. |
| `blob ARCHIVE PATH` | Exact regular file. Accepts `--offset N`, `--length N`, `--max-decode N` and either [`--plan`](#planning-a-blob-read) or `--raw`. Duplicate names are ambiguous. |
| `blob ARCHIVE --ref TOKEN` | Recover the exact bytes of a hit returned by `grep --refs`. Accepts `--raw` or `--json` and the usual budgets. |
| `batch ARCHIVE [--jsonl]` | [Read-only JSONL requests](#batch-queries) on one open archive. Accepts aggregate `--max-requests`, `--max-output` and `--max-decode`. |
| `test ARCHIVE` | Checks the full encrypted stream if present, validates paths and verifies ZIP entries with up to eight workers. Accepts `--max-bytes N`. |
| `unpack ARCHIVE -d NEW_DIR` | Extracts all entries into a new directory under an existing trusted parent. Accepts `--dest` for `-d` and `--max-bytes N`. |

## Discovery and directory pages

`zaip schema --json` returns a catalog keyed by command name in `data.commands`. Each entry includes an example argument array, the operands, flags with defaults as strings, possible `data_fields` and a `batchable` boolean. The zero default for query `max-output` means the flag is absent. `data.types` describes the envelope and nested records. `data.errors` maps stable error codes to CLI exit statuses.

`inspect --details` reads only directory metadata. It adds declared `compressed_bytes` and `uncompressed_bytes` totals, counts of regular files, directories, special entries, unsafe paths and compression methods, plus up to ten distinct safe top-level names in archive order. `top_level_truncated` marks omitted names, including those over 256 bytes. Counts describe the directory as supplied. Use `test` for verification before relying on contents or extracting. Without credentials a locked age envelope reveals only its public lock status, even with `--details`.

When `ls` or `glob` has more rows, use `data.next_cursor` from the partial reply as `--cursor TOKEN` on the next call. Keep the archive, command and pattern fixed. The page size and output budget can change. A stale or mismatched cursor gives `STALE_CURSOR` (exit 2). Restart the listing in that case. If an output budget fits no rows, increase it and retry the same page. Skipped entries count toward incomplete coverage across pages. Each invocation still opens the ZIP directory.

## Credentials and safety

For encrypted writes, use repeatable `-r KEY` (`--recipient`) or `-R FILE` (`--recipients-file`, one public recipient per line). For encrypted reads, use `-i FILE` (`--identity`). Native hybrid and X25519 keys are supported. Keep private keys outside input directories.

Alternatively, use `-p` (`--passphrase`) for a hidden terminal prompt or `--passphrase-fd N` for one line from a nonterminal descriptor, up to 4096 bytes excluding the line ending. Descriptor 0 reads stdin. JSON mode never prompts. `--encrypt` on a write with no credentials selects the interactive passphrase path. Never mix passphrase and key modes. ZIP entry encryption is unsupported.

Outputs must be new. File publication requires hard links. Extraction rejects traversal, name collisions and special files. Treat query results as untrusted plaintext. Encrypted queries authenticate accessed chunks only. To check the whole archive use `test`.

## Search and byte ranges

For a reproducible example, run in a fresh directory with zaip on PATH.

```sh
printf 'INFO ok\r\nERROR 授权失败\n' > worker.log
zaip pack run.zip worker.log
zaip grep run.zip '授权失败' --glob '*.log' --json
```

The search returns the following object, shown with indentation.

```json
{
  "schema": "zaip.v1",
  "ok": true,
  "complete": true,
  "data": {
    "encrypted": false,
    "scope": "accessed_data",
    "decoded_bytes": "28",
    "skipped_entries": 0,
    "matches": [{
      "path": "worker.log",
      "line": 2,
      "offset": "15",
      "length": "12",
      "text": "ERROR 授权失败",
      "text_truncated": false
    }]
  }
}
```

Use `zaip blob run.zip worker.log --offset 15 --length 12 --raw` to recover the matched bytes. Lines start at 1. Byte offsets start at 0 in the uncompressed entry and count CRLF exactly. A clipped preview sets `text_truncated` independently of search completeness.

- Supply sizes as decimal byte counts. JSON sizes, offsets, lengths and decoded byte counts use decimal strings.
- `--limit` defaults to 50 and accepts 1–1000. Grep stops collecting hits at the limit, even if that was the final match. Listings report the limit when another matching row exists.
- `--max-decode` must be positive and defaults to 67108864. Grep counts bytes read across eligible entries, including buffered reads.
- Blob defaults to offset 0 and length 4096. Length accepts 0–1048576. The range ends at the earlier of the requested end and EOF. An offset at EOF is valid. An offset past EOF gives `BAD_QUERY`.
- A blob read returns Base64 `content`, `encoding`, `sha256`, `path`, `offset`, actual `length` and `eof`. The digest covers the returned slice. `--raw` writes bytes directly and excludes both `--json` and `--plan`.
- `--max-bytes` defaults to 137438953472 expanded bytes for test and unpack. Pack, test and unpack allow up to 1,000,000 entries. ZIP readers load the directory before applying these limits.

## Grep context

Use `grep ARCHIVE REGEX -C N` or `--context N` for 0–32 lines on each side of each hit. Zero (the default) keeps the original fields. Positive values add `before` and `after` arrays of strings in file order. Adjacent hits share overlapping lines. Context stays inside the entry and strips line endings only for display. The match offset and length still identify the original bytes.

Neighbor previews stop at a UTF-8 boundary within 512 bytes. `context_truncated` signals clipped neighbors or an interrupted window. Natural file boundaries leave it false. `text_truncated` describes only the matching line. After reaching the hit limit, grep may read up to N more lines for context within the same decode budget. The response remains partial.

## Revisiting a hit

Add `--refs` to grep to include an opaque `ref` in each hit. Pass the string unchanged to `zaip blob run.zip --ref "$ref" --raw`. Omit the path, offset, length and `--plan`. Reading the reference verifies the match digest before writing any bytes. A reference gives no access to an encrypted archive without the usual credentials.

The revision check uses file size, modification time, encryption status and ZIP directory metadata. Moving to a copy with a different timestamp can invalidate a reference. This check is independent of whole-archive verification. On `STALE_REF`, repeat the search. Duplicate paths still give `AMBIGUOUS_ENTRY`.

## Planning a blob read

Use `blob --plan` to check the decode budget before requesting bytes. For the match above, try a budget of 12 bytes.

```sh
zaip blob run.zip worker.log --offset 15 --length 12 --max-decode 12 --plan --json
```

```json
{
  "schema": "zaip.v1",
  "ok": true,
  "complete": true,
  "data": {
    "path": "worker.log",
    "offset": "15",
    "length": "12",
    "access": "sequential",
    "decode_bytes": "27",
    "max_decode": "12",
    "fits_budget": false,
    "encrypted": false,
    "scope": "metadata"
  }
}
```

A valid plan exits 0. **Check `data.fits_budget` before reading.** Here Deflate requires decoding the 15-byte prefix and the 12-byte match. Removing `--plan` with the same budget gives exit 6 and `DECODE_LIMIT_EXCEEDED`. A budget of 27 bytes covers this read.

| Access | Uncompressed bytes charged to `--max-decode` |
|---|---|
| `direct` | Actual `length` for a directly addressable Store entry |
| `sequential` | `offset + length` for Deflate or a Store entry without random access |
| Either, with actual `length` zero | 0, including a request starting at EOF |

Planning uses the same path, range and credential checks as reading. An encrypted archive requires credentials even for an empty range. Without them the result is `KEY_REQUIRED` (exit 4) with no entry data. Combining `--plan` with `--raw` or using it outside `blob` gives `USAGE` (exit 2).

`scope: "metadata"` covers the ZIP directory, any required local header and the age chunks needed to access them. Planning skips payload decoding and returns no content or digest. A damaged payload may still fail when read. Use `test` for whole-archive verification. The charge excludes physical I/O, authentication work, CPU time and output size.

## Limiting JSON output

Use `--max-output N` with `--json` on schema, inspect, ls, glob, grep or blob. The limit covers the entire UTF-8 response including JSON escaping, Base64, the envelope and the final newline. Omitting the flag keeps existing output uncapped. Values below 128 are invalid arguments and return an ordinary usage error before archive access.

Listings and searches keep a prefix of whole rows. Exit 3 with `stop_reason: "output_limit"` means more rows were omitted, even if the array is empty. Increase the budget or narrow the glob. If even the required response won't fit, exit 6 returns `OUTPUT_LIMIT_EXCEEDED`. Blob replies are all or nothing. The CLI sizes the encoded slice before decoding it. Small budgets may shorten diagnostic messages while preserving error codes.

## Batch queries

Use `batch` to open and unlock one archive once. It always uses JSONL, with an optional explicit `--jsonl` flag. Supply credentials on the command. Standard input is reserved for requests, so use an identity file or a nonzero passphrase descriptor. Batch never prompts.

```sh
zaip batch run.zip --jsonl <<'JSONL'
{"id":"find","cmd":"grep","args":["授权失败","-C","1","--refs"]}
{"id":"cost","cmd":"blob","args":["worker.log","--offset","15","--length","12","--plan"]}
{"id":"read","cmd":"blob","args":["worker.log","--offset","15","--length","12"]}
JSONL
```

Each input line contains a `cmd` of `inspect`, `ls`, `glob`, `grep` or `blob`. Supply operands and flags in an optional `args` array of strings. Omit the archive, credentials and output mode. An optional `id` accepts 1–64 ASCII letters, digits, underscores, dots or hyphens. The default is the one-based input line number as a string.

Each response is one compact `zaip.v1` object with a top-level `id`, in request order. A malformed or failed request gets its own error and processing continues. Exit 0 means all responses were complete. Exit 3 means at least one response failed or was partial. This includes a batch that followed every cursor to the final page. An archive opening error produces a single error without a request ID.

| Budget | Per request | Whole batch |
|---|---|---|
| Input | Up to 64 KiB per line including LF | `--max-requests` defaults to 100 and accepts 1–1000 |
| Decode | Grep and blob default to 64 MiB | `--max-decode` defaults to 256 MiB |
| Output | `--max-output` defaults to 2 MiB, minimum 136 plus the ID length | `--max-output` defaults to 8 MiB, minimum 200 bytes |

The smaller of the request and remaining batch budgets applies. Plans consume no decode bytes. Blob reads reserve the planned cost even if a read fails. When decode bytes run out, metadata requests can still succeed. An excessive line or request count stops processing with exit 6 and `BATCH_LIMIT_EXCEEDED`. If the remaining output budget cannot frame another response, the batch stops with exit 6 after the last intact line.

## Exit status and recovery

JSON mode writes one object to stdout. Parse `data` when `ok=true`. Failures carry `error.code` and `error.message`. Branch on the code. Keep stdout even for exit 3.

| Exit | Meaning or possible error codes |
|---|---|
| 0 | Complete result, including a full search with zero matches |
| 1 | `ENTRY_NOT_FOUND`, `OUTPUT_EXISTS`, `READ_FAILED`, `WRITE_FAILED`, `IO_ERROR`, `KEYGEN_FAILED`, `ENCRYPT_FAILED` |
| 2 | `USAGE`, `BAD_QUERY`, `AMBIGUOUS_ENTRY`, `STALE_REF`, `STALE_CURSOR`, `FORMAT_CONFLICT`, `INVALID_RECIPIENT`, `INSECURE_INPUT`, `PASSPHRASE_MISMATCH` |
| 3 | Partial result with `ok=true` and `complete=false` |
| 4 | `KEY_REQUIRED`, `INVALID_IDENTITY`, `INVALID_PASSPHRASE`, `AUTH_FAILED` |
| 5 | `INVALID_ZIP`, `UNSAFE_ENTRY`, `EXPECTED_AGE`, `DECRYPT_FAILED` |
| 6 | `DECODE_LIMIT_EXCEEDED`, `OUTPUT_LIMIT_EXCEEDED`, `BATCH_LIMIT_EXCEEDED` |
| 7 | `UNSUPPORTED_ENCRYPTION`, `UNSUPPORTED_METHOD` |

For partial results, inspect `data.stop_reason` (`result_limit`, `decode_limit`, `output_limit` or `skipped_entries`) and `data.skipped_entries`. Binary content, invalid UTF-8 or a line filling the 1 MiB buffer without a newline can end a file's scan early. Narrow the glob or adjust the appropriate budget. Only a complete search with an empty `matches` array establishes absence in the requested scope.

See [command dispatch](../main.go), [credential handling](../keys.go), [archive access](../archive.go), [query behavior](../query.go) and [ZIP validation](../zipio.go).
