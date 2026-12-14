# Architecture and security boundaries

The current program is a single Go package. The archive layer hands the same ZIP reader to query and extraction code regardless of how the file was encrypted. Start with the function that owns the requested behavior.

| Location | Responsibility | Tests to read |
|---|---|---|
| [main.go](../main.go) | `options.parse` validates flags and operands. `run` dispatches commands and `classify` maps failures to public codes | [contract_test.go](../contract_test.go) |
| [commands.go](../commands.go) | The command catalog and flag registrations drive parsing, help, examples, schema and batch eligibility | [commands_test.go](../commands_test.go) |
| [output.go](../output.go) | JSON framing, exact byte accounting, retention of complete rows and final output checks | [output_test.go](../output_test.go) |
| [archive.go](../archive.go) | `options.create`, `options.access`, `openZip` and `publish` handle files, encryption, ZIP opening and publication | [encryption_test.go](../encryption_test.go) |
| [keys.go](../keys.go) | Hidden terminal input, descriptor input, scrypt, age recipients, identities and key generation | [encryption_test.go](../encryption_test.go) |
| [query.go](../query.go) | `query` filters entries. `scanZipEntry` tracks line offsets. `queryBlob` resolves an exact path. `planZipRange` determines access and cost for both plans and reads | [query_test.go](../query_test.go), [benchmark_test.go](../benchmark_test.go) |
| [context.go](../context.go) | Per-entry history and pending grep hits with bounded previews | [context_test.go](../context_test.go) |
| [reference.go](../reference.go) | Archive revisions, token checksums and exact match references | [reference_test.go](../reference_test.go) |
| [directory.go](../directory.go) | Continuation positions for listings and metadata-only inspection | [directory_test.go](../directory_test.go) |
| [batch.go](../batch.go) | Ordered JSONL processing on one unlocked archive with per-request and aggregate budgets | [batch_test.go](../batch_test.go) |
| [zipio.go](../zipio.go) | Streaming creation, path checks, whole-archive CRC work pool and extraction | [zipio_test.go](../zipio_test.go) |

## Following a read

1. `run` selects a command definition and parses arguments with pflag before calling `options.execute`. Machine-mode selection for error output also examines the original arguments before `--`.
2. `options.access` opens a regular file and looks for the age header prefix. An uncredentialed `inspect` of a matching prefix returns a locked, unauthenticated result. A prefix alone proves nothing about the inner content.
3. If credentials are supplied for an encrypted input, `age.DecryptReaderAt` exposes a random-access plaintext view and logical size. `openZip` passes that view to `archive/zip.NewReader`. It rejects ZIP entry encryption. An ordinary ZIP uses the original file as the reader.
4. `query` applies the path filter before opening eligible members. Grep consumes a shared decoded-byte budget across entries. The buffered input can read ahead. An interrupted line cannot become a false match. The result carries a stop reason if coverage is incomplete.
5. `planZipRange` checks the entry size and offset, then clamps the length before adding any prefix. For Store, equal compressed and uncompressed sizes and an `io.ReaderAt` from `File.OpenRaw` establish direct access. The range retains that reader. Deflate and sequential fallback charge the prefix only for nonempty ranges.
6. `blob --plan` returns metadata before opening a decoder or hashing content. `zipRange.read` enforces the same `fitsBudget` check before allocating a buffer or discarding a prefix. A successful slice establishes its own length and hash, without establishing the CRC of an entire entry.
7. `response` moves the query's completeness flag into the outer JSON object. Code 3 is a valid partial response. A caller discarding stdout on all nonzero exits loses useful results.

The [CLI tests](../contract_test.go) compare plans with actual reads on plain and encrypted Store and Deflate entries, including clipped and empty ranges, budget refusals, path errors and missing credentials. The [query tests](../query_test.go) cover damaged Deflate data, unavailable Store data, inconsistent sizes and the signed 64-bit limit. [`make zip64`](../scripts/test-zip64.sh) checks the planned cost and actual bytes at offset 4 GiB.

## Bounded and repeatable queries

- `grepWindow` holds at most N preceding previews and N hits awaiting following lines. It finalizes hits in order, including at EOF and interrupted scans. Context never crosses an entry boundary. Read-ahead counts against the same decode budget as the hit.
- `queryRows` measures encoded rows and separators as they arrive. `finish` accounts for the final envelope, stop reason, cursor and newline. If it must drop a trailing row, the cursor resumes after the last retained row. Blob preflight adds the exact Base64 length and hex digest size to a response with empty content and digest.
- References and cursors contain fixed-width fields and checksums bound to a lazily computed archive revision. Cursors also bind the command and pattern. References include the entry index, byte range and SHA-256 of the match. Always treat tokens as untrusted. Credentials, path ambiguity, ranges and content digests are checked independently. The revision uses file metadata and the ZIP directory. Only `test` verifies the whole archive.
- A batch owns one `archiveView` for the lifetime of its open file. It processes bounded lines serially, reuses the grep reader and emits one response before executing another request. Nested commands cannot specify an archive, credentials, raw output or writes. Plans spend no decode budget. Failed blob reads still consume the reserved work. A closed output pipe stops the loop.

## Following a write

- New packs use `zip.Writer`, optionally wrapped in `age.Encrypt`. ZIP finalization precedes the age writer's close, which finishes the authenticated stream. No intermediate plaintext ZIP is needed for encrypted packing.
- `encrypt` validates the ZIP directory and copies the existing bytes. It leaves the original ZIP intact. `decrypt` writes the authenticated inner stream to a new, plaintext ZIP. Neither operation is a full ZIP CRC test.
- `publish` creates a private temporary file beside its destination, syncs and closes it, then uses a hard link to claim the final name without replacing anything. Filesystems without hard links cannot use this publication path. The parent directory must be trusted. The temporary output is removed on ordinary returns. Abrupt termination may leave it behind.
- `test` and `unpack` authenticate the entire encrypted stream before processing entries. Both call `checkZipTree` through their ZIP handlers. `testZip` validates entries using up to eight workers. Compression and extraction are sequential today.
- `unpackZip` creates a new private directory under an existing parent. It uses `os.Root`, checks paths and types, creates files exclusively, and removes the new tree on an ordinary failure. The directory can be visible during extraction. Crash recovery is outside the current implementation.

## Boundaries to keep visible

| Risk | Behavior and remaining work |
|---|---|
| Resource use | The central directory is materialized before query limits or extraction caps apply. CPU, memory, physical reads and JSON bytes have distinct costs. A decoded-byte cap only limits logical data processing. |
| Credentials | Private identities belong outside the packed tree. The packer excludes its own output and a supplied recipients file. It cannot detect arbitrary secrets. Age protects contents but does not attest the sender. |
| Unsafe paths | Query results can include untrusted member names. Only the extraction path performs full tree validation. Never use a search result directly as an OS path. |
| Error stability | Several query errors are classified by exact message text. Preserve tested public codes during any conversion to typed errors. Keep raw parsing errors out of output. |
| Performance | The benchmark fixtures exercise the query core in memory. They exclude key derivation, CLI startup, archive opening and physical storage. Treat their numbers as local comparisons. |

For complete behavioral examples see [CLI.md](CLI.md). For planned changes see [ROADMAP.md](ROADMAP.md).
