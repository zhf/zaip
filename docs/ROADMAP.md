# Development roadmap

See the [CLI reference](CLI.md) for supported commands and the [architecture guide](ARCHITECTURE.md) for implementation details and tests.

## Open work

- **Bound directory costs.** Query limits currently apply after the ZIP reader opens the central directory. Measure startup time and peak memory on increasing entry counts. Investigate size preflight and explicit refusal before promising million-entry browsing. Test separately from the large-single-file case.
- **Measure large transfers.** The sparse ZIP64 test checks logical offsets. Exercise high-entropy data and 100 GiB transfers separately before promising throughput or memory bounds.
- **Stabilize errors.** Replace string matching in `classify` with typed or sentinel query errors in small changes. Prove the existing exit codes and public JSON error codes are preserved.
- **Complete common ZIP workflows.** Start with selection and a dry run for `unpack`, then packing exclusions and optional Store rules. Keep unsafe entries out, report skipped files and never overwrite existing content by default.
- **Improve multi-core throughput.** Benchmark packing, grep and extraction independently. Start with independent files, bounded queues and consistent ordering. Track peak allocation and cancellation alongside throughput. The only worker pool today is full ZIP verification.
- **Optimize frequent range reads.** Evaluate an existing Seekable Zstandard implementation for standalone large files. Preserve ZIP interoperability and verify that a standard Zstandard decoder can recover the entire file. Compare cold opens, repeated tail reads, memory and compression ratio against ZIP Store and Deflate.

  An early format experiment retrieved the final 4 KiB of a 64 MiB synthetic JSONL file. Store read 4 KiB directly, Deflate decoded 64 MiB, and Seekable Zstandard decoded one 256 KiB frame with a 2,065-byte seek table. Measure latency separately in zaip.

## Decisions for a later release

Before introducing a service, remote storage or MCP, measure where CLI startup or repeated data access is the bottleneck. Before persisting an index, specify invalidation, access control and how encrypted archives avoid plaintext metadata leakage. Before promising compatibility with historical zip/unzip scripts, specify the exact commands and their overwrite semantics.
