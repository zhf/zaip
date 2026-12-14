# Release notes

## v0.1.0 (unreleased)

This first experimental version of zaip lets people and agents query archives without extracting them to disk.

- Pack, inspect, verify and unpack ZIP and ZIP64 archives. Encrypt and decrypt whole ZIP files with age.
- Page through listings with `ls` and `glob`. Search UTF-8 text with `grep`, request surrounding lines with `-C` and retrieve a match with `blob --ref`.
- Estimate the cost of a byte range with `blob --plan`. Bound decoded bytes and JSON output separately.
- Discover commands with `schema --json` and run ordered, read-only JSONL requests against one open archive with `batch`.

### Limitations

ZIP entries support Store and Deflate. Encrypted archives use an outer age envelope. ZIP entry encryption is unsupported. A query authenticates only the encrypted chunks it accesses. Run `zaip test` for whole-archive verification.

Opening an archive loads its central directory before query limits apply. A short read near the end of a Deflate entry can require decoding the entire prefix. See the [CLI contract](docs/CLI.md) for budgets, partial results and exit statuses.
