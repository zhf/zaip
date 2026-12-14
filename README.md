# zaip

Search ZIP, ZIP64 and age-encrypted ZIP archives from the command line. Use a match's byte offset to [check the decode cost](docs/CLI.md#planning-a-blob-read) and read just the matching bytes without extracting files. The `zaip.v1` JSON response tells callers when a search stopped early.

**Experimental.** See the [v0.1.0 release notes](CHANGELOG.md) for capabilities and limitations. zaip has not undergone an independent security audit. Use the [security policy](SECURITY.md) to report vulnerabilities privately.

## First run

Use Go **1.26 or newer**, Make and Bash on Linux or macOS. From the repository root, build and test with the dependencies in `vendor/`.

```sh
go version
make check
./bin/zaip --version
```

`make check` checks formatting, runs vet and tests, builds the executable and runs an encrypted smoke test in a temporary directory. Passphrase tests use real scrypt, so leave several hundred MiB of memory available. For a Go-only environment use `go test -mod=vendor -buildvcs=false ./...` and `go build -mod=vendor -buildvcs=false -o zaip .`.

## Try the agent workflow

After building, run the following from the project root. The example creates a disposable key and an encrypted archive in a fresh directory.

```sh
(
  set -eu
  umask 077
  z="$PWD/bin/zaip"
  demo=$(mktemp -d)
  trap 'rm -rf -- "$demo"' EXIT
  cd "$demo"
  printf 'INFO ok\r\nERROR 授权失败\n' > worker.log
  "$z" keygen reader.key > reader.pub
  "$z" pack run.zip.age worker.log -R reader.pub --json
  "$z" inspect run.zip.age --json
  "$z" grep run.zip.age '授权失败' --glob '*.log' -C1 --refs --max-output 2048 -i reader.key --json
  "$z" blob run.zip.age worker.log --offset 15 --length 12 -i reader.key --max-decode 27 --plan --json
  "$z" blob run.zip.age worker.log --offset 15 --length 12 -i reader.key --max-decode 27 --raw
  printf '\n'
)
```

The locked inspection reveals no member names. Grep finds the term on line 2 and includes the preceding line and a reusable match reference. Deflate requires decoding the first 15 bytes to reach the 12-byte match. The plan reports `decode_bytes` of `"27"` and `fits_budget` of `true`. The raw read returns exactly `授权失败`.

In automation, check `complete` before interpreting an empty search. To [revisit a hit](docs/CLI.md#revisiting-a-hit), pass its `ref` to `blob --ref`. Use [batch](docs/CLI.md#batch-queries) for several requests against one unlocked archive. See `zaip help grep` for human-readable help and `zaip schema --json` for the command catalog.

## Project documentation

| File | Purpose |
|---|---|
| [Current CLI contract](docs/CLI.md) | Commands, credentials, limits, JSON fields and exit statuses |
| [Architecture](docs/ARCHITECTURE.md) | Where to edit, how data moves and what is authenticated |
| [Roadmap](docs/ROADMAP.md) | Open work on ZIP workflows, reliability and performance |
| [Contributor guidance](AGENTS.md) | Working conventions, invariants and checks |

## Developer commands

| Run | What it does |
|---|---|
| `make build` | Produce a local `bin/zaip` |
| `make check` | Run the normal offline checks and the CLI smoke test |
| `make race` | Run the tests with the Go race detector. Requires a supported platform and C compiler |
| `make interop` | Check both directions against `age`, `age-keygen`, `zip` and `unzip` installed on PATH |
| `make zip64` | Pack and verify an encrypted sparse input, then plan and read the ten bytes starting at 4 GiB. Requires sparse file support |
| `make bench` | Compare two tail-read methods and a complete log search. Use `BENCHTIME=2s` for longer runs |
| `make fmt` | Format the project's top-level Go files |
| `make clean` | Remove the local executable |

If you change dependencies, use a connected environment to run `go mod tidy`, `go mod verify` and `go mod vendor`. Review the lockfile, generated changes and [third-party notices](THIRD-PARTY-NOTICES.txt) together.

## License

zaip is available under the [MIT License](LICENSE). Vendored dependencies retain their own licenses. See [third-party notices](THIRD-PARTY-NOTICES.txt) for the dependency and Go runtime notices.
