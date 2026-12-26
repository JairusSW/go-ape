# CLI Reference

Machine-readable CLI schema: `https://go-ape.jairus.dev/docs/cli.json` (also available via `go-ape help --json`).

## Subcommands

| Command | Usage | Description |
| --- | --- | --- |
| `build` | `go-ape build [flags] [packages]` | Compile Go/TinyGo packages into one `.com` binary (forwards standard `go build` flags) |
| `run` | `go-ape run [build-flags] [pkg] [-- args...]` | Build a fast host APE (with `--asset`/`--asset-dir` support) and execute it immediately |
| `pack` | `go-ape pack -o <file> [flags] (--target os/arch=path \| --<os>-<arch> path)...` | Pack pre-built binaries from any compiler into one `.com` binary |
| `inspect` | `go-ape inspect [--tree\|--json] <file>` | Inspect embedded targets, delta tree (`--tree`), or raw manifest JSON (`--json`) |
| `diff` | `go-ape diff [--json] <old.com> <new.com>` | Compare total size, per-target stored sizes, and bundled assets between two APEs |
| `verify` | `go-ape verify [--pubkey <file\|hex>] <file>` | Verify PE headers, BIOS MBR, PKZIP integrity, SHA-256 digests, and optional Ed25519 signature |
| `keygen` | `go-ape keygen [-o <file>]` | Generate an Ed25519 keypair (`<file>` + `<file>.pub`) for signing APE binaries |
| `sign` | `go-ape sign --key <priv-file> <file>` | Verify and sign an APE binary in-place (appends `.go-ape/signature.sig`) |
| `extract` | `go-ape extract <file> <os/arch> [-o <out>]` | Extract one native platform binary |
| `sbom` | `go-ape sbom [--format cyclonedx\|spdx] [-o <file>] <file>` | Generate a CycloneDX 1.5 or SPDX 2.3 JSON SBOM from embedded Go buildinfo |
| `bench` | `go-ape bench [-n <runs>] [--warmup <n>] <file> [-- <args...>]` | Benchmark warm startup of an APE vs. its extracted native binary |
| `doctor` | `go-ape doctor [--json]` | Diagnose Go/TinyGo/Zig toolchains, Wine & Linux `binfmt_misc` conflicts, Rosetta 2, and cache `noexec` |
| `install` | `go-ape install [--dir <path>] [--no-path]` | Install `go-ape` into `~/.go-ape/bin`, configure `PATH`, pre-warm fast-loader |
| `update` | `go-ape update [--version <vX.Y.Z>] [--dir <path>] [--check]` | Self-update from GitHub Releases with SHA-256 verification |
| `uninstall` | `go-ape uninstall [--dir <path>] [--keep-cache]` | Remove `go-ape`, clean `PATH` entry, clear fast-loader cache |
| `install-loader` | `go-ape install-loader [cache-dir]` | Pre-install the shared native fast-loader on this host |
| `install-binfmt` | `sudo go-ape install-binfmt [loader-path]` | Register native loader with Linux `binfmt_misc` and `/etc/binfmt.d/zz-go-ape.conf` |
| `uninstall-binfmt` | `sudo go-ape uninstall-binfmt` | Unregister `go-ape` from Linux `binfmt_misc` |
| `completion` | `go-ape completion <bash\|zsh\|fish\|powershell>` | Generate shell tab-completion script |
| `version` | `go-ape version` | Print `go-ape` version and format |
| `help` | `go-ape help [<cmd> \| --json \| --platforms-json]` | Show per-command help or emit machine-readable CLI/platform JSON |

## Build & Pack Flags

- `-o, --output <file>`: Output `.com` path (default: `<package>.com` for `build`, required for `pack`)
- `--os <list>`: `windows,darwin,linux,freebsd,netbsd,openbsd,bios` or presets `default`, `unix`, `all` (`build` only)
- `--arch <list>`: `amd64,arm64,riscv64,386,arm,ppc64le,ppc64,s390x,loong64` or presets `default`, `all` (`build` only)
- `--targets <list>`: Explicit `os/arch` pairs or presets `default` (6), `unix` (4), `all` (14+BIOS), `max` (all 28) (`build` only)
- `-t, --target <os/arch=path>` / `--<os>-<arch> <path>`: Input pre-built executable (`pack` only, repeatable)
- `--compress <mode>`: `cape` (default, CAPE v4), `zstd`, `lzma`, `gzip`, or `none`
- `--fast`: Faster dev builds (~3× quicker CAPE compression)
- `--low-memory`: Minimize peak RAM during compilation & compression (`160 MiB` limit, 1 target / 2 CAPE workers)
- `--reproducible`: Enforce `-trimpath`, `-buildid=`, and fixed ZIP timestamps (`build` only)
- `--json`: Output build summary (path, size, format, `cape_version`, entries, SHA-256) as JSON (`build` only)
- `--asset <[zip=]file>`: Bundle an extra file into the PKZIP overlay (repeatable)
- `--asset-dir <[zip=]dir>`: Recursively bundle all regular files from a directory into the PKZIP overlay (repeatable)
- `--metadata <k=v>`: Attach key=value metadata to `.go-ape/manifest.json` (repeatable)
- `--tinygo`: Compile with TinyGo instead of Go (`build` only)
- `--cgo`: Enable `CGO_ENABLED=1` and automatically wire `zig cc` for Linux/Windows cross-targets (`build` only)
- `--fast-windows`: Embed Windows PE uncompressed at offset 0 for 0ms startup
- `--no-wine-escape`: Disable automatic Wine detection + `/bin/sh` handoff in the Windows loader (enabled by default when Unix targets are bundled)
- `--auto-assimilate`: Atomically replace APE with host native executable on first writable Unix run
- `--no-loader`: Disable native fast-loaders; use portable POSIX shell cache extraction
- `--no-control-flags`: Disable `--assimilate` and `--go-ape-info` in the produced binary
- `--keep-symbols`: Skip automatic `-s -w` / `-no-debug` stripping (`build` only)
- `--bios`, `--bios-message <text>`, `--bios-code <file>`: Embed 16-bit x86 BIOS MBR
- `-j, --jobs <n>`, `-v, --verbose`: Parallelism and verbose compiler output (`build` only)

## Runtime Flags & Environment Variables

- `./app.com --go-ape-info`: Print format, detected host, and embedded targets.
- `./app.com --assimilate`: Atomically replace `app.com` in-place with the host's native executable (preserving bundled assets).
- `GOAPE_PASSTHROUGH=1`: Forward all flags verbatim to the program for this run.
- `GOAPE_NO_ASSIMILATE=1`: Disable `--auto-assimilate` for this run.
- `GOAPE_CACHE_DIR`: Override Unix loader/cache directory (default: `$XDG_CACHE_HOME/go-ape` or `~/.cache/go-ape`).
- `GOAPE_NO_SIMD=1`: Force scalar bare-spec decode path in native loaders.
- `GOAPE_NO_WINE_ESCAPE=1`: Force running the Windows PE under Wine instead of handing off to host `/bin/sh`.
- `NO_COLOR=1` / `CLICOLOR=0` / `FORCE_COLOR=1`: Control CLI ANSI color output.

## `go-ape inspect --json` Output Schema

```json
{
  "format": "go-ape-v1",
  "cape_version": 4,
  "has_windows_pe": true,
  "has_bios": false,
  "pe_offset": 2048,
  "pe_size": 24576,
  "compression": "cape",
  "control_flags": true,
  "auto_assimilate": false,
  "entries": [
    {
      "os": "darwin",
      "arch": "arm64",
      "role": "unix",
      "offset": 40960,
      "compressed_size": 525000,
      "uncompressed_size": 1572864,
      "compression": "cape",
      "filter": "bcj-arm64+gopcln4",
      "sha256": "..."
    }
  ]
}
```
