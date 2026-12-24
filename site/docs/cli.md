# CLI Reference

Machine-readable CLI schema: `https://go-ape.jairus.dev/docs/cli.json`

## Subcommands

| Command | Usage | Description |
| --- | --- | --- |
| `build` | `go-ape build [flags] [packages]` | Compile Go/TinyGo packages into one `.com` binary (forwards standard `go build` flags) |
| `pack` | `go-ape pack -o <file> [flags] (--target os/arch=path \| --<os>-<arch> path)...` | Pack pre-built binaries from any compiler into one `.com` binary |
| `inspect` | `go-ape inspect [--tree\|--json] <file>` | Inspect embedded targets, delta tree (`--tree`), or raw manifest JSON (`--json`) |
| `verify` | `go-ape verify <file>` | Verify PE headers, BIOS MBR, PKZIP integrity, offsets, and SHA-256 digests |
| `extract` | `go-ape extract <file> <os/arch> [-o <out>]` | Extract one native platform binary |
| `bench` | `go-ape bench [-n <runs>] [--warmup <n>] <file> [-- <args...>]` | Benchmark warm startup of an APE vs. its extracted native binary |
| `install` | `go-ape install [--dir <path>] [--no-path]` | Install `go-ape` into `~/.go-ape/bin`, configure `PATH`, pre-warm fast-loader |
| `update` | `go-ape update [--version <vX.Y.Z>] [--dir <path>] [--check]` | Self-update from GitHub Releases with SHA-256 verification |
| `uninstall` | `go-ape uninstall [--dir <path>] [--keep-cache]` | Remove `go-ape`, clean `PATH` entry, clear fast-loader cache |
| `install-loader` | `go-ape install-loader [cache-dir]` | Pre-install the shared native fast-loader on this host |
| `install-binfmt` | `sudo go-ape install-binfmt [loader-path]` | Register native loader with Linux `binfmt_misc` (eliminates `/bin/sh` overhead) |
| `uninstall-binfmt` | `sudo go-ape uninstall-binfmt` | Unregister `go-ape` from Linux `binfmt_misc` |
| `version` | `go-ape version` | Print `go-ape` version and format |

## Build & Pack Flags

- `-o, --output <file>`: Output `.com` path (default: `<package>.com` for `build`, required for `pack`)
- `--os <list>`: `windows,darwin,linux,freebsd,netbsd,openbsd,bios` or presets `default`, `unix`, `all` (`build` only)
- `--arch <list>`: `amd64,arm64,riscv64,386,arm,ppc64le,ppc64,s390x,loong64` or presets `default`, `all` (`build` only)
- `--targets <list>`: Explicit `os/arch` pairs or `default`/`unix`/`all` (mutually exclusive with `--os`/`--arch`, `build` only)
- `-t, --target <os/arch=path>` / `--<os>-<arch> <path>`: Input pre-built executable (`pack` only, repeatable)
- `--compress <mode>`: `cape` (default), `zstd`, `lzma`, `gzip`, or `none`
- `--level <fast|default|best|1-3>`: CAPE compression effort (`1`/`fast`, `2`/`default`, `3`/`best`)
- `--fast`: Shorthand for `--level fast`
- `--reproducible`: Enforce `-trimpath`, `-buildid=`, and fixed ZIP timestamps (`build` only)
- `--asset <[zip=]file>`: Bundle an extra file into the PKZIP overlay (repeatable)
- `--metadata <k=v>`: Attach key=value metadata to `.go-ape/manifest.json` (repeatable)
- `--tinygo`: Compile with TinyGo instead of Go (`build` only)
- `--fast-windows`: Embed Windows PE uncompressed at offset 0 for 0ms startup
- `--wine-escape`: Detect Wine (`ntdll!wine_get_version`) in the Windows loader and hand off to host `/bin/sh` so `./app.com` runs natively on Linux even with Wine `binfmt_misc` active (off by default)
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
- `GOAPE_NO_WINE_ESCAPE=1`: Force running the Windows PE under Wine even when built with `--wine-escape`.

## `go-ape inspect --json` Output Schema

```json
{
  "format": "go-ape-v1",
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
      "compressed_size": 539034,
      "uncompressed_size": 1572864,
      "compression": "cape",
      "filter": "bcj-arm64+gopcln",
      "sha256": "..."
    }
  ]
}
```
