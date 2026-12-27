# Platforms & Compression

Machine-readable target matrix: `https://go-ape.jairus.dev/docs/platforms.json`

## Supported OS & Architecture Matrix (28 targets)

| OS | Architectures | Default | Execution Model |
| --- | --- | --- | --- |
| **Windows** | `amd64`, `arm64` | `amd64`, `arm64` | In-RAM PE64 loader on x64 (and sole ARM64); dual-Windows ARM64 caches to `%LOCALAPPDATA%\go-ape` and runs natively |
| **macOS** | `arm64`, `amd64` | `arm64`, `amd64` | Universal Mach-O in-RAM loader (0 payload disk writes) |
| **Linux** | `amd64`, `arm64`, `riscv64`, `386`, `arm`, `ppc64le`, `ppc64`, `s390x`, `loong64` | `amd64`, `arm64` | In-RAM ELF64 loader on `amd64`/`arm64` (+ `memfd_create` for dynamic ELFs, optional `binfmt_misc`); POSIX sh + gzip cache on other arches |
| **FreeBSD** | `amd64`, `arm64`, `riscv64`, `386`, `arm` | opt-in | In-RAM ELF64 loader on `amd64`/`arm64`; POSIX sh + gzip cache on other arches |
| **OpenBSD** | `amd64`, `arm64`, `riscv64`, `386`, `arm` | opt-in | POSIX sh + gzip cache (`$GOAPE_CACHE_DIR`) |
| **NetBSD** | `amd64`, `arm64`, `386`, `arm` | opt-in | POSIX sh + gzip cache (`$GOAPE_CACHE_DIR`) |
| **IBM PC BIOS** | `386` (16-bit x86 real-mode MBR, sector 0, `0x55AA`) | opt-in (`--bios`) | Prints custom `--bios-message` or executes custom `--bios-code` |

All **28 targets** fit in a single `.com` file simultaneously via `go-ape`'s automatic two-stage overflow stub (`.go-ape/stub.sh`).

## Exact Preset Semantics

- **Default (`go-ape build` with no target flags):** 6 targets — `windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`.
- **`--targets unix`:** 4 targets — `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64` (drops Windows `MZ` header for a direct `#!/bin/sh` shebang).
- **`--targets all`:** 14 targets — the 6 defaults + `linux/riscv64`, `freebsd/{amd64,arm64}`, `openbsd/{amd64,arm64}`, `netbsd/{amd64,arm64}`, and `bios`.
- **`--arch all`:** selects all 9 supported architectures (`amd64,arm64,riscv64,386,arm,ppc64le,ppc64,s390x,loong64`).
- **`--targets max`:** selects all 28 targets (all 27 OS/arch + BIOS).

## Compression Modes & Benchmarks

Default compression is **`cape`** (CAPE v4: 4-stream LUT Huffman + LZ77 + `GRLC` Go-symbol-relocating `EXDiff` + BCJ + Go `gopcln4` transforms).

| Mode | Best For | 0–10 MiB Avg (macOS, 6 targets) | 10–50 MiB Avg (macOS, 6 targets) |
| --- | --- | ---: | ---: |
| `native` (1 target) | Baseline | `3.8 ms` · `5.7 MiB` | `10.0 ms` · `28.4 MiB` |
| **`cape` (default)** | Smallest + fastest compressed startup | `5.7 ms` · `5.8 MiB` | `13.4 ms` · `33.8 MiB` |
| `zstd` | Standard Zstandard format | `6.3 ms` · `7.0 MiB` | `17.0 ms` · `38.1 MiB` |
| `lzma` | Standard LZMA1 format | `30.9 ms` · `5.6 MiB` | `95.7 ms` · `30.1 MiB` |
| `gzip` | Plain POSIX `gzip` (`--no-loader`) | `111.6 ms` · `19.0 MiB` | `260.4 ms` · `78.7 MiB` |
| `none` | Zero decompression / zero-copy `mmap` | `4.7 ms` · `35.4 MiB` | `11.6 ms` · `174.0 MiB` |

CAPE always uses maximum compression by default; pass `--fast` for ~3× faster dev builds.
