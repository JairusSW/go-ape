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
- **`--arch all`:** selects `amd64,arm64,riscv64` (pass explicit arches for `386,arm,ppc64le,ppc64,s390x,loong64`).
- **All 28 targets:** pass `--targets windows/amd64,windows/arm64,darwin/arm64,darwin/amd64,linux/amd64,linux/arm64,linux/riscv64,linux/386,linux/arm,linux/ppc64le,linux/ppc64,linux/s390x,linux/loong64,freebsd/amd64,freebsd/arm64,freebsd/riscv64,freebsd/386,freebsd/arm,openbsd/amd64,openbsd/arm64,openbsd/riscv64,openbsd/386,openbsd/arm,netbsd/amd64,netbsd/arm64,netbsd/386,netbsd/arm,bios`.

## Compression Modes & Benchmarks

Default compression is **`cape`** (CAPE v4: 4-stream LUT Huffman + LZ77 + `GRLC` Go-symbol-relocating `EXDiff` + BCJ + Go `gopcln4` transforms).

| Mode | Best For | 0–5 MiB Avg (macOS) | 5–10 MiB Avg (macOS) |
| --- | --- | ---: | ---: |
| `native` (1 target) | Baseline | `3.15 ms` · `2.56 MiB` | `5.41 ms` · `6.00 MiB` |
| **`cape` (default)** | Smallest + fast startup | `7.55 ms` · `2.57 MiB` | `10.98 ms` · `5.20 MiB` |
| `zstd` | Slightly faster start on small CLIs | `6.69 ms` · `3.29 MiB` | `11.42 ms` · `6.61 MiB` |
| `lzma` | Standard LZMA1 format | `19.18 ms` · `2.57 MiB` | `32.23 ms` · `5.20 MiB` |
| `gzip` | Plain POSIX `gzip` fallback | `7.66 ms` · `7.40 MiB` | `11.53 ms` · `16.89 MiB` |
| `none` | Zero decompression / zero-copy `mmap` | `6.29 ms` · `13.34 MiB` | `9.37 ms` · `31.14 MiB` |

Tune CAPE build speed vs size with `--level`:
- `--fast` (`--level fast` / `1`): ~3× faster dev builds.
- `--level default` (`2`): balanced 1-wave CAPE v4 (default).
- `--level best` (`3`): deeper chains + extra refinement pass for releases.
