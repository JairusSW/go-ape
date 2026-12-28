# Changelog

Notable user-facing changes to `go-ape` are recorded here.

## [0.5.1] - 2026-12-28

### Fixed

- **`os.Executable()` now resolves to the `.com` file path out of the box on Linux, macOS, FreeBSD, OpenBSD, and NetBSD** ([#3](https://github.com/JairusSW/go-ape/issues/3)): Linux/FreeBSD loaders (`4c`) and the POSIX shell fallback pass a PID-scoped `GOAPE_EXE=<pid>:<abs_path>` (cleared before `main()`), macOS resolves relative `self_path` via `getcwd()` in `apple[0]`, and `go-ape build` applies a deterministic cached stdlib `-overlay` so `os.Executable()` → `filepath.EvalSymlinks()` → `filepath.Dir()` works identically across Windows, macOS, Linux, and BSD without `--auto-assimilate`.
- **Two-stage overflow stub + `--asset`**: Fixed `.go-ape/stub.sh` local header offset calculation in `ape/zip.go` when combined with embedded assets.

### Performance

- **Near-native startup with `4c` fast-loaders**: Added background async `dlopen()` (`predl_async_worker`), a unified parallel `LC_DYLD_INFO_ONLY` pool (`mprotect` + parallel `sys_icache_invalidate` + fast 1-pass Go rebase + concurrent `bind`), `MAX_CAPE_WORKERS=16` dynamic work-stealing across macOS/Linux/Windows CAPE loaders, and `-O2` across all CAPE loaders — cutting 10–50 MiB startup to `13.4 ms` (`+3.4 ms` over native, `3.5 ms` faster than `zstd`) and 0–10 MiB to `5.7 ms` (`+1.9 ms` over native).

### Changed

- **Lowered minimum Go version to Go 1.18** (`go.mod` + `klauspost/compress v1.17.2`) with zero lost features or breaking changes, and added automatic Go toolchain version detection in `builder` so `go-ape build` compiles target programs all the way back to **Go 1.10+**.

## [0.5.0] - 2026-12-25

### Added

- **`--low-memory` flag (`goape.WithLowMemory()`, `goape.PackLowMemory()`)**: Tightens compilation and compression memory (`160 MiB` Go memory limit, 1 target at a time, 2 CAPE frame workers, `-j 1`) for 2–4 GB VMs and tight CI containers.
- **Interactive fast-loader prompt & Linux `binfmt_misc` tip**: `go-ape install` and `install.sh` now prompt to pre-warm the native fast-loader when run interactively (auto-enabling in non-interactive shells unless `--no-loader` / `GOAPE_NO_LOADER=1` is set) and print a `sudo go-ape install-binfmt` tip on Linux when an active Wine/WSL `MZ` handler is detected.

### Performance

- **CAPE beats `zstd` on startup across all workloads (both direct and via `/bin/sh`)**: Rebuilt all 21 native C loaders with optimized CAPE v4 decode + unfilter (`capedec.h`, `goape_hdr.h`), fused parallel `apply_chained_fixups` + `sys_icache_invalidate` and payload-slice `mmap` in `loader_darwin.c`, balanced `4`/`8`/`12`/`15`-frame layouts, and 1-wave `fastDecode` with deep DP search.
- **~18× lower peak build/pack RAM (`6.3–7.5 GB` → `~360 MB`) while beating `v0.4.0` build times**: Shared immutable `capeDictIndex`, 1-slot `capeHeadPool`, `sync.Pool`-backed worker scratch, immediate `suffixIndex` release before CAPE frame compression, and `debug.SetMemoryLimit(290 MiB)` by default.

### Changed

- **Removed `--level` flag (always uses `best`)**: CAPE now always runs at maximum compression (`best`) out of the box with no `--level` flag needed; pass `--fast` for ~3× faster dev builds.
- **Docs**: Aligned native installers (`install.sh` / `install.ps1`) and `go run ... install` as the recommended install methods (both set up `PATH` and pre-warm the fast-loader).

### Fixed

- **Wine escape on cold Linux hosts (e.g. `go install` or end-user machines without `go-ape` installed)**: `try_escape_wine` in `loader/loader_windows.c` now restores a standard Unix `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`) when Wine overwrites `PATH` with Windows paths, fixing POSIX stub commands (`uname`/`dd`/`gzip`) when no pre-warmed fast-loader is present.

## [0.4.0] - 2026-12-24

### Added

- **CAPE v4 codec & `4a` fast-loaders (`cape_version: 4`, `gopcln4`, `GRLC`)**:
  - Go-structure-aware `gopcln4` transform with phase-accurate `!first` `pctab` kind-splitting (`pcsp`, `pcfile`, `pcln`, `pcdata`) and columnar `_func` fixed fields.
  - `GRLC` Go-symbol-relocating `EXDiff` relocating ARM64 `BL` and x86-64 `E8/E9` `CALL`/`JMP` targets across same-arch OS deltas (~`-175 KiB` on `httpd`, ~`-250 KiB` on `go-ape`).
  - Optional 2-wave cross-frame dictionary (`--level best`) while keeping 1-wave parallel decode as default; CAPE v4 now beats `lzma` in binary size at ~3× faster startup.
- **Whole-file Ed25519 signing & single-URL `selfupdate`**:
  - `go-ape keygen`, `go-ape sign --key <priv> <file>`, and `go-ape verify --pubkey <file|hex> <file>` (`goape.GenerateSigningKey`, `goape.SignFile`, `goape.VerifySignature`).
  - Signatures cover a whole-file SHA-256 digest of every byte prior to `.go-ape/signature.sig` (DOS MZ, BIOS MBR, POSIX shell stub, `#z:` table, Windows PE, native loaders, payloads, assets, manifest) plus all non-signature PKZIP Central Directory records.
  - New `github.com/JairusSW/go-ape/selfupdate` package for single-URL atomic `.com` updates with SHA-256 + Ed25519 verification.
- **New CLI commands & build ergonomics**:
  - `go-ape doctor [--json]` (checks Go, TinyGo, Zig, Wine & Linux `binfmt_misc` MZ conflicts, Rosetta 2, and `$GOAPE_CACHE_DIR` `noexec`).
  - `go-ape run`, `go-ape diff [--json]`, `go-ape sbom [--format cyclonedx|spdx]`, `go-ape completion <bash|zsh|fish|powershell>`.
  - `go-ape build --json`, `go-ape help <cmd> | --json | --platforms-json`, per-command `--help`, `--cgo` (auto `zig cc`), `--asset-dir`, `--targets max` (all 28 targets), subcommand & flag typo suggestions, and Bun-inspired TTY color/spinner styling (`NO_COLOR` compliant).
- **Formal format specification & fuzzing**: Added `SPEC.md` and 5 native Go fuzz targets in `ape/fuzz_test.go`, plus `TestGeneratedDocsUpToDate` CI drift checks and GitHub Release provenance attestations.

### Security & Breaking Changes

- **`ape.Verify` hardening**: Now verifies Windows PE code/data section SHA-256 (`pe_sections_sha256`) and CRC-32/stream integrity of ALL PKZIP entries including embedded native loaders (`.go-ape/ldr/*`) and `.go-ape/stub.sh`.
- **Wine-to-`/bin/sh` handoff default**: When both Windows and Unix targets are bundled, the Windows PE64 loader detects Wine (`ntdll!wine_get_version`) and hands off to host `/bin/sh` by default so `./app.com` runs natively on Linux even when Wine `binfmt_misc` is active. If you intentionally run untrusted `.com` files under Wine, pass `--no-wine-escape` at build time or set `GOAPE_NO_WINE_ESCAPE=1` at runtime.
- **Target preset cleanup**: `--arch all` now expands to all 9 supported architectures (previously 3), and `--targets max` selects all 28 targets (27 OS/arch + BIOS).

## [0.3.0] - 2026-12-23

### Added

- **CAPE v3 codec & `3e` fast-loaders**: Go 1.20+ `gopclntab` delta + `pctab` de-interleaving (`GO_PCLN`), SSE2 x86-64 BCJ + NEON/SSE2 dictionary copy + bare-spec `GOAPE_NO_SIMD` fallback, O(1) Mach-O `__gopclntab` decode, and unified `capeFrameRanges` EXDiff chunking — smaller binaries and significantly faster startup across macOS, Linux, FreeBSD, and Windows.
- **Native `windows/arm64` fast-loader + dual `windows/amd64` & `windows/arm64` by default**:
  - `windows/arm64` is now included in `DefaultTargets()` (6 flagship targets out of the box: `windows/{amd64,arm64}`, `darwin/{amd64,arm64}`, `linux/{amd64,arm64}`).
  - Ported `loader/loader_windows.c` to `aarch64-pc-windows-msvc` (CAPE, Zstd, and LZMA) for zero-disk-write in-RAM execution on Windows ARM64.
  - Including both `windows/amd64` and `windows/arm64` in the same `.com` runs `amd64` in-RAM on x64 and automatically detects ARM64 (`IsWow64Process2` → `0xAA64`) to unpack, cache, and run the native ARM64 executable.
- **All 28 targets in a single `.com` (including Windows + BIOS)**: Automatic two-stage overflow stub keeps the `#z:` native-loader table and zero-fork fast-loader exec inline (`<1.5 KiB`) and stores the deferred POSIX shell body in `.go-ape/stub.sh` whenever >12 targets are packed alongside Windows.
- **CAPE compression levels (`--level fast|default|best|1-3`, `--fast`)**: `fast`/`1` gives ~3× quicker dev builds, `default`/`2` is balanced CAPE v3, and `best`/`3` pushes maximum compression for releases (`ape.Options.CompressionLevel`, `goape.WithCompressionLevel`).
- **Reproducible / deterministic builds (`--reproducible`, `goape.WithReproducible`)**: Enforces `-trimpath`, `-buildid=`, and fixed ZIP timestamps (including `.go-ape/assets.zip`) for byte-for-byte reproducible `.com` binaries.
- **New CLI commands & inspection tools**:
  - `go-ape inspect --tree <file>`: Visualizes the delta dependency tree, per-target raw vs. stored sizes, compression ratios, filters, and total savings.
  - `go-ape bench [-n runs] [--warmup n] <file> [-- args...]`: Benchmarks warm startup latency of an APE right next to its extracted native binary on the current host.
  - `go-ape install`, `go-ape update`, and `go-ape uninstall` plus versioned `install.sh` (`curl -fsSL https://go-ape.jairus.dev/install.sh | sh`) and `install.ps1` (`irm https://go-ape.jairus.dev/install.ps1 | iex`).
- **Docs site (`go-ape.jairus.dev/docs`) & full CGO tutorial**: Dedicated `Using CGO` guide covering native CI matrices + `go-ape pack`, `zig cc` cross-compilation, and runtime details.

### Changed

- **Zero-fork `--no-loader` / gzip warm starts**: Eliminated `uname` forks on warm `--no-loader` / gzip invocations using `MACHTYPE` on macOS and cached per-host `uname` on Linux.
- **Release workflow**: `go-ape.com` release artifact is now built with `--reproducible` and includes both `windows/amd64` and `windows/arm64`.

## [0.2.0] - 2026-12-21

### Added

- **CAPE compression codec (`--compress cape`)**: Custom executable-oriented compression algorithm (pure-Go zero-dependency encoder + freestanding C99 SIMD decoder in `loader/third_party/capedec.h`) combining 4-way interleaved 12-bit rANS, adaptive LZ + repeat-offset coding, 16-frame parallel decode, BCJ filters, and cross-OS/cross-arch dictionary deduplication (`EXDiff`). Delivers `lzma`-class binary sizes (often smaller than a single native binary) at `zstd`-class startup speeds (~2.6–3× faster than `lzma`).
- **Unix-only MZ-free stub**: When Windows is not among the selected targets, `go-ape` omits the Windows `MZ` header at offset `0` and emits a direct `#!/bin/dash` (macOS-only) or `#!/bin/sh` (multi-Unix) shebang for faster Unix startup.
- **Recursive dictionary & EXDiff support in the Windows PE64 loader (`loader/loader_windows.c`)**: Enables macOS/Linux-prioritized compression trees while keeping Windows 0-byte disk write execution working across all codecs (`zstd`, `cape`, `lzma`).

### Changed

- **Default compression switched to `cape`** (previously `lzma`), delivering `lzma`-class binary sizes at `zstd`-class startup speeds out of the box (with `zstd`, `lzma`, `gzip`, and `none` selectable via `--compress`).
- **Prioritized macOS & Linux startup in multi-target compression trees**: `darwin/arm64` is now depth-0 (decodes only itself) and `linux/amd64` is the `amd64` root, eliminating cross-OS decode chains on macOS and Linux.
- **In-memory macOS Mach-O loader (`loader/loader_darwin.c`) optimizations**:
  - Zero-copy in-place segment loading for compressed payloads (eliminates `mach_vm_remap` copy faults) and executable-section-only `sys_icache_invalidate`.
  - 16 KiB payload alignment for uncompressed `darwin/arm64` payloads (`ape/zip.go`), enabling demand-paged zero-copy file-backed `MAP_PRIVATE` mapping for non-executable segments (`__DATA_CONST`, `__DATA`, `__LINKEDIT`) and parallel `pread` overlapped with `dlopen()`.
  - Overlapped Frame-0 `dlopen()` (`Security.framework`, `CoreFoundation.framework`, etc.) across `cape`, `zstd`, and `lzma`, plus `RTLD_DEFAULT` fast-path for `libSystem.B.dylib`.
  - Cuts `--compress none` startup on 5–10 MiB macOS apps by ~27% (`11.95 ms` → `8.74 ms`, faster than warm-cached `execv` from disk).
- **Bumped cached native loader versions** to `.go-ape-ldr-2z`, `.go-ape-ldr-2l`, and `.go-ape-ldr-2c` so upgraded hosts automatically bootstrap the new loaders.
- **Updated README benchmark charts & table** with workload-averaged `0–5 MiB` and `5–10 MiB` measurements including `cape`.

## [0.1.0] - 2026-12-18

### Added

- **Quad-polyglot Actually Portable Executable format (`go-ape-v1`, `github.com/JairusSW/go-ape/ape`)**:
  - Single `.com` binaries running natively across Windows (`amd64`, `arm64`), macOS (`amd64`, `arm64`), Linux (`amd64`, `arm64`, `riscv64`, `386`, `arm`, `ppc64le`, `ppc64`, `s390x`, `loong64`), FreeBSD (`amd64`, `arm64`, `riscv64`, `386`, `arm`), OpenBSD (`amd64`, `arm64`, `riscv64`, `386`, `arm`), NetBSD (`amd64`, `arm64`, `386`, `arm`), and optional 16-bit x86 IBM PC BIOS MBR (`--bios` / `--os ...,bios`, `0x55AA`).
  - Four selectable compression modes (`--compress`):
    - `lzma` (default, smallest): Pure-Go optimal-DP 4-frame parallel LZMA1 + suffix-array `EXDiff` delta coding (capped at depth 1 for fast startup) + ARM64 & x86-64 E8/E9/RIP-relative BCJ filters. Shrinks 5-platform Go APEs smaller than a single standalone `darwin/arm64` executable for typical web/CLI apps.
    - `zstd` (fastest compressed startup): Multi-frame Zstandard + `EXDiff` + BCJ with ~3× faster startup than LZMA.
    - `gzip`: Universal POSIX fallback for platforms without a native loader and `--no-loader`.
    - `none`: Uncompressed storage for zero-copy `mmap` execution.
  - Self-extracting freestanding Windows PE64 in-memory loader (`~8.9 KiB` LZMA / `~37 KiB` Zstd) at offset `0` with zero payload disk writes, plus `--fast-windows` to embed the Windows PE uncompressed for 0.00 ms kernel startup.
  - Standard PKZIP overlay with `.go-ape/manifest.json`, SHA-256 verification (`Verify`), and arbitrary embedded assets (`--asset`).
- **Tiny in-memory native fast-loaders (`loader/`)** with zero payload disk writes and single-shot per-host caching (`~/.cache/go-ape/.go-ape-ldr-1l` / `.go-ape-ldr-1z`):
  - **Windows (`amd64`)**: Zero-libc, zero-import PE64 in-memory loader with parallel decode, PE relocation, IAT resolution, and TLS callbacks.
  - **macOS (`arm64` & `amd64`)**: Universal in-memory Mach-O loader supporting `LC_DYLD_INFO_ONLY`, `LC_DYLD_CHAINED_FIXUPS`, `LC_MAIN`, `LC_UNIXTHREAD`, TinyGo `__thread_vars` TLV fixups, Rosetta 2 `darwin/amd64` BCJ dispatch, W^X `mprotect`, `mach_vm_remap`, and `sys_icache_invalidate`.
  - **Linux & FreeBSD (`amd64` & `arm64`)**: Zero-libc freestanding static ELF64 loaders linked at `0x70000000` (with 64 KiB page alignment on Linux ARM64) supporting zero-copy `mmap`, parallel LZMA1/Zstd + EXDiff + BCJ decode, `auxv` patching, `memfd_create`/`execveat` fallback for PIE/dynamic ELFs, and Linux `binfmt_misc` integration.
  - **OpenBSD, NetBSD, `riscv64`, `386`, `arm`, `ppc64le`, `ppc64`, `s390x`, `loong64`**: Portable 4 KiB-aligned POSIX shell fallback.
- **Go library API (`github.com/JairusSW/go-ape`, `package goape`)**:
  - High-level functional-options API (`Build`, `Pack`, `PackFile`, `Inspect`, `Verify`, `Extract`, `OpenZip`, `InstallLoader`, `InstallBinfmt`, `UninstallBinfmt`).
  - Parallel Go/TinyGo multi-target compiler (`github.com/JairusSW/go-ape/builder`) with per-target hooks.
  - Zero-dependency `os.Chdir`-safe PKZIP self-filesystem (`github.com/JairusSW/go-ape/zipfs`).
- **CLI (`cmd/go-ape`)**:
  - Subcommands: `build`, `pack`, `inspect`, `verify`, `extract`, `install-loader`, `install-binfmt`, `uninstall-binfmt`, `version`.
  - Runtime controls: `--assimilate`, `--auto-assimilate`, `--go-ape-info`, `GOAPE_PASSTHROUGH`, `GOAPE_NO_ASSIMILATE`, `GOAPE_CACHE_DIR`.
- **343-program cross-platform test corpus (`corpora/`)** verified on Linux, macOS, and Windows CI.
- **MPL-2.0 licensing (`LICENSE`)**, SPDX headers, and third-party attributions (`NOTICE`).
