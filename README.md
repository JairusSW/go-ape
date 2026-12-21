<p align="center">
  <img src=".github/images/banner-side.png" alt="go-ape — Build once. Run anywhere." width="100%">
</p>

<p align="center">
  build-once, run-anywhere actually portable executables for go
</p>

<p align="center">
  <a href="https://github.com/JairusSW/go-ape/actions/workflows/ci.yml"><img src="https://github.com/JairusSW/go-ape/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/go-%3E%3D1.22-00ADD8.svg" alt="Go >= 1.22"></a>
  <a href="https://github.com/JairusSW/go-ape/releases"><img src="https://img.shields.io/github/v/release/JairusSW/go-ape?include_prereleases&label=release" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/JairusSW/go-ape" alt="License"></a>
</p>

<p align="center">
  <a href="#build-an-executable">quick start</a> ·
  <a href="#use-go-ape-from-go">go library</a> ·
  <a href="#performance">benchmarks</a> ·
  <a href="#platforms">platforms</a> ·
  <a href="CHANGELOG.md">changelog</a> ·
  <a href="https://github.com/sponsors/JairusSW">sponsor us</a>
</p>

`go-ape` compiles any Go or TinyGo program into a single [αcτµαlly pδrταblε εxεcµταblε (APE)](https://jart.dev/ape.html) `.com` binary that runs natively across Windows, macOS, Linux, FreeBSD, NetBSD, OpenBSD, and IBM PC BIOS!

> [!NOTE]
> `go-ape` is early and moving quickly. Bug reports, platform testing, and pull requests are very welcome!

## Why go-ape?

* **100% Go & TinyGo compatible.** No custom libc, no CGO, and no external C toolchains — your existing `go` code and standard library *just work*.
* **Tiny multi-platform binaries.** I won't go into the technical details, but they can oftentimes be *smaller* than native, one-platform builds!
* **Zero-disk-write in-memory execution.** All platforms (Windows, macOS, Linux, FreeBSD) decode and map payloads directly into RAM with _0 bytes_ written to disk!
* **Built-in `/zip` virtual filesystem.** Every `.com` binary is also a valid PKZIP archive. This lets you bundle assets and read them from any OS via `go-ape/zipfs`.
* **Drop-in CLI & 1-line Go API.** Swap `go build` for `go-ape build`, pack binaries from any compiler with `go-ape pack`, or embed `goape.Build(...)` in your own toolchain.

## Install

Install the CLI with Go:

```sh
go install github.com/JairusSW/go-ape/cmd/go-ape@latest
```

Or download a pre-built release archive (or the universal `go-ape.com` APE itself) from [GitHub Releases](https://github.com/JairusSW/go-ape/releases).

## Build an executable

Compile any Go package into a single `.com` binary that runs natively on Windows, macOS (`arm64` & `amd64`), and Linux (`amd64` & `arm64`):

```sh
go-ape build -o myapp.com ./cmd/myapp
```

Run the exact same file everywhere:

```sh
./myapp.com
```

Pick specific operating systems, architectures, compression modes, or TinyGo:

```sh
# Select any combination of OSes (windows, darwin, linux, freebsd, netbsd, openbsd, bios;
# presets: default, unix, all) and arches (amd64, arm64, riscv64, 386, arm, ppc64le, ppc64, s390x, loong64;
# presets: default, all):
go-ape build --os all --arch amd64,arm64 -o app.com ./cmd/app
go-ape build --targets linux/amd64,darwin/arm64 -o app.com ./cmd/app

# Bundle assets into the PKZIP overlay and attach custom manifest metadata:
go-ape build --asset data/model.bin=./model.bin --metadata version=1.0.0 -o app.com .

# Choose compression: lzma (default, smallest), zstd (fastest startup), gzip, or none (zero-copy mmap):
go-ape build --compress zstd -o app-fast.com .
go-ape build --fast-windows -o app-win0ms.com .

# Build tiny APEs with TinyGo:
go-ape build --tinygo --targets darwin/arm64,darwin/amd64,linux/amd64,linux/arm64 -o app.com .
```

Pack pre-built binaries from *any* compiler (Go, TinyGo, Rust, Zig, C):

```sh
go-ape pack -o app.com \
  --windows-amd64 ./bin/app.exe \
  --linux-amd64   ./bin/app-linux-amd64 \
  --darwin-arm64  ./bin/app-darwin-arm64
```

Inspect, verify, extract, or eliminate `/bin/sh` overhead on Linux via `binfmt_misc`:

```sh
go-ape inspect [--json] app.com
go-ape verify app.com
go-ape extract app.com linux/arm64 -o app-linux-arm64

go-ape install-loader
sudo go-ape install-binfmt
sudo go-ape uninstall-binfmt
```

## Use go-ape from Go

Add `go-ape` to your module:

```sh
go get github.com/JairusSW/go-ape
```

Build an APE in one call:

```go
import goape "github.com/JairusSW/go-ape"

res, err := goape.Build(ctx, "./cmd/myapp", "myapp.com",
	goape.WithOS("windows,darwin,linux,freebsd,bios"),
	goape.WithArch("amd64,arm64"),
	goape.WithAsset("assets/config.json", []byte(`{"env":"prod"}`)),
)
if err != nil {
	return err
}
fmt.Printf("built %s (%d bytes, %d targets)\n", res.Output, res.Size, len(res.Manifest.Entries))
```

Inside your compiled application, import the zero-dependency `zipfs` subpackage to read bundled PKZIP assets at runtime from any OS (safe even after `os.Chdir`):

```go
import "github.com/JairusSW/go-ape/zipfs"

zfs, err := zipfs.Open()
if err != nil {
	return err
}
defer zfs.Close()

data, err := fs.ReadFile(zfs, "assets/config.json")
```

## How it works

Every `go-ape` binary (`go-ape-v1`) is a quad-polyglot modeled on [Cosmopolitan APE](https://jart.dev/ape.html):

1. **Native Windows PE32+ (`0x00`..`peSize`)** — Valid `MZ` DOS header (`MZqHpF='`) with relocated `PE\0\0` headers. By default, a freestanding ~8.9 KiB LZMA (or ~37 KiB Zstd) PE64 loader decompresses and maps the Windows payload straight into RAM with zero disk writes; pass `--fast-windows` to embed the Windows PE uncompressed at offset `0` for **0.00 ms** native kernel startup.
2. **Optional 16-bit x86 BIOS MBR (`0x00`..`0x1FF`, `0x55AA`)** — Enabled with `--bios` or `--os ...,bios`.
3. **Depth-1 EXDiff + BCJ + Parallel LZMA1 / Zstd & In-memory Native Loaders (`macOS`, `Linux`, `FreeBSD`)** — `windows/amd64` and `darwin/arm64` are depth-0 roots (unpacking only themselves in 4 parallel frames); sibling targets (`linux/amd64`, `darwin/amd64`, `linux/arm64`) use max depth-1 suffix-array `EXDiff` + ARM64/x86-64 BCJ. Tiny native loaders (`9–12 KiB` gzipped for Linux/FreeBSD, `35 KiB` universal macOS) bootstrap once per host into `~/.cache/go-ape/.go-ape-ldr-1l` (or `.go-ape-ldr-1z` for `--compress zstd`):
   - **macOS (`arm64` & `amd64`)**: In-memory Mach-O loader (`MAP_ANONYMOUS`, `LC_DYLD_INFO_ONLY` & `LC_DYLD_CHAINED_FIXUPS`, TinyGo `__thread_vars` TLV, W^X `mprotect`, `sys_icache_invalidate`) — zero payload disk writes and zero per-binary AMFI scans.
   - **Linux & FreeBSD (`amd64` & `arm64`)**: Zero-libc freestanding static ELF64 loader linked at `0x70000000` with zero-copy `mmap` (`--compress none`), parallel in-memory LZMA1/Zstd + EXDiff + BCJ decode, in-place `auxv` patching, `memfd_create`/`execveat` fallback for PIE/dynamic ELFs, and Linux `binfmt_misc` support.
   - **OpenBSD / NetBSD / `riscv64` / `386` / `arm` / `ppc64*` / `s390x` / `loong64` / `--no-loader`**: Portable 4 KiB-aligned POSIX `dd | gzip -dc` fallback.
4. **Standard PKZIP overlay & `/zip` self-FS (`peSize`..EOF)** — All payloads, `--asset` files, and `.go-ape/manifest.json` live in a standard PKZIP archive inspectable with `unzip -l`, `archive/zip`, or `zipfs.Open()`.

## Performance

Measured on 5-platform Go APEs (`windows/amd64`, `linux/{amd64,arm64}`, `darwin/{amd64,arm64}`) against native standalone binaries:

| Workload | Native `darwin/arm64` | 5-Target APE (`lzma`, default) | 5-Target APE (`zstd`) |
| --- | --- | --- | --- |
| **`dijkstra` (CLI) — Binary Size** | 1.50 MiB | **1.63 MiB** | 2.17 MiB |
| **`dijkstra` — macOS M4 Max Startup (direct / `/bin/sh`)** | 3.58 ms | 10.70 ms / 14.29 ms | **4.44 ms** / **7.30 ms** |
| **`dijkstra` — Linux 5950X Startup (direct / `binfmt_misc`)** | 1.37 ms | 16.63 ms | **6.26 ms** |
| **`http_router_mw` (HTTP+JSON) — Binary Size** | 6.00 MiB | **5.21 MiB** *(smaller than 1 native!)* | 6.63 MiB |
| **`http_router_mw` — macOS M4 Max Startup (direct / `/bin/sh`)** | 6.56 ms | 31.64 ms / 34.82 ms | **9.94 ms** / **13.56 ms** |
| **`http_router_mw` — Linux 5950X Startup (direct / `binfmt_misc`)** | 3.11 ms | 52.23 ms | **17.19 ms** |
| **Cold-Start Payload Disk Writes** | 0 B | **0 B** | **0 B** |

Need **0.00 ms** Windows startup or zero-copy Unix `mmap`? Use `--fast-windows` or `--compress none`.

## Platforms

`go-ape` targets **Windows**, **macOS**, **Linux**, **FreeBSD**, **NetBSD**, **OpenBSD**, and **IBM PC BIOS** across `amd64`, `arm64`, `riscv64`, `386`, `arm`, `ppc64le`, `ppc64`, `s390x`, and `loong64`.

| OS \ Arch | `amd64` | `arm64` | `riscv64` | `386` | `arm` | `ppc64le` | `ppc64` | `s390x` | `loong64` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Windows** | ✓¹ | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| **macOS** | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| **Linux** | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| **FreeBSD** | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| **OpenBSD** | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| **NetBSD** | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| **IBM PC BIOS** | ✗ | ✗ | ✗ | ✓² | ✗ | ✗ | ✗ | ✗ | ✗ |

Default `go-ape build` includes `windows/amd64`, `darwin/{amd64,arm64}`, and `linux/{amd64,arm64}` (others are opt-in via `--os`, `--arch`, `--targets`, or `--bios`).  
¹ `windows/amd64` runs natively on x64 and via Prism on ARM64 Windows (only one PE32+ image can sit at offset `0`). ² 16-bit x86 real-mode MBR in sector 0 (`0x55AA`).

### Runtime flags & environment variables

- `./app.com --assimilate` — Atomically replaces `app.com` in-place with the host platform's native executable (ELF / Mach-O), retaining bundled assets.
- `go-ape build --auto-assimilate` (or `go-ape pack --auto-assimilate`) — Automatically assimilates the binary in-place on its first writable Unix run for 0ms native startup thereafter; set `GOAPE_NO_ASSIMILATE=1` to opt out at runtime.
- `./app.com --go-ape-info` — Prints format version, host OS/Arch, and embedded targets.
- `GOAPE_PASSTHROUGH=1` (or build with `--no-control-flags`) — Forwards every argument verbatim without intercepting control flags.
- `--no-loader` — Runs a native executable from the Unix cache. Use this mode for applications that restart themselves through the path returned by `os.Executable()`.
- `--fast-windows` — Embeds the Windows PE uncompressed at offset 0 for 0.00ms native Windows startup instead of using the ~8.9 KiB self-extracting LZMA (or ~37 KiB Zstd) PE64 loader (larger file, zero Windows decompression overhead).
- `GOAPE_CACHE_DIR` — Overrides the Unix loader/cache directory (defaults to `$XDG_CACHE_HOME/go-ape` or `$HOME/.cache/go-ape`).

## Packages

- [`github.com/JairusSW/go-ape`](.) (`package goape`) — High-level functional-options API (`Build`, `Pack`, `PackFile`, `Inspect`, `Verify`, `Extract`, `OpenZip`, `InstallLoader`, `InstallBinfmt`).
- [`github.com/JairusSW/go-ape/ape`](ape) — Low-level APE polyglot packer, pure-Go optimal-DP LZMA1 + EXDiff + BCJ encoder, PE32+ relocator, BIOS MBR builder, and verifier.
- [`github.com/JairusSW/go-ape/builder`](builder) — Parallel multi-target Go/TinyGo compiler with per-target hooks (`TargetFlags`, `TargetEnv`, `TargetDir`, `TargetPackages`).
- [`github.com/JairusSW/go-ape/zipfs`](zipfs) — Zero-dependency `io/fs.FS` reader for the running APE's PKZIP overlay (safe across `os.Chdir`).

## Learn more

> 💖 We develop `go-ape` free-of-charge. If you or your company benefits from using `go-ape` or you'd like development to continue, *please* consider sponsoring us! It'd truly mean the world

`go-ape` is licensed under the [Mozilla Public License 2.0](LICENSE).
See [NOTICE](NOTICE) for contributors and retained third-party attributions.

[Changelog](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md) ·
[Code of Conduct](CODE_OF_CONDUCT.md) ·
[Issues](https://github.com/JairusSW/go-ape/issues) ·
[Sponsor us!](https://github.com/sponsors/JairusSW)

P.S. *pleaseeeee* consider leaving us a star! i really believe in `go-ape` and if it makes it big some day, you'll know cuz you starred it!
