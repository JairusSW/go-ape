<p align="center">
  <img src=".github/images/readme/banner.svg" alt="go-ape! build-once, run-anywhere actually portable executables for go" width="100%">
</p>

<p align="center">
  <a href="https://github.com/JairusSW/go-ape/actions/workflows/ci.yml"><img src="https://github.com/JairusSW/go-ape/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/go-%3E%3D1.22-00ADD8.svg" alt="Go >= 1.22"></a>
  <a href="https://github.com/JairusSW/go-ape/releases"><img src="https://img.shields.io/github/v/release/JairusSW/go-ape?include_prereleases&label=release" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/JairusSW/go-ape" alt="License"></a>
</p>

<p align="center">
  <a href="https://go-ape.jairus.dev">website</a> ·
  <a href="https://go-ape.jairus.dev/docs/">docs</a> ·
  <a href="#build-an-executable">quick start</a> ·
  <a href="#use-go-ape-from-go">go library</a> ·
  <a href="#performance">benchmarks</a> ·
  <a href="#platforms">platforms</a> ·
  <a href="CHANGELOG.md">changelog</a> ·
  <a href="https://github.com/sponsors/JairusSW">sponsor us</a>
</p>

`go-ape` compiles any Go or TinyGo program into a single [αcτµαlly pδrταblε εxεcµταblε (APE)](https://jart.dev/ape.html) `.com` binary that runs natively across Windows, macOS, Linux, FreeBSD, NetBSD, OpenBSD, and IBM PC BIOS!

## Why go-ape?

* **100% Go & TinyGo compatible.** Your existing `go` code and standard library *just work*!
* **Tiny multi-platform binaries.** They can oftentimes be *smaller* than native, one-platform builds!
* **In-memory execution on flagship platforms.** macOS, Linux, FreeBSD (`amd64`/`arm64`), and Windows x64 (plus single-target Windows ARM64) decode and map payloads directly into RAM with _0 payload bytes_ written to disk (dual-Windows ARM64 handoff and POSIX shell fallback cache to disk).
* **Built-in `/zip` virtual filesystem.** Every `.com` binary is also a valid PKZIP archive. This lets you bundle assets and read them from any OS.
* **Drop-in CLI & 1-line Go API.** Swap `go build` for `go-ape build`, pack binaries from any compiler with `go-ape pack`, or embed `goape.Build(...)` in your own toolchain.

> `go-ape` is early and moving quickly. Bug reports, platform testing, and pull requests are very welcome!

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/images/readme/flow-dark.svg">
  <img src=".github/images/readme/flow-light.svg" alt="TinyGo or Go code goes into go-ape, which makes one app.com that runs on Windows, macOS, Linux and BSD" width="100%">
</picture>

## Install

Recommended installers — all install into `~/.go-ape/bin` (or `%USERPROFILE%\.go-ape\bin` on Windows), add it to `PATH`, and pre-warm the native fast-loader:

**macOS & Linux** (`curl`, no Go required):

```sh
curl -fsSL https://go-ape.jairus.dev/install.sh | sh
# Pin a specific version:
curl -fsSL https://go-ape.jairus.dev/install.sh | GOAPE_VERSION=v0.5.0 sh
```

**Windows (PowerShell)** (`irm`, no Go required):

```powershell
irm https://go-ape.jairus.dev/install.ps1 | iex
# Pin a specific version:
$env:GOAPE_VERSION="v0.5.0"; irm https://go-ape.jairus.dev/install.ps1 | iex
```

**With Go (`go run`)**:

```sh
go run github.com/JairusSW/go-ape/cmd/go-ape@latest install
# Pin a specific version:
go run github.com/JairusSW/go-ape/cmd/go-ape@v0.5.0 install
```

**Manual / `go install`** (binary-only into `$GOPATH/bin`, or grab a pre-built archive / universal `go-ape.com` from [GitHub Releases](https://github.com/JairusSW/go-ape/releases)):

```sh
go install github.com/JairusSW/go-ape/cmd/go-ape@latest
```

## Build an executable

Create a minimal Go program (`main.go`):

```go
package main

import (
	"fmt"
	"runtime"
)

func main() {
	fmt.Printf("hello from go-ape on %s/%s!\n", runtime.GOOS, runtime.GOARCH)
}
```

Compile it once into a single `.com` binary that runs natively on Windows (`amd64` & `arm64`), macOS (`arm64` & `amd64`), and Linux (`amd64` & `arm64`):

```sh
go mod init example.com/hello
go-ape build -o hello.com .
```

Run the exact same file everywhere:

```sh
./hello.com
# or on windows,
.\hello.com
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/images/readme/run-dark.svg">
  <img src=".github/images/readme/run-light.svg" alt="The same hello.com prints darwin/arm64 on macOS, linux/amd64 on Linux and windows/amd64 on Windows" width="100%">
</picture>

## How it works

Here's `hello.com` from above, all 1.82 MiB of it (6 platforms). Only the macOS `arm64` build is stored whole. The others reuse what they can from it or from each other, so most of them take up much less room.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/images/readme/inside-dark.svg">
  <img src=".github/images/readme/inside-light.svg" alt="What is inside the 1.82 MiB hello.com file: Windows amd64 221 KiB, Windows arm64 195 KiB, macOS arm64 528 KiB, macOS amd64 171 KiB, Linux amd64 450 KiB, Linux arm64 128 KiB, plus loaders and zip data" width="100%">
</picture>

When running, the OS reads the header, selects the proper operating system and arch combo, drops that into memory, and runs it! With `--auto-assimilate` (or `--assimilate`), it extracts the underlying native executable and replaces itself, so later launches are *fully native*!

<details>
<summary><b>File layout & technical breakdown</b></summary>

Inside the `1.82 MiB` (`1,908,546` bytes) 6-platform `hello.com` APE (default `--compress cape`, CAPE v4):

| Component | Stored Size | Storage |
| --- | ---: | --- |
| `windows/amd64` | `221 KiB` (`226,062 B`) | EXDiff from `linux/amd64` + BCJ + `gopcln4` + CAPE v4 |
| `windows/arm64` | `195 KiB` (`200,171 B`) | EXDiff from `darwin/arm64` + BCJ + `gopcln4` + CAPE v4 |
| `darwin/arm64` | `528 KiB` (`541,089 B`) | Depth-0 root (`bcj-arm64+gopcln4` + CAPE v4) |
| `darwin/amd64` | `171 KiB` (`175,150 B`) | EXDiff from `linux/amd64` + BCJ + `gopcln4` + CAPE v4 |
| `linux/amd64` | `450 KiB` (`460,501 B`) | `amd64` root (`bcj-x86+gopcln4` + CAPE v4, dict=`darwin/arm64`) |
| `linux/arm64` | `128 KiB` (`130,846 B`) | EXDiff from `darwin/arm64` + BCJ + `gopcln4` + CAPE v4 |
| Native loaders + headers + PKZIP metadata | `~171 KiB` (`174,727 B`) | Stub, PE64 loader, gzipped Unix loaders, `.go-ape/manifest.json` |

Every `go-ape` binary (`go-ape-v1`) is a quad-polyglot modeled on [Cosmopolitan APE](https://jart.dev/ape.html):

1. **Native Windows PE32+ (`0x00`..`peSize`)**: Valid `MZ` DOS header (`MZqHpF='`) with relocated `PE\0\0` headers. By default, a freestanding PE64 loader (`~18 KiB` CAPE, `~9–14 KiB` LZMA, or `~36–37 KiB` Zstd; native for both `amd64` and `arm64`) decompresses and maps the Windows payload directly into RAM with 0 bytes written to disk; pass `--fast-windows` to embed the Windows PE uncompressed at offset `0` for `0.00 ms` native kernel startup.
2. **Optional 16-bit x86 BIOS MBR (`0x00`..`0x1FF`, `0x55AA`)**: Enabled with `--bios` or `--os ...,bios`.
3. **In-memory native loaders (`macOS`, `Linux`, `FreeBSD`)**: Bootstrapped once per host into `~/.cache/go-ape/.go-ape-ldr-4a` (default CAPE v4 / uncompressed), `.go-ape-ldr-2z` (`--compress zstd`), or `.go-ape-ldr-2l` (`--compress lzma`):
   - **macOS (`arm64` & `amd64`)**: In-memory Mach-O loader (`MAP_ANONYMOUS`, `LC_DYLD_INFO_ONLY` & `LC_DYLD_CHAINED_FIXUPS`, TinyGo `__thread_vars` TLV, W^X `mprotect`, `sys_icache_invalidate`) with zero payload disk writes.
   - **Linux & FreeBSD (`amd64` & `arm64`)**: Zero-libc freestanding static ELF64 loader linked at `0x70000000` with zero-copy `mmap` (`--compress none`), parallel in-memory CAPE/LZMA1/Zstd + EXDiff + BCJ decode, in-place `auxv` patching, `memfd_create`/`execveat` fallback for PIE/dynamic ELFs, and Linux `binfmt_misc` support.
   - **OpenBSD, NetBSD, `riscv64`, `386`, `arm`, `ppc64le`, `ppc64`, `s390x`, `loong64`, `--no-loader`**: Portable 4 KiB-aligned POSIX `dd | gzip -dc` fallback.
4. **Standard PKZIP overlay & `/zip` self-FS (`peSize`..EOF)**: All payloads, `--asset` files, and `.go-ape/manifest.json` live in a standard PKZIP archive inspectable with `unzip -l`, `archive/zip`, or `zipfs.Open()`.

</details>

## Performance

Up and to the right is better. CAPE is a custom-built compression algorithm made and tuned specifically for [αcτµαlly pδrταblε εxεcµταblεs](https://jart.dev/ape.html), thus the name: Compress-APEs! I'd recommend you use it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/images/readme/startup-dark.svg">
  <img src=".github/images/readme/startup-light.svg" alt="Startup time against file size averaged across 0–10 MiB and 10–50 MiB real Go OSS projects for native, cape, zstd, lzma, gzip and uncompressed builds. Numbers are in the table below." width="100%">
</picture>

<details>
<summary><b>Benchmark numbers (size & startup)</b></summary>

Averaged across real-world 6-platform Go OSS APEs (`windows/{amd64,arm64}`, `darwin/{arm64,amd64}`, `linux/{amd64,arm64}`) vs. standalone `darwin/arm64` native builds (`0–10 MiB`: `age`, `fzf`, `gojq`, `go-ape`; `10–50 MiB`: `esbuild`, `lazygit`, `task`; payload disk writes: `0 B` across native loaders):

#### Startup time & 6-platform APE size (real Go OSS averages)

| Bucket | Mode | Cold (with loader) | Cold (no loader · default) | Avg Size |
| --- | --- | ---: | ---: | ---: |
| **0–10 MiB** | `native` (`darwin/arm64`) | `4.0 ms` | `3.9 ms` | `5.7 MiB` |
| **0–10 MiB** | **`cape` (6 targets, default)** | **`5.5 ms`** | **`42.3 ms`** | **`5.8 MiB`** |
| **0–10 MiB** | `zstd` (6 targets) | `6.2 ms` | `47.8 ms` | `7.0 MiB` |
| **0–10 MiB** | `lzma` (6 targets) | `30.1 ms` | `70.3 ms` | `5.6 MiB` |
| **0–10 MiB** | `gzip` (6 targets) | `74.1 ms` | `74.1 ms` | `19.0 MiB` |
| **0–10 MiB** | `none` / uncompressed (6 targets) | `4.7 ms` | `41.3 ms` | `35.4 MiB` |
| **10–50 MiB** | `native` (`darwin/arm64`) | `9.8 ms` | `10.4 ms` | `28.4 MiB` |
| **10–50 MiB** | **`cape` (6 targets, default)** | **`14.7 ms`** | **`42.8 ms`** | **`33.8 MiB`** |
| **10–50 MiB** | `zstd` (6 targets) | `17.8 ms` | `56.2 ms` | `38.1 MiB` |
| **10–50 MiB** | `lzma` (6 targets) | `91.5 ms` | `128.4 ms` | `30.1 MiB` |
| **10–50 MiB** | `gzip` (6 targets) | `242.3 ms` | `242.3 ms` | `78.7 MiB` |
| **10–50 MiB** | `none` / uncompressed (6 targets) | `12.3 ms` | `47.2 ms` | `174.0 MiB` |

#### Standalone native binary sizes vs. single 6-platform `cape` (CAPE v4) APE

| Workload | `windows/amd64` | `windows/arm64` | `darwin/arm64` | `darwin/amd64` | `linux/amd64` | `linux/arm64` | 6-Target APE (`cape`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Small CLI** | `1.58 MiB` | `1.49 MiB` | `1.50 MiB` | `1.55 MiB` | `1.44 MiB` | `1.50 MiB` | **`2.00 MiB`** |
| **HTTP server** | `4.73 MiB` | `4.32 MiB` | `4.41 MiB` | `4.71 MiB` | `4.58 MiB` | `4.31 MiB` | **`4.54 MiB`** |

</details>

> [!NOTE]
> Need **0.00 ms** Windows startup or zero-copy Unix `mmap`? Use `--fast-windows` or `--compress none`.

## Platforms

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/images/readme/platforms-dark.svg">
  <img src=".github/images/readme/platforms-light.svg" alt="Supported platforms, listed in the table below" width="100%">
</picture>

<details>
<summary><b>Supported OS & architecture matrix</b></summary>

`go-ape` targets **Windows**, **macOS**, **Linux**, **FreeBSD**, **NetBSD**, **OpenBSD**, and **IBM PC BIOS** across `amd64`, `arm64`, `riscv64`, `386`, `arm`, `ppc64le`, `ppc64`, `s390x`, and `loong64`.

| OS \ Arch | `amd64` | `arm64` | `riscv64` | `386` | `arm` | `ppc64le` | `ppc64` | `s390x` | `loong64` |
| --- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Windows** | ✓ (default)¹ | ✓ (default)¹ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| **macOS** | ✓ (default) | ✓ (default) | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| **Linux** | ✓ (default) | ✓ (default) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| **FreeBSD** | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| **OpenBSD** | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| **NetBSD** | ✓ | ✓ | ✗ | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |
| **IBM PC BIOS** | ✗ | ✗ | ✗ | ✓² | ✗ | ✗ | ✗ | ✗ | ✗ |

Default `go-ape build` includes `windows/{amd64,arm64}`, `darwin/{amd64,arm64}`, and `linux/{amd64,arm64}` (others are opt-in via `--os`, `--arch`, `--targets`, or `--bios`).  
¹ `windows/amd64` runs natively on x64 and via Prism on ARM64 Windows; include `windows/arm64` alone for native ARM64 in-RAM execution, or include both together to run natively on both x64 and ARM64 Windows.  
² 16-bit x86 real-mode MBR in sector 0 (`0x55AA`).

</details>

<details>
<summary><b>Pick targets, compression, assets or TinyGo</b></summary>

Pick specific operating systems, architectures, compression modes, or TinyGo:

```sh
# Select any combination of OSes (windows, darwin, linux, freebsd, netbsd, openbsd, bios;
# presets: default, unix, all) and arches (amd64, arm64, riscv64, 386, arm, ppc64le, ppc64, s390x, loong64;
# presets: default, all):
go-ape build --os all --arch amd64,arm64 -o app.com ./cmd/app
go-ape build --targets linux/amd64,darwin/arm64 -o app.com ./cmd/app

# Bundle assets into the PKZIP overlay and attach custom manifest metadata:
go-ape build --asset data/model.bin=./model.bin --metadata version=1.0.0 -o app.com .

# Choose compression: cape (default, lzma-class size at zstd-class speed), zstd, lzma, gzip, or none:
go-ape build --fast -o app-dev.com .              # ~3x faster dev builds
go-ape build --reproducible -o app.com .
go-ape build --compress zstd -o app-zstd.com .
go-ape build --fast-windows -o app-win0ms.com .

# Build tiny APEs with TinyGo:
go-ape build --tinygo --targets darwin/arm64,darwin/amd64,linux/amd64,linux/arm64 -o app.com .
```

</details>

<details>
<summary><b>Using CGO (<code>--cgo</code> with <code>zig cc</code> or native builds + <code>pack</code>)</b></summary>

`go-ape build` sets `CGO_ENABLED=0` by default for zero-dependency cross-compilation. For programs that import `"C"`:

- **Single-command auto-CGO** (with `zig` on `PATH` for Linux/Windows cross-targets):
  ```sh
  go-ape build --cgo --targets linux/amd64,linux/arm64,windows/amd64,windows/arm64 -o app.com .
  ```
- **Native builds per OS + `go-ape pack`** (works for every C library, including macOS SDK / Apple frameworks).
- Or swap to pure-Go alternatives like `modernc.org/sqlite` or [wago](https://wago.sh) to keep single-command cross-builds.

See the full **[CGO guide](https://go-ape.jairus.dev/docs/#cgo)** for GitHub Actions examples and dynamic linking details.

</details>

<details>
<summary><b>Pack binaries from any compiler</b></summary>

Pack pre-built binaries from *any* compiler (Go, TinyGo, Rust, Zig, C):

```sh
go-ape pack -o app.com \
  --windows-amd64 ./bin/app.exe \
  --linux-amd64   ./bin/app-linux-amd64 \
  --darwin-arm64  ./bin/app-darwin-arm64
```

</details>

<details>
<summary><b>Inspect, verify, extract and set up binfmt_misc</b></summary>

Inspect, verify, extract, or eliminate `/bin/sh` overhead on Linux via `binfmt_misc`:

```sh
go-ape inspect [--tree|--json] app.com
go-ape verify app.com
go-ape extract app.com linux/arm64 -o app-linux-arm64
go-ape bench -n 10 app.com

go-ape update
go-ape uninstall
go-ape install-loader
sudo go-ape install-binfmt
sudo go-ape uninstall-binfmt
```

</details>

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

### Runtime flags & environment variables

<details>
<summary><b>All flags and variables</b></summary>

- `./app.com --assimilate` — Atomically replaces `app.com` in-place with the host platform's native executable (ELF / Mach-O), retaining bundled assets.
- `go-ape build --auto-assimilate` (or `go-ape pack --auto-assimilate`) — Automatically assimilates the binary in-place on its first writable Unix run for 0ms native startup thereafter; set `GOAPE_NO_ASSIMILATE=1` to opt out at runtime.
- `./app.com --go-ape-info` — Prints format version, host OS/Arch, and embedded targets.
- `GOAPE_PASSTHROUGH=1` (or build with `--no-control-flags`) — Forwards every argument verbatim without intercepting control flags.
- `--no-loader` — Runs a native executable from the Unix cache. Use this mode for applications that restart themselves through the path returned by `os.Executable()`.
- `--fast-windows` — Embeds the Windows PE uncompressed at offset 0 for 0.00ms native Windows startup instead of using the self-extracting PE64 loader (`~18 KiB` CAPE, `~9–14 KiB` LZMA, or `~36–37 KiB` Zstd).
- `--no-wine-escape` — Disables automatic Wine detection + `/bin/sh` handoff in the Windows PE64 loader (enabled by default when Unix targets are bundled so `./app.com` runs natively on Linux even with Wine `binfmt_misc`; also overridable at runtime with `GOAPE_NO_WINE_ESCAPE=1`).
- `GOAPE_CACHE_DIR` — Overrides the Unix loader/cache directory (defaults to `$XDG_CACHE_HOME/go-ape` or `$HOME/.cache/go-ape`).

</details>

## Packages

- [`github.com/JairusSW/go-ape`](.) (`package goape`) — High-level functional-options API (`Build`, `Pack`, `PackFile`, `Inspect`, `Verify`, `Extract`, `OpenZip`, `InstallLoader`, `InstallBinfmt`).
- [`github.com/JairusSW/go-ape/ape`](ape) — Low-level APE polyglot packer, pure-Go CAPE / optimal-DP LZMA1 / Zstd + EXDiff + BCJ encoders, PE32+ relocator, BIOS MBR builder, and verifier.
- [`github.com/JairusSW/go-ape/builder`](builder) — Parallel multi-target Go/TinyGo compiler with per-target hooks (`TargetFlags`, `TargetEnv`, `TargetDir`, `TargetPackages`).
- [`github.com/JairusSW/go-ape/zipfs`](zipfs) — Zero-dependency `io/fs.FS` reader for the running APE's PKZIP overlay (safe across `os.Chdir`).

## Learn more

> 💖 I develop `go-ape` free-of-charge. If you or your company benefits from using `go-ape` or you'd like development to continue, *please* consider sponsoring me! It'd truly mean the world

`go-ape` is licensed under the [Mozilla Public License 2.0](LICENSE).
See [NOTICE](NOTICE) for contributors and retained third-party attributions.

[Changelog](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md) ·
[Code of Conduct](CODE_OF_CONDUCT.md) ·
[Issues](https://github.com/JairusSW/go-ape/issues) ·
[Sponsor us!](https://github.com/sponsors/JairusSW)

P.S. *pleaseeeee* consider leaving us a star! i really believe in `go-ape` and if it makes it big some day, you'll know cuz you starred it!
