# Using CGO with go-ape

`go-ape build` sets `CGO_ENABLED=0` by default so pure Go cross-compiles to every OS/architecture from one machine. When your program imports `"C"` (SQLite, DuckDB, SDL, OpenSSL, etc.), use one of two workflows:

1. **Single-command auto-CGO with `go-ape build --cgo` (requires `zig` on `PATH`)** — automatically sets `CGO_ENABLED=1` and wires `CC="zig cc -target <triple>"` for Linux (`amd64`/`arm64`/`386`/`arm`/`riscv64`) and Windows (`amd64`/`arm64`) cross-targets (plus native host builds, including macOS when run on macOS):
   ```sh
   go-ape build --cgo --targets linux/amd64,linux/arm64,windows/amd64,windows/arm64 -o app.com .
   ```
2. **Native builds per OS (or in CI) + `go-ape pack`** — works for every C library (including macOS SDK / Apple frameworks) with zero cross-compiler setup.

*(Tip: If you only need CGO for SQLite or WebAssembly, pure-Go libraries like `modernc.org/sqlite` and [wago](https://wago.sh) let you keep single-command `go-ape build` with zero C toolchains. Run `go-ape doctor` to verify `zig` is detected.)*

## Path 1: Native Builds + `go-ape pack`

### 1. Example CGO program (`main.go`)

```go
package main

/*
#include <stdint.h>
int64_t add_in_c(int64_t a, int64_t b) { return a + b; }
*/
import "C"

import (
	"fmt"
	"runtime"
)

func main() {
	fmt.Printf("cgo %s/%s: 20 + 22 = %d\n", runtime.GOOS, runtime.GOARCH, C.add_in_c(20, 22))
}
```

### 2. GitHub Actions Native Build Matrix + Pack

Note: Always use `env: { CGO_ENABLED: "1" }` (not inline `CGO_ENABLED=1 go build`) so the step works in Windows PowerShell as well as Linux/macOS shells.

```yaml
jobs:
  build:
    strategy:
      matrix:
        include:
          - { os: ubuntu-latest,  out: app-linux-amd64 }
          - { os: macos-latest,   out: app-darwin-arm64 }
          - { os: windows-latest, out: app-windows-amd64.exe }
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: "1.24" }
      - env:
          CGO_ENABLED: "1"
        run: go build -trimpath -ldflags="-s -w" -o "${{ matrix.out }}" .
      - uses: actions/upload-artifact@v4
        with: { name: "${{ matrix.out }}", path: "${{ matrix.out }}" }

  pack:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with: { path: dist, merge-multiple: true }
      - run: curl -fsSL https://go-ape.jairus.dev/install.sh | sh
      - run: |
          ~/.go-ape/bin/go-ape pack -o app.com \
            --windows-amd64 dist/app-windows-amd64.exe \
            --linux-amd64 dist/app-linux-amd64 \
            --darwin-arm64 dist/app-darwin-arm64
          ~/.go-ape/bin/go-ape verify app.com
```

## Path 2: Single-Machine Cross-Compile with `zig cc`

```sh
# Static musl Linux binaries (portable across Alpine, Debian, RHEL, NixOS)
CGO_ENABLED=1 GOOS=linux GOARCH=amd64 \
  CC="zig cc -target x86_64-linux-musl" \
  go build -trimpath -ldflags="-s -w -linkmode external -extldflags -static" -o dist/app-linux-amd64 .

CGO_ENABLED=1 GOOS=linux GOARCH=arm64 \
  CC="zig cc -target aarch64-linux-musl" \
  go build -trimpath -ldflags="-s -w -linkmode external -extldflags -static" -o dist/app-linux-arm64 .

# Windows amd64 from macOS or Linux
CGO_ENABLED=1 GOOS=windows GOARCH=amd64 \
  CC="zig cc -target x86_64-windows-gnu" \
  go build -trimpath -ldflags="-s -w" -o dist/app-windows-amd64.exe .
```

Or drive per-target `CGO_ENABLED=1` and `CC` from Go via `builder.Options.TargetEnv`:

```go
res, err := builder.Build(ctx, builder.Options{
	Output: "app.com",
	Targets: []ape.Target{
		{OS: "linux", Arch: "amd64"},
		{OS: "windows", Arch: "amd64"},
	},
	TargetEnv: func(t ape.Target) ([]string, error) {
		switch t.String() {
		case "linux/amd64":
			return []string{"CGO_ENABLED=1", "CC=zig cc -target x86_64-linux-musl"}, nil
		case "windows/amd64":
			return []string{"CGO_ENABLED=1", "CC=zig cc -target x86_64-windows-gnu"}, nil
		default:
			return nil, nil
		}
	},
})
```

*(For macOS CGO targets, build on macOS with Xcode Command Line Tools since Apple's SDK isn't redistributable with Zig.)*

## Runtime Details & Gotchas

- **Linux dynamic linking (glibc):** Dynamically linked ELFs (`PT_INTERP`) automatically take `go-ape`'s `memfd_create` + `execveat` path (zero payload disk writes). For distro-independent portability across older glibc or musl/Alpine, link statically with musl.
- **macOS frameworks & dylibs:** The in-memory Mach-O loader resolves system dylibs and chained fixups. If your C library loads companion `.dylib` files via `@executable_path`, pack with `--no-loader`.
- **Windows DLLs:** System DLLs (`kernel32`, `msvcrt`, `ws2_32`, etc.) are resolved automatically by the PE64 loader's IAT resolver. Statically link third-party `.a`/`.lib` libraries so the `.com` remains self-contained.
