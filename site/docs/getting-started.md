# Getting Started with go-ape

`go-ape` compiles Go or TinyGo programs into a single Actually Portable Executable (`.com`) that runs natively on Windows, macOS, Linux, FreeBSD, OpenBSD, NetBSD, and optionally IBM PC BIOS.

## Install

**With Go (recommended)** — installs into `~/.go-ape/bin` (or `%USERPROFILE%\.go-ape\bin` on Windows) and adds it to `PATH`:

```sh
go run github.com/JairusSW/go-ape/cmd/go-ape@latest install
# Pin a specific version:
go run github.com/JairusSW/go-ape/cmd/go-ape@v0.5.0 install
```

**macOS & Linux (`curl`, no Go required):**

```sh
curl -fsSL https://go-ape.jairus.dev/install.sh | sh
# Pin a specific version:
curl -fsSL https://go-ape.jairus.dev/install.sh | GOAPE_VERSION=v0.5.0 sh
```

**Windows (PowerShell, no Go required):**

```powershell
irm https://go-ape.jairus.dev/install.ps1 | iex
# Pin a specific version:
$env:GOAPE_VERSION="v0.5.0"; irm https://go-ape.jairus.dev/install.ps1 | iex
```

**Classic `go install`:**

```sh
go install github.com/JairusSW/go-ape/cmd/go-ape@latest
```

## Build & Run Your First APE

Create `main.go`:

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

Build into a single `.com` binary (default: 6 targets — `windows/{amd64,arm64}`, `darwin/{amd64,arm64}`, `linux/{amd64,arm64}`; default codec: `cape`):

```sh
go mod init example.com/hello
go-ape build -o hello.com .
go-ape verify hello.com
```

Run the exact same file on macOS, Linux, or Windows:

```sh
./hello.com      # macOS / Linux / BSD
.\hello.com      # Windows
```

## Bundle Runtime Assets (`zipfs`)

Every `.com` file is also a standard PKZIP archive. Bundle files with `--asset`:

```sh
go-ape build --asset assets/config.json=./config.json -o app.com .
```

Read them at runtime from any OS using the zero-dependency `zipfs` package (safe across `os.Chdir`):

```sh
go get github.com/JairusSW/go-ape
```

```go
import (
	"io/fs"

	"github.com/JairusSW/go-ape/zipfs"
)

zfs, err := zipfs.Open()
if err != nil {
	return err
}
defer zfs.Close()

data, err := fs.ReadFile(zfs, "assets/config.json")
```

## CI/CD Recipe (Pure Go Release)

```yaml
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: "1.24" }
      - run: go run github.com/JairusSW/go-ape/cmd/go-ape@v0.5.0 install
      - run: |
          ~/.go-ape/bin/go-ape build --reproducible -o app.com ./cmd/app
          ~/.go-ape/bin/go-ape verify app.com
          ~/.go-ape/bin/go-ape inspect --tree app.com
```
