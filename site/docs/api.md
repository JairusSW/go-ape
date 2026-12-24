# Go Library & `zipfs` API

```sh
go get github.com/JairusSW/go-ape
```

## Top-Level Package (`github.com/JairusSW/go-ape`)

### Core Functions

- `goape.Build(ctx, pkg, output, opts ...BuildOption) (*Result, error)`
- `goape.Pack(payloads []Payload, opts ...PackOption) ([]byte, *Manifest, error)`
- `goape.PackFile(output string, payloads []Payload, opts ...PackOption) (*Manifest, error)`
- `goape.Inspect(path string) (*Manifest, error)`
- `goape.Verify(path string) (*Manifest, error)`
- `goape.Extract(path, target string) ([]byte, error)`
- `goape.OpenZip() (*ZipFS, error)` / `goape.OpenZipFile(path string) (*ZipFS, error)`
- `goape.DefaultTargets() []Target` / `goape.ParseTarget(s string) (Target, error)`
- `goape.InstallLoader(cacheDir string) (string, error)` / `goape.InstallBinfmt(loaderPath string) (string, error)` / `goape.UninstallBinfmt() error`

### Compression Constants

- `goape.Cape` (default), `goape.Zstd`, `goape.LZMA`, `goape.Gzip`, `goape.None`

### `BuildOption` Constructors

- `WithDir(dir string)`
- `WithOS(spec string)` / `WithArch(spec string)` / `WithTargets(spec string)` / `WithTargetList(targets ...Target)`
- `WithCompression(comp Compression)` / `WithCompressionLevel(level int)` (`1`=fast, `2`=default, `3`=best)
- `WithReproducible()`
- `WithAsset(zipPath string, data []byte)` / `WithAssetFile(zipPath, diskPath string)`
- `WithMetadata(key, value string)`
- `WithTinyGo()` / `WithGoFlags(flags ...string)` / `WithEnv(env ...string)`
- `WithFastWindows()` / `WithNoWineEscape()` / `WithAutoAssimilate()` / `WithNoLoader()` / `WithNoControlFlags()` / `WithKeepSymbols()`
- `WithBIOS()` / `WithBIOSMessage(msg string)` / `WithBIOSCode(code []byte)`
- `WithConcurrency(n int)` / `WithVerbose(w io.Writer)`

### `PackOption` Constructors

- `PackCompression(comp Compression)` / `PackAsset(zipPath string, data []byte)` / `PackMetadata(key, value string)`
- `PackFastWindows()` / `PackNoWineEscape()` / `PackAutoAssimilate()` / `PackNoLoader()` / `PackNoControlFlags()`
- `PackBIOS()` / `PackBIOSMessage(msg string)` / `PackBIOSCode(code []byte)`

## Example

```go
package main

import (
	"context"
	"fmt"

	goape "github.com/JairusSW/go-ape"
)

func main() {
	res, err := goape.Build(context.Background(), "./cmd/myapp", "myapp.com",
		goape.WithOS("windows,darwin,linux,freebsd"),
		goape.WithArch("amd64,arm64"),
		goape.WithCompression(goape.Cape),
		goape.WithReproducible(),
		goape.WithAsset("assets/config.json", []byte(`{"env":"prod"}`)),
	)
	if err != nil {
		panic(err)
	}
	fmt.Printf("built %s (%d bytes, %d targets)\n", res.Output, res.Size, len(res.Manifest.Entries))
}
```

## Subpackages

- `github.com/JairusSW/go-ape/zipfs`: Zero-dependency `io/fs.FS` reader for the running APE's embedded PKZIP overlay (`zipfs.Open()`, `zipfs.OpenFile(path)`).
- `github.com/JairusSW/go-ape/builder`: Lower-level parallel compiler with per-target hooks (`TargetFlags`, `TargetEnv`, `TargetDir`, `TargetPackages`).
- `github.com/JairusSW/go-ape/ape`: Low-level container packer, CAPE/LZMA/Zstd/EXDiff/BCJ encoders, PE32+ relocator, BIOS MBR builder, and verifier.
