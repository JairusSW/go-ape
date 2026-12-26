# Go Library, `zipfs` & `selfupdate` API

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
- `goape.GenerateSigningKey() (ed25519.PublicKey, ed25519.PrivateKey, error)`
- `goape.SignFile(path string, priv ed25519.PrivateKey) error`
- `goape.VerifySignature(path string, pub ed25519.PublicKey) (*Manifest, error)`
- `goape.LoadAssetDir(zipPrefix, dirPath string) ([]Asset, error)`
- `goape.OpenZip() (*ZipFS, error)` / `goape.OpenZipFile(path string) (*ZipFS, error)`
- `goape.DefaultTargets() []Target` / `goape.ParseTarget(s string) (Target, error)`
- `goape.InstallLoader(cacheDir string) (string, error)` / `goape.InstallBinfmt(loaderPath string) (string, error)`

### Compression Constants

- `goape.Cape` (default, CAPE v4), `goape.Zstd`, `goape.LZMA`, `goape.Gzip`, `goape.None`

### `BuildOption` Constructors

- `WithDir(dir string)`
- `WithOS(spec string)` / `WithArch(spec string)` / `WithTargets(spec string)` / `WithTargetList(targets ...Target)`
- `WithCompression(comp Compression)` / `WithCompressionLevel(level int)` (`1`=fast, `2`=balanced 1-wave, `3`=best 2-wave default)
- `WithReproducible()`
- `WithCGO()` (enables `CGO_ENABLED=1` and automatic `zig cc` for Linux/Windows cross-targets)
- `WithAsset(zipPath string, data []byte)` / `WithAssetFile(zipPath, diskPath string)` / `WithAssetDir(zipPrefix, dirPath string)`
- `WithMetadata(key, value string)`
- `WithTinyGo()` / `WithGoFlags(flags ...string)` / `WithEnv(env ...string)`
- `WithFastWindows()` / `WithLowMemory()` / `WithNoWineEscape()` / `WithAutoAssimilate()` / `WithNoLoader()` / `WithNoControlFlags()` / `WithKeepSymbols()`
- `WithBIOS()` / `WithBIOSMessage(msg string)` / `WithBIOSCode(code []byte)`
- `WithConcurrency(n int)` / `WithVerbose(w io.Writer)`

### `PackOption` Constructors

- `PackCompression(comp Compression)` / `PackAsset(zipPath string, data []byte)` / `PackMetadata(key, value string)`
- `PackFastWindows()` / `PackLowMemory()` / `PackNoWineEscape()` / `PackAutoAssimilate()` / `PackNoLoader()` / `PackNoControlFlags()`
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
		goape.WithAssetDir("assets", "./static"),
	)
	if err != nil {
		panic(err)
	}
	fmt.Printf("built %s (%d bytes, %d targets)\n", res.Output, res.Size, len(res.Manifest.Entries))
}
```

## Subpackages

- `github.com/JairusSW/go-ape/zipfs`: Zero-dependency `io/fs.FS` reader for the running APE's embedded PKZIP overlay (`zipfs.Open()`, `zipfs.OpenPath(path)`).
- `github.com/JairusSW/go-ape/selfupdate`: Single-URL atomic self-updater for `.com` binaries with SHA-256, `ape.Verify`, and optional Ed25519 signature verification (`selfupdate.Update(ctx, opts)`).
- `github.com/JairusSW/go-ape/builder`: Lower-level parallel compiler with per-target hooks (`TargetFlags`, `TargetEnv`, `TargetDir`, `TargetPackages`, `MaxTargets()`).
- `github.com/JairusSW/go-ape/ape`: Low-level container packer, CAPE v4 / `GRLC` / `gopcln4` / LZMA / Zstd / EXDiff / BCJ encoders, Ed25519 signing (`SignFile`, `VerifySignature`), PE32+ relocator, BIOS MBR builder, and verifier.
