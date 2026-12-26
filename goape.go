// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

// Package goape compiles Go and TinyGo programs into Actually Portable
// Executables (APE) that run natively across Windows, macOS, Linux, FreeBSD,
// NetBSD, OpenBSD, and IBM PC BIOS from a single .com file.
//
// For most use cases, a single call to [Build] is all you need:
//
//	res, err := goape.Build(ctx, "./cmd/myapp", "myapp.com")
//
// Bundled assets stored inside the APE's PKZIP overlay can be read at runtime
// from any platform using the zero-dependency [github.com/JairusSW/go-ape/zipfs]
// package (or [OpenZip]):
//
//	zfs, err := zipfs.Open()
//	if err != nil {
//		return err
//	}
//	defer zfs.Close()
//	data, err := fs.ReadFile(zfs, "assets/hello.txt")
//
// Lower-level packing, multi-target build hooks, and ZIP mounting remain
// available directly in the [github.com/JairusSW/go-ape/ape],
// [github.com/JairusSW/go-ape/builder], and [github.com/JairusSW/go-ape/zipfs]
// subpackages.
package goape

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/JairusSW/go-ape/ape"
	"github.com/JairusSW/go-ape/builder"
	"github.com/JairusSW/go-ape/zipfs"
)

// FormatVersion identifies the go-ape APE container format.
const FormatVersion = ape.FormatVersion

// CapeVersion identifies the CAPE codec wire format version.
const CapeVersion = ape.CapeVersion

// Core type aliases re-exported so callers only need to import "github.com/JairusSW/go-ape".
type (
	Target        = ape.Target
	Payload       = ape.Payload
	Asset         = ape.Asset
	Manifest      = ape.Manifest
	ManifestEntry = ape.ManifestEntry
	Compression   = ape.Compression
	Result        = builder.Result
	ZipFS         = zipfs.FS
)

// Payload compression modes for APE payloads.
const (
	// Cape compresses payloads with go-ape's custom executable-oriented CAPE v4
	// (4-stream LUT Huffman + LZ77 + GRLC symbol-relocating EXDiff + gopcln4 + BCJ)
	// codec for smaller binaries than LZMA and 1+ GB/s decode (default).
	Cape Compression = ape.CompressionCape
	// Zstd compresses payloads with Zstd + EXDiff + BCJ, decompressed
	// directly into RAM by go-ape's native SIMD loaders.
	Zstd Compression = ape.CompressionZstd
	// LZMA compresses payloads with 4-frame parallel LZMA1 + EXDiff + BCJ,
	// decompressed directly into RAM by tiny (~9-35 KiB) native loaders.
	LZMA Compression = ape.CompressionLZMA
	// Gzip compresses Unix payloads with portable gzip.
	Gzip Compression = ape.CompressionGzip
	// None stores raw uncompressed payloads for zero-copy demand-paged execution.
	None Compression = ape.CompressionNone
)

// DefaultTargets returns the standard 6-platform matrix:
// windows/amd64, windows/arm64, linux/amd64, linux/arm64, darwin/amd64, darwin/arm64.
func DefaultTargets() []Target {
	return builder.DefaultTargets()
}

// ParseTarget parses an "os/arch" string (for example "linux/arm64").
func ParseTarget(s string) (Target, error) {
	return ape.ParseTarget(s)
}

// BuildOption customizes [Build].
type BuildOption func(*buildConfig) error

type buildConfig struct {
	opts        builder.Options
	osSpec      string
	archSpec    string
	targetsSpec string
	explicitSet bool
}

// Build compiles pkg (default ".") for the selected platforms in parallel and
// writes a single APE executable to output (default "<package>.com").
func Build(ctx context.Context, pkg, output string, opts ...BuildOption) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := buildConfig{
		opts: builder.Options{
			Output: output,
		},
	}
	if pkg != "" {
		cfg.opts.Packages = []string{pkg}
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}

	if cfg.explicitSet && (cfg.osSpec != "" || cfg.archSpec != "" || cfg.targetsSpec != "") {
		return nil, fmt.Errorf("go-ape: cannot combine WithTargetList with WithOS, WithArch, or WithTargets")
	}
	if !cfg.explicitSet {
		sel, err := builder.ResolveTargets(cfg.osSpec, cfg.archSpec, cfg.targetsSpec)
		if err != nil {
			return nil, err
		}
		cfg.opts.Targets = sel.Targets
		if sel.BIOS {
			cfg.opts.PackOptions.BIOS = true
		}
	}

	return builder.Build(ctx, cfg.opts)
}

// WithDir sets the working directory for compilation.
func WithDir(dir string) BuildOption {
	return func(c *buildConfig) error {
		c.opts.Dir = dir
		return nil
	}
}

// WithOS selects target operating systems (comma-separated: windows, darwin,
// linux, freebsd, netbsd, openbsd, bios; or presets: default, unix, all).
func WithOS(spec string) BuildOption {
	return func(c *buildConfig) error {
		c.osSpec = spec
		return nil
	}
}

// WithArch selects target CPU architectures (comma-separated: amd64, arm64,
// riscv64, 386; or presets: default, all).
func WithArch(spec string) BuildOption {
	return func(c *buildConfig) error {
		c.archSpec = spec
		return nil
	}
}

// WithTargets selects explicit comma-separated os/arch pairs (or presets:
// default, unix, all). Mutually exclusive with [WithOS] and [WithArch].
func WithTargets(spec string) BuildOption {
	return func(c *buildConfig) error {
		c.targetsSpec = spec
		return nil
	}
}

// WithTargetList sets an explicit slice of [Target] values.
func WithTargetList(targets ...Target) BuildOption {
	return func(c *buildConfig) error {
		c.opts.Targets = append([]Target(nil), targets...)
		c.explicitSet = true
		return nil
	}
}

// WithBIOS embeds a bootable 16-bit x86 Master Boot Record (sector 0, 0x55AA).
func WithBIOS() BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.BIOS = true
		return nil
	}
}

// WithBIOSCode embeds custom 16-bit x86 real-mode boot code (implies [WithBIOS]).
func WithBIOSCode(code []byte) BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.BIOS = true
		c.opts.PackOptions.BIOSCode = append([]byte(nil), code...)
		return nil
	}
}

// WithBIOSMessage sets the message displayed by the built-in BIOS boot stub (implies [WithBIOS]).
func WithBIOSMessage(msg string) BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.BIOS = true
		c.opts.PackOptions.BIOSMessage = msg
		return nil
	}
}

// WithTinyGo compiles targets with TinyGo instead of the standard Go toolchain.
func WithTinyGo() BuildOption {
	return func(c *buildConfig) error {
		c.opts.TinyGo = true
		return nil
	}
}

// WithCompression sets the Unix payload compression mode ([Cape], [Zstd], [LZMA], [Gzip], or [None]).
func WithCompression(comp Compression) BuildOption {
	return func(c *buildConfig) error {
		parsed, err := ape.ParseCompression(string(comp))
		if err != nil {
			return err
		}
		c.opts.PackOptions.Compression = parsed
		return nil
	}
}

// WithCompressionLevel sets the CAPE compression effort level (1=fast, 2=default, 3=best).
func WithCompressionLevel(level int) BuildOption {
	return func(c *buildConfig) error {
		if level < 0 || level > 3 {
			return fmt.Errorf("go-ape: invalid compression level %d (want 1-3)", level)
		}
		c.opts.PackOptions.CompressionLevel = level
		return nil
	}
}

// WithReproducible enforces deterministic, byte-for-byte reproducible builds.
func WithReproducible() BuildOption {
	return func(c *buildConfig) error {
		c.opts.Reproducible = true
		return nil
	}
}

// WithFastWindows embeds the Windows PE uncompressed at offset 0 for 0.00ms
// native Windows startup instead of using the compressed PE64 self-extractor.
func WithFastWindows() BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.FastWindows = true
		return nil
	}
}

// WithNoLoader disables embedding native fast-loaders (uses portable POSIX shell extraction).
func WithNoLoader() BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.NoLoader = true
		return nil
	}
}

// WithNoControlFlags disables --assimilate and --go-ape-info so all arguments are
// forwarded verbatim to the compiled Go binary.
func WithNoControlFlags() BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.NoControlFlags = true
		return nil
	}
}

// WithAutoAssimilate causes the Unix bootstrapper to atomically replace the APE
// file in-place with the host's native executable on first run (when writable
// and GOAPE_NO_ASSIMILATE is unset), giving 0ms native startup thereafter.
func WithAutoAssimilate() BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.AutoAssimilate = true
		return nil
	}
}

// WithLowMemory minimizes peak RAM during compilation and compression
// (1 target at a time, 2 CAPE frame workers) for tight 2-4 GB VMs and CI containers.
func WithLowMemory() BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.LowMemory = true
		if c.opts.Concurrency <= 0 {
			c.opts.Concurrency = 1
		}
		return nil
	}
}

// WithNoWineEscape disables automatic Wine detection in the Windows PE64 loader.
// By default, when Unix targets are bundled alongside Windows, the Windows loader
// detects Wine (via ntdll!wine_get_version) and hands execution back to host /bin/sh
// so ./app.com runs natively on Linux even with Wine binfmt_misc active.
func WithNoWineEscape() BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.NoWineEscape = true
		return nil
	}
}

// WithKeepSymbols disables automatic debug/symbol stripping (-s -w / -no-debug).
func WithKeepSymbols() BuildOption {
	return func(c *buildConfig) error {
		c.opts.KeepSymbols = true
		return nil
	}
}

// WithGoFlags forwards extra flags to `go build` or `tinygo build`.
func WithGoFlags(flags ...string) BuildOption {
	return func(c *buildConfig) error {
		c.opts.GoFlags = append(c.opts.GoFlags, flags...)
		return nil
	}
}

// WithEnv adds "KEY=VALUE" environment overrides for every target build.
func WithEnv(kv ...string) BuildOption {
	return func(c *buildConfig) error {
		c.opts.Env = append(c.opts.Env, kv...)
		return nil
	}
}

// WithAsset bundles an in-memory file into the APE's PKZIP archive at zipPath,
// readable at runtime via [OpenZip].
func WithAsset(zipPath string, data []byte) BuildOption {
	return func(c *buildConfig) error {
		c.opts.PackOptions.ExtraAssets = append(c.opts.PackOptions.ExtraAssets, Asset{
			Path: zipPath,
			Data: append([]byte(nil), data...),
		})
		return nil
	}
}

// WithAssetFile reads diskPath and bundles it into the APE's PKZIP archive at zipPath.
func WithAssetFile(zipPath, diskPath string) BuildOption {
	return func(c *buildConfig) error {
		data, err := os.ReadFile(diskPath)
		if err != nil {
			return fmt.Errorf("go-ape: read asset %q: %w", diskPath, err)
		}
		c.opts.PackOptions.ExtraAssets = append(c.opts.PackOptions.ExtraAssets, Asset{
			Path: zipPath,
			Data: data,
		})
		return nil
	}
}

// WithMetadata attaches a key-value entry to .go-ape/manifest.json.
func WithMetadata(key, value string) BuildOption {
	return func(c *buildConfig) error {
		if c.opts.PackOptions.Metadata == nil {
			c.opts.PackOptions.Metadata = map[string]string{}
		}
		c.opts.PackOptions.Metadata[key] = value
		return nil
	}
}

// WithJobs bounds the number of parallel target compilations.
func WithJobs(n int) BuildOption {
	return func(c *buildConfig) error {
		if n < 1 {
			return fmt.Errorf("go-ape: jobs must be >= 1, got %d", n)
		}
		c.opts.Concurrency = n
		return nil
	}
}

// WithVerbose enables verbose compiler output written to w (or os.Stderr if nil).
func WithVerbose(w io.Writer) BuildOption {
	return func(c *buildConfig) error {
		c.opts.Verbose = true
		c.opts.Stderr = w
		return nil
	}
}

// PackOption customizes [Pack] and [PackFile].
type PackOption func(*ape.Options) error

// Pack assembles pre-built platform executables into a single APE binary in memory.
func Pack(payloads []Payload, opts ...PackOption) ([]byte, *Manifest, error) {
	var po ape.Options
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&po); err != nil {
			return nil, nil, err
		}
	}
	return ape.Pack(payloads, po)
}

// PackFile assembles pre-built platform executables into an APE file atomically (mode 0755).
func PackFile(output string, payloads []Payload, opts ...PackOption) (*Manifest, error) {
	var po ape.Options
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&po); err != nil {
			return nil, err
		}
	}
	return ape.PackToFile(output, payloads, po)
}

// PackCompression sets the Unix payload compression mode ([Zstd], [Gzip], or [None]).
func PackCompression(comp Compression) PackOption {
	return func(o *ape.Options) error {
		parsed, err := ape.ParseCompression(string(comp))
		if err != nil {
			return err
		}
		o.Compression = parsed
		return nil
	}
}

// PackBIOS enables the 16-bit x86 BIOS Master Boot Record.
func PackBIOS() PackOption {
	return func(o *ape.Options) error {
		o.BIOS = true
		return nil
	}
}

// PackBIOSCode embeds custom 16-bit x86 real-mode boot code (implies [PackBIOS]).
func PackBIOSCode(code []byte) PackOption {
	return func(o *ape.Options) error {
		o.BIOS = true
		o.BIOSCode = append([]byte(nil), code...)
		return nil
	}
}

// PackBIOSMessage sets the message printed by the built-in BIOS boot stub (implies [PackBIOS]).
func PackBIOSMessage(msg string) PackOption {
	return func(o *ape.Options) error {
		o.BIOS = true
		o.BIOSMessage = msg
		return nil
	}
}

// PackFastWindows embeds the Windows PE uncompressed at offset 0 for 0.00ms
// native Windows startup instead of using the compressed PE64 self-extractor.
func PackFastWindows() PackOption {
	return func(o *ape.Options) error {
		o.FastWindows = true
		return nil
	}
}

// PackNoLoader disables embedding native fast-loaders.
func PackNoLoader() PackOption {
	return func(o *ape.Options) error {
		o.NoLoader = true
		return nil
	}
}

// PackNoControlFlags disables --assimilate and --go-ape-info.
func PackNoControlFlags() PackOption {
	return func(o *ape.Options) error {
		o.NoControlFlags = true
		return nil
	}
}

// PackAutoAssimilate enables in-place native assimilation on first Unix run.
func PackAutoAssimilate() PackOption {
	return func(o *ape.Options) error {
		o.AutoAssimilate = true
		return nil
	}
}

// PackLowMemory minimizes peak RAM during CAPE/EXDiff compression
// (1 target at a time, 2 CAPE frame workers).
func PackLowMemory() PackOption {
	return func(o *ape.Options) error {
		o.LowMemory = true
		return nil
	}
}

// PackNoWineEscape disables Wine detection + /bin/sh handoff in the Windows PE64 loader.
func PackNoWineEscape() PackOption {
	return func(o *ape.Options) error {
		o.NoWineEscape = true
		return nil
	}
}

// PackAsset bundles an extra file into the APE's PKZIP overlay.
func PackAsset(zipPath string, data []byte) PackOption {
	return func(o *ape.Options) error {
		o.ExtraAssets = append(o.ExtraAssets, Asset{
			Path: zipPath,
			Data: append([]byte(nil), data...),
		})
		return nil
	}
}

// PackMetadata attaches a key-value entry to .go-ape/manifest.json.
func PackMetadata(key, value string) PackOption {
	return func(o *ape.Options) error {
		if o.Metadata == nil {
			o.Metadata = map[string]string{}
		}
		o.Metadata[key] = value
		return nil
	}
}

// Inspect reads the embedded [Manifest] from an APE file.
func Inspect(path string) (*Manifest, error) {
	return ape.Inspect(path)
}

// Verify validates the PE headers, BIOS MBR (if present), PKZIP integrity,
// byte offsets, and SHA-256 digests of every payload in path.
func Verify(path string) (*Manifest, error) {
	return ape.Verify(path)
}

// Extract extracts the native executable for target (for example "linux/arm64"
// or "windows/amd64") from an APE file.
func Extract(path, target string) ([]byte, error) {
	t, err := ape.ParseTarget(target)
	if err != nil {
		return nil, err
	}
	return ape.Extract(path, t)
}

// OpenZip mounts the currently running APE executable's embedded PKZIP archive
// as a read-only [fs.FS] (Cosmopolitan /zip parity). Call Close when finished.
func OpenZip() (*ZipFS, error) {
	return zipfs.Open()
}

// OpenZipFile mounts any APE (or ZIP) file path as a read-only [fs.FS].
func OpenZipFile(path string) (*ZipFS, error) {
	return zipfs.OpenPath(path)
}

// InstallLoader pre-installs the shared native fast-loader for the current host
// into cacheDir (or the default go-ape cache directory if empty).
func InstallLoader(cacheDir string) (string, error) {
	return ape.InstallHostLoader(cacheDir)
}

// InstallBinfmt registers go-ape's native fast-loader with Linux binfmt_misc
// (requires root on Linux), eliminating /bin/sh startup overhead completely.
func InstallBinfmt(loaderPath string) (string, error) {
	return ape.InstallBinfmt(loaderPath)
}

// WithCGO enables CGO_ENABLED=1 builds (using `zig cc` automatically for Linux/Windows cross-targets).
func WithCGO() BuildOption {
	return func(c *buildConfig) error {
		c.opts.CGO = true
		return nil
	}
}

// WithAssetDir recursively bundles all regular files under dirPath into the APE's PKZIP overlay
// under zipPrefix (or the directory basename if zipPrefix is empty).
func WithAssetDir(zipPrefix, dirPath string) BuildOption {
	return func(c *buildConfig) error {
		assets, err := LoadAssetDir(zipPrefix, dirPath)
		if err != nil {
			return err
		}
		c.opts.PackOptions.ExtraAssets = append(c.opts.PackOptions.ExtraAssets, assets...)
		return nil
	}
}

// LoadAssetDir recursively loads all regular files from dirPath into deterministic Asset entries.
func LoadAssetDir(zipPrefix, dirPath string) ([]Asset, error) {
	cleanDir := filepath.Clean(dirPath)
	prefix := strings.Trim(strings.ReplaceAll(zipPrefix, "\\", "/"), "/")
	if prefix == "" {
		prefix = filepath.Base(cleanDir)
	}
	var out []Asset
	err := filepath.WalkDir(cleanDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(cleanDir, path)
		if err != nil {
			return err
		}
		zipPath := prefix + "/" + filepath.ToSlash(rel)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out = append(out, Asset{Path: zipPath, Data: data})
		return nil
	})
	return out, err
}

// GenerateSigningKey generates a fresh Ed25519 keypair for signing go-ape binaries.
func GenerateSigningKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ape.GenerateSigningKey()
}

// SignFile verifies path and attaches an Ed25519 signature (.go-ape/signature.sig).
func SignFile(path string, priv ed25519.PrivateKey) error {
	return ape.SignFile(path, priv)
}

// VerifySignature runs full APE integrity verification and verifies the embedded Ed25519 signature.
func VerifySignature(path string, pub ed25519.PublicKey) (*Manifest, error) {
	return ape.VerifySignature(path, pub)
}

// UninstallBinfmt removes the go-ape binfmt_misc registration on Linux.
func UninstallBinfmt() error {
	return ape.UninstallBinfmt()
}
