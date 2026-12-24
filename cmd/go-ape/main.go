// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

// Command go-ape compiles Go and TinyGo programs into Actually Portable Executables (APE).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/JairusSW/go-ape/ape"
	"github.com/JairusSW/go-ape/builder"
)

var defaultVersion = "0.3.0"

func goapeVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return defaultVersion
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "go-ape: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return errors.New("missing subcommand")
	}
	switch args[0] {
	case "build":
		return runBuild(args[1:])
	case "pack":
		return runPack(args[1:])
	case "inspect":
		return runInspect(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "extract":
		return runExtract(args[1:])
	case "bench":
		return runBench(args[1:])
	case "install":
		return runInstall(args[1:])
	case "update":
		return runUpdate(args[1:])
	case "uninstall":
		return runUninstall(args[1:])
	case "install-loader":
		return runInstallLoader(args[1:])
	case "install-binfmt":
		return runInstallBinfmt(args[1:])
	case "uninstall-binfmt":
		return runUninstallBinfmt(args[1:])
	case "version", "-v", "--version":
		fmt.Printf("go-ape %s (%s)\n", goapeVersion(), ape.FormatVersion)
		return nil
	case "help", "-h", "--help":
		printUsage(os.Stdout)
		return nil
	default:
		printUsage(os.Stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w *os.File) {
	fmt.Fprintf(w, `go-ape %s — Actually Portable Executables (APE) for Go

Usage:
  go-ape build [flags] [packages]     Compile Go/TinyGo packages into a single APE (.com) binary
  go-ape pack  [flags]                Pack pre-built platform binaries into a single APE binary
  go-ape inspect [--json|--tree] <f>  Display targets, sizes, delta tree, and metadata of an APE binary
  go-ape verify <file>                Verify PE headers, PKZIP integrity, offsets, and SHA-256 digests
  go-ape extract <file> <os/arch>     Extract one native platform binary from an APE file
  go-ape bench [flags] <file> [-- a]  Benchmark warm startup latency of an APE vs extracted native binary
  go-ape install [--dir <path>]       Install go-ape into ~/.go-ape/bin and add it to PATH
  go-ape update [--version <vX.Y.Z>]  Update go-ape to the latest (or specified) GitHub release
  go-ape uninstall [--dir <path>]     Remove go-ape, its PATH entry, and cached fast-loader
  go-ape install-loader [dir]         Install shared native fast-loader for zero-fork cold starts
  go-ape install-binfmt [path]        Register go-ape native loader with Linux binfmt_misc (zero /bin/sh overhead)
  go-ape uninstall-binfmt             Unregister go-ape from Linux binfmt_misc
  go-ape version                      Show go-ape version

Build flags (all standard 'go build' flags like -tags, -ldflags, -gcflags, -trimpath are forwarded):
  -o <file>                         Output APE path (default: <package>.com)
  --os <list>                       Comma-separated OSes: windows,darwin,linux,freebsd,netbsd,openbsd,bios
                                    (or presets: default, unix, all)
  --arch <list>                     Comma-separated arches: amd64,arm64,riscv64,386,arm,ppc64le,ppc64,s390x,loong64
                                    (or presets: default, all)
  --targets <list>                  Explicit comma-separated os/arch targets (mutually exclusive with --os/--arch)
  --bios                            Include a bootable 16-bit x86 BIOS Master Boot Record (sector 0, 0x55AA)
  --bios-code <file>                Custom 16-bit x86 real-mode BIOS boot payload (implies --bios)
  --bios-message <text>             Custom message printed by the built-in BIOS boot stub (implies --bios)
  --tinygo                          Use TinyGo instead of standard Go
  --compress <mode>                 Payload compression: cape (default, fast + small), zstd, lzma, gzip, or none
  --level <fast|default|best|1-3>   CAPE compression effort (fast/1: ~3x faster builds, default/2, best/3)
  --fast                            Shorthand for --level fast
  --reproducible                    Enforce byte-for-byte reproducible builds (-trimpath, -buildid=, fixed ZIP mtime)
  --asset <[zip=]file>              Bundle an extra file into the PKZIP overlay (repeatable; readable via zipfs)
  --metadata <k=v>                  Attach metadata key=value to .go-ape/manifest.json (repeatable)
  --no-loader                       Do not embed native fast-loader (uses portable POSIX shell extraction)
  --fast-windows                    Embed Windows PE uncompressed at offset 0 for 0ms startup (larger file)
  --wine-escape                     Detect Wine in Windows loader and hand off to host /bin/sh on Linux (off by default)
  --keep-symbols                    Do not automatically strip debug symbols (-s -w / -no-debug)
  --no-control-flags                Disable --assimilate and --go-ape-info runtime flags
  --auto-assimilate                 Replace binary in-place with native executable on first Unix run (0ms startup thereafter)
  -j, --jobs <n>                    Parallel target builds (default: auto)
  -v                                Verbose build output
`, goapeVersion())
}

func runBuild(args []string) error {
	var (
		output         string
		osSpec         string
		archSpec       string
		targetsSpec    string
		compressSpec   string
		levelSpec      string
		reproducible   bool
		biosFlag       bool
		biosCodePath   string
		biosMessage    string
		tinygo         bool
		keepSymbols    bool
		noControlFlags bool
		autoAssimilate bool
		noLoader       bool
		fastWindows    bool
		wineEscape     bool
		verbose        bool
		jobs           int
		goFlags        []string
		pkgs           []string
		assets         []ape.Asset
		metadata       map[string]string
	)

	// Flags that take a separate argument in `go build` / `tinygo build`.
	valueGoFlags := map[string]bool{
		"-C": true, "-tags": true, "-ldflags": true, "-gcflags": true, "-asmflags": true,
		"-mod": true, "-modfile": true, "-overlay": true, "-p": true, "-toolexec": true,
		"-pkgdir": true, "-compiler": true, "-gccgoflags": true, "-installsuffix": true,
		"-buildmode": true, "-pgo": true, "-covermode": true,
		"-coverpkg": true, "-opt": true, "-gc": true, "-scheduler": true,
		"-target": true, "-stack-size": true, "-llvm-features": true,
		"-panic": true, "-serial": true, "-programmer": true, "-size": true,
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pkgs = append(pkgs, args[i+1:]...)
			break
		}
		switch {
		case arg == "-h" || arg == "--help":
			printUsage(os.Stdout)
			return nil
		case arg == "-o" || arg == "--output":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			output = args[i]
		case strings.HasPrefix(arg, "-o="):
			output = strings.TrimPrefix(arg, "-o=")
		case strings.HasPrefix(arg, "--output="):
			output = strings.TrimPrefix(arg, "--output=")
		case arg == "--os" || arg == "-os":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			osSpec = args[i]
		case strings.HasPrefix(arg, "--os="):
			osSpec = strings.TrimPrefix(arg, "--os=")
		case strings.HasPrefix(arg, "-os="):
			osSpec = strings.TrimPrefix(arg, "-os=")
		case arg == "--arch" || arg == "-arch":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			archSpec = args[i]
		case strings.HasPrefix(arg, "--arch="):
			archSpec = strings.TrimPrefix(arg, "--arch=")
		case strings.HasPrefix(arg, "-arch="):
			archSpec = strings.TrimPrefix(arg, "-arch=")
		case arg == "--bios":
			biosFlag = true
		case arg == "--bios-code":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires a file path", arg)
			}
			i++
			biosCodePath = args[i]
			biosFlag = true
		case strings.HasPrefix(arg, "--bios-code="):
			biosCodePath = strings.TrimPrefix(arg, "--bios-code=")
			biosFlag = true
		case arg == "--bios-message":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			biosMessage = args[i]
			biosFlag = true
		case strings.HasPrefix(arg, "--bios-message="):
			biosMessage = strings.TrimPrefix(arg, "--bios-message=")
			biosFlag = true
		case arg == "--targets" || arg == "-targets":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			targetsSpec = args[i]
		case strings.HasPrefix(arg, "--targets="):
			targetsSpec = strings.TrimPrefix(arg, "--targets=")
		case strings.HasPrefix(arg, "-targets="):
			targetsSpec = strings.TrimPrefix(arg, "-targets=")
		case arg == "--compress" || arg == "-compress":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			compressSpec = args[i]
		case strings.HasPrefix(arg, "--compress="):
			compressSpec = strings.TrimPrefix(arg, "--compress=")
		case strings.HasPrefix(arg, "-compress="):
			compressSpec = strings.TrimPrefix(arg, "-compress=")
		case arg == "--level" || arg == "-level":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			levelSpec = args[i]
		case strings.HasPrefix(arg, "--level="):
			levelSpec = strings.TrimPrefix(arg, "--level=")
		case strings.HasPrefix(arg, "-level="):
			levelSpec = strings.TrimPrefix(arg, "-level=")
		case arg == "--fast":
			levelSpec = "fast"
		case arg == "--reproducible":
			reproducible = true
		case arg == "--tinygo" || arg == "-tinygo":
			tinygo = true
		case arg == "--keep-symbols":
			keepSymbols = true
		case arg == "--no-control-flags":
			noControlFlags = true
		case arg == "--auto-assimilate":
			autoAssimilate = true
		case arg == "--no-loader":
			noLoader = true
		case arg == "--fast-windows" || arg == "-fast-windows":
			fastWindows = true
		case arg == "--wine-escape" || arg == "-wine-escape":
			wineEscape = true
		case arg == "--asset":
			if i+1 >= len(args) {
				return errors.New("--asset requires [zip-path=]file-path")
			}
			i++
			a, err := loadAssetArg(args[i])
			if err != nil {
				return err
			}
			assets = append(assets, a)
		case strings.HasPrefix(arg, "--asset="):
			a, err := loadAssetArg(strings.TrimPrefix(arg, "--asset="))
			if err != nil {
				return err
			}
			assets = append(assets, a)
		case arg == "--metadata":
			if i+1 >= len(args) {
				return errors.New("--metadata requires key=value")
			}
			i++
			k, v, err := parseMetadataArg(args[i])
			if err != nil {
				return err
			}
			if metadata == nil {
				metadata = map[string]string{}
			}
			metadata[k] = v
		case strings.HasPrefix(arg, "--metadata="):
			k, v, err := parseMetadataArg(strings.TrimPrefix(arg, "--metadata="))
			if err != nil {
				return err
			}
			if metadata == nil {
				metadata = map[string]string{}
			}
			metadata[k] = v
		case arg == "-v" || arg == "--verbose":
			verbose = true
		case arg == "-j" || arg == "--jobs":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 1 {
				return fmt.Errorf("invalid jobs count %q", args[i])
			}
			jobs = n
		case strings.HasPrefix(arg, "--jobs="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--jobs="))
			if err != nil || n < 1 {
				return fmt.Errorf("invalid jobs count %q", arg)
			}
			jobs = n
		case strings.HasPrefix(arg, "-j="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "-j="))
			if err != nil || n < 1 {
				return fmt.Errorf("invalid jobs count %q", arg)
			}
			jobs = n
		case strings.HasPrefix(arg, "-"):
			goFlags = append(goFlags, arg)
			if valueGoFlags[arg] && !strings.Contains(arg, "=") {
				if i+1 >= len(args) {
					return fmt.Errorf("%s requires an argument", arg)
				}
				i++
				goFlags = append(goFlags, args[i])
			}
		default:
			pkgs = append(pkgs, arg)
		}
	}

	sel, err := builder.ResolveTargets(osSpec, archSpec, targetsSpec)
	if err != nil {
		return err
	}
	if biosFlag {
		sel.BIOS = true
	}
	var biosCode []byte
	if biosCodePath != "" {
		biosCode, err = os.ReadFile(biosCodePath)
		if err != nil {
			return fmt.Errorf("read --bios-code: %w", err)
		}
	}
	comp, err := ape.ParseCompression(compressSpec)
	if err != nil {
		return err
	}
	compLevel, err := ape.ParseCompressionLevel(levelSpec)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := builder.Build(ctx, builder.Options{
		Packages:     pkgs,
		Output:       output,
		Targets:      sel.Targets,
		TinyGo:       tinygo,
		GoFlags:      goFlags,
		KeepSymbols:  keepSymbols,
		Reproducible: reproducible,
		Verbose:      verbose,
		Concurrency:  jobs,
		PackOptions: ape.Options{
			Compression:      comp,
			CompressionLevel: compLevel,
			NoControlFlags:   noControlFlags,
			AutoAssimilate: autoAssimilate,
			NoLoader:       noLoader,
			FastWindows:    fastWindows,
			WineEscape:     wineEscape,
			BIOS:           sel.BIOS,
			BIOSCode:       biosCode,
			BIOSMessage:    biosMessage,
			ExtraAssets:    assets,
			Metadata:       metadata,
		},
	})
	if err != nil {
		return err
	}
	if verbose && res.Manifest != nil {
		fmt.Fprintf(os.Stderr, "go-ape: built %s (%s, %d targets)\n", res.Output, humanBytes(res.Size), len(res.Manifest.Entries))
	}
	if res.Manifest != nil && res.Manifest.HasWindowsPE {
		warnLinuxBinfmtMZConflict(res.Output)
	}
	return nil
}

func warnLinuxBinfmtMZConflict(outPath string) {
	if handler, conflict := ape.DetectLinuxBinfmtMZConflict(); conflict {
		base := filepath.Base(outPath)
		fmt.Fprintf(os.Stderr, "go-ape: note: Linux binfmt_misc handler %q matches MZ headers and will intercept ./%s (e.g. via Wine/WSL); run with `sh ./%s` or register native execution once with `sudo go-ape install-binfmt`\n", handler, base, base)
	}
}

func runPack(args []string) error {
	var (
		output         string
		compressSpec   string
		levelSpec      string
		noControlFlags bool
		autoAssimilate bool
		noLoader       bool
		fastWindows    bool
		wineEscape     bool
		biosFlag       bool
		biosCode       []byte
		biosMessage    string
		payloads       []ape.Payload
		assets         []ape.Asset
		metadata       map[string]string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			printUsage(os.Stdout)
			return nil
		case arg == "-o" || arg == "--output":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			output = args[i]
		case strings.HasPrefix(arg, "-o="):
			output = strings.TrimPrefix(arg, "-o=")
		case strings.HasPrefix(arg, "--output="):
			output = strings.TrimPrefix(arg, "--output=")
		case arg == "--compress":
			if i+1 >= len(args) {
				return errors.New("--compress requires an argument")
			}
			i++
			compressSpec = args[i]
		case strings.HasPrefix(arg, "--compress="):
			compressSpec = strings.TrimPrefix(arg, "--compress=")
		case strings.HasPrefix(arg, "-compress="):
			compressSpec = strings.TrimPrefix(arg, "-compress=")
		case arg == "--level" || arg == "-level":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			levelSpec = args[i]
		case strings.HasPrefix(arg, "--level="):
			levelSpec = strings.TrimPrefix(arg, "--level=")
		case strings.HasPrefix(arg, "-level="):
			levelSpec = strings.TrimPrefix(arg, "-level=")
		case arg == "--fast":
			levelSpec = "fast"
		case arg == "--no-control-flags":
			noControlFlags = true
		case arg == "--auto-assimilate":
			autoAssimilate = true
		case arg == "--no-loader":
			noLoader = true
		case arg == "--fast-windows" || arg == "-fast-windows":
			fastWindows = true
		case arg == "--wine-escape" || arg == "-wine-escape":
			wineEscape = true
		case arg == "--asset":
			if i+1 >= len(args) {
				return errors.New("--asset requires [zip-path=]file-path")
			}
			i++
			a, err := loadAssetArg(args[i])
			if err != nil {
				return err
			}
			assets = append(assets, a)
		case strings.HasPrefix(arg, "--asset="):
			a, err := loadAssetArg(strings.TrimPrefix(arg, "--asset="))
			if err != nil {
				return err
			}
			assets = append(assets, a)
		case arg == "--metadata":
			if i+1 >= len(args) {
				return errors.New("--metadata requires key=value")
			}
			i++
			k, v, err := parseMetadataArg(args[i])
			if err != nil {
				return err
			}
			if metadata == nil {
				metadata = map[string]string{}
			}
			metadata[k] = v
		case strings.HasPrefix(arg, "--metadata="):
			k, v, err := parseMetadataArg(strings.TrimPrefix(arg, "--metadata="))
			if err != nil {
				return err
			}
			if metadata == nil {
				metadata = map[string]string{}
			}
			metadata[k] = v
		case arg == "--bios":
			biosFlag = true
		case arg == "--bios-code":
			if i+1 >= len(args) {
				return errors.New("--bios-code requires a file path")
			}
			i++
			data, err := os.ReadFile(args[i])
			if err != nil {
				return err
			}
			biosCode = data
			biosFlag = true
		case strings.HasPrefix(arg, "--bios-code="):
			data, err := os.ReadFile(strings.TrimPrefix(arg, "--bios-code="))
			if err != nil {
				return err
			}
			biosCode = data
			biosFlag = true
		case arg == "--bios-message":
			if i+1 >= len(args) {
				return errors.New("--bios-message requires an argument")
			}
			i++
			biosMessage = args[i]
			biosFlag = true
		case strings.HasPrefix(arg, "--bios-message="):
			biosMessage = strings.TrimPrefix(arg, "--bios-message=")
			biosFlag = true
		case arg == "--target" || arg == "-t":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires os/arch=path", arg)
			}
			i++
			p, err := loadTargetArg(args[i])
			if err != nil {
				return err
			}
			payloads = append(payloads, p)
		case strings.HasPrefix(arg, "--target="):
			p, err := loadTargetArg(strings.TrimPrefix(arg, "--target="))
			if err != nil {
				return err
			}
			payloads = append(payloads, p)
		case strings.HasPrefix(arg, "--") && strings.Contains(arg[2:], "-"):
			// Convenience shorthand: --linux-amd64 ./bin/foo
			spec := strings.Replace(arg[2:], "-", "/", 1)
			t, err := ape.ParseTarget(spec)
			if err != nil || (t.OS != "bios" && ape.ValidateTarget(t) != nil) {
				return fmt.Errorf("unknown flag %q", arg)
			}
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires a binary path", arg)
			}
			i++
			data, err := os.ReadFile(args[i])
			if err != nil {
				return err
			}
			payloads = append(payloads, ape.Payload{OS: t.OS, Arch: t.Arch, Data: data})
		default:
			return fmt.Errorf("unexpected argument %q (use --target os/arch=path)", arg)
		}
	}
	if output == "" {
		return errors.New("pack requires -o <output>")
	}
	comp, err := ape.ParseCompression(compressSpec)
	if err != nil {
		return err
	}
	compLevel, err := ape.ParseCompressionLevel(levelSpec)
	if err != nil {
		return err
	}
	for _, p := range payloads {
		if p.OS == "bios" {
			continue
		}
		target := ape.Target{OS: p.OS, Arch: p.Arch}
		if err := ape.ValidateExecutable(target, p.Data); err != nil {
			return fmt.Errorf("%s: %w", target, err)
		}
	}
	manifest, err := ape.PackToFile(output, payloads, ape.Options{
		Compression:      comp,
		CompressionLevel: compLevel,
		NoControlFlags:   noControlFlags,
		AutoAssimilate: autoAssimilate,
		NoLoader:       noLoader,
		FastWindows:    fastWindows,
		WineEscape:     wineEscape,
		BIOS:           biosFlag,
		BIOSCode:       biosCode,
		BIOSMessage:    biosMessage,
		ExtraAssets:    assets,
		Metadata:       metadata,
	})
	if err != nil {
		return err
	}
	info, err := os.Stat(output)
	if err != nil {
		return err
	}
	fmt.Printf("%s (%s, %d targets)\n", output, humanBytes(info.Size()), len(manifest.Entries))
	if manifest != nil && manifest.HasWindowsPE {
		warnLinuxBinfmtMZConflict(output)
	}
	return nil
}

func loadAssetArg(spec string) (ape.Asset, error) {
	zipPath, diskPath, ok := strings.Cut(spec, "=")
	if !ok {
		diskPath = spec
		zipPath = filepath.Base(spec)
	}
	if diskPath == "" {
		return ape.Asset{}, fmt.Errorf("invalid --asset %q: missing file path", spec)
	}
	data, err := os.ReadFile(diskPath)
	if err != nil {
		return ape.Asset{}, fmt.Errorf("read --asset %q: %w", diskPath, err)
	}
	return ape.Asset{Path: zipPath, Data: data}, nil
}

func parseMetadataArg(spec string) (string, string, error) {
	k, v, ok := strings.Cut(spec, "=")
	if !ok || strings.TrimSpace(k) == "" {
		return "", "", fmt.Errorf("invalid --metadata %q: want key=value", spec)
	}
	return strings.TrimSpace(k), v, nil
}

func loadTargetArg(spec string) (ape.Payload, error) {
	targetStr, binPath, ok := strings.Cut(spec, "=")
	if !ok || binPath == "" {
		return ape.Payload{}, fmt.Errorf("invalid --target %q: want os/arch=path", spec)
	}
	t, err := ape.ParseTarget(targetStr)
	if err != nil {
		return ape.Payload{}, err
	}
	data, err := os.ReadFile(binPath)
	if err != nil {
		return ape.Payload{}, err
	}
	return ape.Payload{OS: t.OS, Arch: t.Arch, Data: data}, nil
}

func runInspect(args []string) error {
	asJSON := false
	asTree := false
	var path string
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			printUsage(os.Stdout)
			return nil
		}
		if arg == "--json" {
			asJSON = true
			continue
		}
		if arg == "--tree" {
			asTree = true
			continue
		}
		if path != "" {
			return errors.New("inspect accepts one file path")
		}
		path = arg
	}
	if path == "" {
		return errors.New("inspect requires a file path")
	}
	manifest, err := ape.Inspect(path)
	if err != nil {
		return err
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(manifest)
	}
	info, _ := os.Stat(path)
	totalSize := int64(0)
	if info != nil {
		totalSize = info.Size()
	}
	if asTree {
		printInspectTree(path, totalSize, manifest)
		return nil
	}
	fmt.Printf("File:          %s (%s)\n", path, humanBytes(totalSize))
	fmt.Printf("Format:        %s\n", manifest.Format)
	fmt.Printf("Windows PE:    %v", manifest.HasWindowsPE)
	if manifest.HasWindowsPE {
		fmt.Printf(" (e_lfanew=%#x, size=%s)", manifest.PEOffset, humanBytes(manifest.PESize))
	}
	fmt.Println()
	if manifest.HasBIOS {
		fmt.Println("BIOS MBR:      true (sector 0, 0x55AA)")
	}
	fmt.Printf("Compression:   %s\n", manifest.Compression)
	fmt.Printf("Control Flags: %v\n", manifest.ControlFlags)
	if manifest.AutoAssimilate {
		fmt.Println("Auto-Assimilate: true")
	}
	if len(manifest.Metadata) > 0 {
		fmt.Println("Metadata:")
		keys := make([]string, 0, len(manifest.Metadata))
		for k := range manifest.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  %s=%s\n", k, manifest.Metadata[k])
		}
	}
	fmt.Println("Targets:")
	for _, e := range manifest.Entries {
		delta := ""
		if e.DictSize > 0 {
			if e.DictCompressed {
				delta = fmt.Sprintf(" [delta:%s]", e.Compression)
			} else {
				delta = " [delta:pe]"
			}
		}
		shortSHA := e.SHA256
		if len(shortSHA) > 16 {
			shortSHA = shortSHA[:16]
		}
		fmt.Printf("  %-15s %-4s  comp=%-4s  offset=%-10d  stored=%-10s  raw=%-10s  sha256=%s%s\n",
			e.OS+"/"+e.Arch, e.Role, e.Compression, e.Offset, humanBytes(e.CompressedSize), humanBytes(e.UncompressedSize), shortSHA, delta)
	}
	return nil
}

func printInspectTree(path string, totalSize int64, manifest *ape.Manifest) {
	fmt.Printf("File:        %s (%s)\n", path, humanBytes(totalSize))
	fmt.Printf("Format:      %s  compression=%s\n", manifest.Format, manifest.Compression)

	n := len(manifest.Entries)
	byOffset := make(map[int64]int, n)
	peIdx := -1
	for i, e := range manifest.Entries {
		if e.Offset > 0 {
			byOffset[e.Offset] = i
		}
		if e.Role == "pe" && peIdx < 0 {
			peIdx = i
		}
	}

	parent := make([]int, n)
	children := make([][]int, n)
	var roots []int
	for i, e := range manifest.Entries {
		p := -1
		if e.DictSize > 0 {
			if idx, ok := byOffset[e.DictOffset]; ok && idx != i {
				p = idx
			} else if !e.DictCompressed && peIdx >= 0 && peIdx != i {
				p = peIdx
			}
		}
		parent[i] = p
		if p < 0 {
			roots = append(roots, i)
		} else {
			children[p] = append(children[p], i)
		}
	}

	var totalRaw int64
	for _, e := range manifest.Entries {
		totalRaw += e.UncompressedSize
	}

	var walk func(idx int, prefix string, isLast bool)
	walk = func(idx int, prefix string, isLast bool) {
		e := manifest.Entries[idx]
		conn := "├── "
		nextPrefix := prefix + "│   "
		if isLast {
			conn = "└── "
			nextPrefix = prefix + "    "
		}
		ratio := 0.0
		if e.UncompressedSize > 0 {
			ratio = 100.0 * float64(e.CompressedSize) / float64(e.UncompressedSize)
		}
		tag := ""
		if e.Role != "" && e.Role != "payload" {
			tag = fmt.Sprintf(" [%s]", e.Role)
		}
		detail := ""
		if e.DictSize > 0 {
			if e.Filter != "" {
				detail = fmt.Sprintf("  [delta:%s]", e.Filter)
			} else if e.DictCompressed {
				detail = fmt.Sprintf("  [delta:%s]", e.Compression)
			} else {
				detail = "  [delta:pe]"
			}
		} else if e.Filter != "" {
			detail = fmt.Sprintf("  [%s]", e.Filter)
		}
		fmt.Printf("%s%s%-15s%-7s  raw %-10s -> stored %-10s (%5.1f%%)%s\n",
			prefix, conn, e.OS+"/"+e.Arch, tag,
			humanBytes(e.UncompressedSize), humanBytes(e.CompressedSize), ratio, detail)
		for ci, ch := range children[idx] {
			walk(ch, nextPrefix, ci == len(children[idx])-1)
		}
	}

	fmt.Println()
	for ri, r := range roots {
		walk(r, "", ri == len(roots)-1)
	}
	if totalRaw > 0 && totalSize > 0 {
		pct := 100.0 * float64(totalSize) / float64(totalRaw)
		saved := totalRaw - totalSize
		if saved > 0 {
			fmt.Printf("\nTotal raw: %s -> APE: %s (%.1f%%, saved %s across %d targets)\n",
				humanBytes(totalRaw), humanBytes(totalSize), pct, humanBytes(saved), n)
		} else {
			fmt.Printf("\nTotal raw: %s -> APE: %s (%.1f%% across %d targets)\n",
				humanBytes(totalRaw), humanBytes(totalSize), pct, n)
		}
	}
}

func runBench(args []string) error {
	runs := 10
	warmup := 2
	var file string
	var progArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			progArgs = append(progArgs, args[i+1:]...)
			break
		}
		switch {
		case arg == "-h" || arg == "--help":
			printUsage(os.Stdout)
			return nil
		case arg == "-n" || arg == "--runs":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 1 {
				return fmt.Errorf("invalid runs count %q", args[i])
			}
			runs = n
		case strings.HasPrefix(arg, "-n="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "-n="))
			if err != nil || n < 1 {
				return fmt.Errorf("invalid runs count %q", args[i])
			}
			runs = n
		case strings.HasPrefix(arg, "--runs="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--runs="))
			if err != nil || n < 1 {
				return fmt.Errorf("invalid runs count %q", args[i])
			}
			runs = n
		case arg == "--warmup":
			if i+1 >= len(args) {
				return errors.New("--warmup requires an argument")
			}
			i++
			n, err := strconv.Atoi(args[i])
			if err != nil || n < 0 {
				return fmt.Errorf("invalid warmup count %q", args[i])
			}
			warmup = n
		case strings.HasPrefix(arg, "--warmup="):
			n, err := strconv.Atoi(strings.TrimPrefix(arg, "--warmup="))
			if err != nil || n < 0 {
				return fmt.Errorf("invalid warmup count %q", args[i])
			}
			warmup = n
		case strings.HasPrefix(arg, "-"):
			return fmt.Errorf("unknown bench flag %q", arg)
		default:
			if file != "" {
				return fmt.Errorf("unexpected argument %q (use -- before program args)", arg)
			}
			file = arg
		}
	}
	if file == "" {
		return errors.New("usage: go-ape bench [-n runs] [--warmup n] <file> [-- args...]")
	}
	absFile, err := filepath.Abs(file)
	if err != nil {
		return err
	}
	manifest, err := ape.Inspect(absFile)
	if err != nil {
		return err
	}
	host := ape.Target{OS: runtime.GOOS, Arch: runtime.GOARCH}
	nativeBytes, err := ape.Extract(absFile, host)
	if err != nil {
		return fmt.Errorf("bench: extract host target %s: %w", host, err)
	}

	tmpDir, err := os.MkdirTemp("", "go-ape-bench-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	nativeName := "native-bin"
	if runtime.GOOS == "windows" {
		nativeName += ".exe"
	}
	nativePath := filepath.Join(tmpDir, nativeName)
	if err := os.WriteFile(nativePath, nativeBytes, 0o755); err != nil {
		return err
	}

	// Determine how to invoke the APE on this host (direct execve if supported, else /bin/sh on Unix).
	useShell := false
	if runtime.GOOS != "windows" {
		cmd := exec.Command(absFile, progArgs...)
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		if err := cmd.Run(); err != nil {
			if errors.Is(err, syscall.ENOEXEC) || errors.Is(err, os.ErrPermission) {
				useShell = true
			} else {
				return fmt.Errorf("bench: running APE failed: %w", err)
			}
		}
	}

	runOnce := func(isAPE bool) (time.Duration, error) {
		var cmd *exec.Cmd
		if isAPE && useShell {
			shArgs := append([]string{absFile}, progArgs...)
			cmd = exec.Command("/bin/sh", shArgs...)
		} else if isAPE {
			cmd = exec.Command(absFile, progArgs...)
		} else {
			cmd = exec.Command(nativePath, progArgs...)
		}
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		start := time.Now()
		err := cmd.Run()
		return time.Since(start), err
	}

	measure := func(label string, isAPE bool) ([]time.Duration, error) {
		for w := 0; w < warmup; w++ {
			if _, err := runOnce(isAPE); err != nil {
				return nil, fmt.Errorf("bench: %s warmup failed: %w", label, err)
			}
		}
		durs := make([]time.Duration, runs)
		for r := 0; r < runs; r++ {
			d, err := runOnce(isAPE)
			if err != nil {
				return nil, fmt.Errorf("bench: %s run %d failed: %w", label, r+1, err)
			}
			durs[r] = d
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		return durs, nil
	}

	nativeDurs, err := measure("native", false)
	if err != nil {
		return err
	}
	apeDurs, err := measure("ape", true)
	if err != nil {
		return err
	}

	median := func(d []time.Duration) time.Duration {
		m := len(d) / 2
		if len(d)%2 == 1 {
			return d[m]
		}
		return (d[m-1] + d[m]) / 2
	}
	p95 := func(d []time.Duration) time.Duration {
		idx := (len(d)*95 + 99) / 100 - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(d) {
			idx = len(d) - 1
		}
		return d[idx]
	}
	fmtMs := func(d time.Duration) string {
		return fmt.Sprintf("%.2f ms", float64(d)/float64(time.Millisecond))
	}

	natMed := median(nativeDurs)
	apeMed := median(apeDurs)
	overhead := apeMed - natMed

	info, _ := os.Stat(absFile)
	apeSize := int64(0)
	if info != nil {
		apeSize = info.Size()
	}

	fmt.Printf("Target: %s  (%d runs, %d warmup, compression=%s)\n", host, runs, warmup, manifest.Compression)
	fmt.Printf("  %-8s  median %-10s  min %-10s  p95 %-10s  size %s\n",
		"native", fmtMs(natMed), fmtMs(nativeDurs[0]), fmtMs(p95(nativeDurs)), humanBytes(int64(len(nativeBytes))))
	fmt.Printf("  %-8s  median %-10s  min %-10s  p95 %-10s  size %s\n",
		"ape", fmtMs(apeMed), fmtMs(apeDurs[0]), fmtMs(p95(apeDurs)), humanBytes(apeSize))
	fmt.Printf("Overhead:  %+.2f ms median\n", float64(overhead)/float64(time.Millisecond))
	return nil
}

func runVerify(args []string) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		printUsage(os.Stdout)
		return nil
	}
	if len(args) != 1 {
		return errors.New("verify requires one file path")
	}
	manifest, err := ape.Verify(args[0])
	if err != nil {
		return err
	}
	fmt.Printf("OK: %s (%s, %d verified targets)\n", args[0], manifest.Format, len(manifest.Entries))
	return nil
}

func runExtract(args []string) error {
	var file, targetStr, outPath string
	for i := 0; i < len(args); i++ {
		if args[i] == "-h" || args[i] == "--help" {
			printUsage(os.Stdout)
			return nil
		}
		if args[i] == "-o" || args[i] == "--output" {
			if i+1 >= len(args) {
				return errors.New("-o requires an output path")
			}
			i++
			outPath = args[i]
			continue
		}
		if strings.HasPrefix(args[i], "-o=") {
			outPath = strings.TrimPrefix(args[i], "-o=")
			continue
		}
		if strings.HasPrefix(args[i], "--output=") {
			outPath = strings.TrimPrefix(args[i], "--output=")
			continue
		}
		if file == "" {
			file = args[i]
		} else if targetStr == "" {
			targetStr = args[i]
		} else {
			return fmt.Errorf("unexpected argument %q", args[i])
		}
	}
	if file == "" || targetStr == "" {
		return errors.New("usage: go-ape extract <file> <os/arch> [-o output]")
	}
	t, err := ape.ParseTarget(targetStr)
	if err != nil {
		return err
	}
	data, err := ape.Extract(file, t)
	if err != nil {
		return err
	}
	if outPath == "" {
		base := strings.TrimSuffix(filepath.Base(file), ".com")
		outPath = fmt.Sprintf("%s-%s-%s", base, t.OS, t.Arch)
		if t.OS == "windows" {
			outPath += ".exe"
		}
	}
	if err := os.WriteFile(outPath, data, 0o755); err != nil {
		return err
	}
	fmt.Printf("Extracted %s -> %s (%s)\n", t, outPath, humanBytes(int64(len(data))))
	return nil
}

func runInstallLoader(args []string) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		printUsage(os.Stdout)
		return nil
	}
	cacheDir := ""
	if len(args) > 1 {
		return errors.New("usage: go-ape install-loader [cache-dir]")
	}
	if len(args) == 1 {
		cacheDir = args[0]
	}
	path, err := ape.InstallHostLoader(cacheDir)
	if err != nil {
		return err
	}
	fmt.Printf("Installed go-ape fast-loader: %s\n", path)
	return nil
}

func runInstallBinfmt(args []string) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		printUsage(os.Stdout)
		return nil
	}
	loaderPath := ""
	if len(args) > 1 {
		return errors.New("usage: go-ape install-binfmt [loader-path]")
	}
	if len(args) == 1 {
		loaderPath = args[0]
	}
	path, err := ape.InstallBinfmt(loaderPath)
	if err != nil {
		return err
	}
	fmt.Printf("Registered go-ape binfmt_misc loader: %s\n", path)
	return nil
}

func runUninstallBinfmt(args []string) error {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		printUsage(os.Stdout)
		return nil
	}
	if len(args) != 0 {
		return errors.New("usage: go-ape uninstall-binfmt")
	}
	if err := ape.UninstallBinfmt(); err != nil {
		return err
	}
	fmt.Println("Unregistered go-ape binfmt_misc loader")
	return nil
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
