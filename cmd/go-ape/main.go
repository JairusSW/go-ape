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

var defaultVersion = "0.5.0"

func goapeVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return defaultVersion
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		ui := newUI(os.Stderr)
		fmt.Fprintf(os.Stderr, "%s %v\n", ui.bold(ui.red("error:")), err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage(os.Stdout)
		return nil
	}
	switch args[0] {
	case "build":
		return runBuild(args[1:])
	case "run":
		return runRun(args[1:])
	case "pack":
		return runPack(args[1:])
	case "inspect":
		return runInspect(args[1:])
	case "diff":
		return runDiff(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "keygen":
		return runKeygen(args[1:])
	case "sign":
		return runSign(args[1:])
	case "extract":
		return runExtract(args[1:])
	case "sbom":
		return runSBOM(args[1:])
	case "bench":
		return runBench(args[1:])
	case "doctor":
		return runDoctor(args[1:])
	case "completion":
		return runCompletion(args[1:])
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
	case "help":
		return runHelp(args[1:])
	case "-h", "--help":
		printUsage(os.Stdout)
		return nil
	default:
		if sugg, ok := suggestCommand(args[0]); ok {
			return fmt.Errorf("unknown subcommand %q (did you mean %q? Run 'go-ape help' for usage)", args[0], sugg)
		}
		printUsage(os.Stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w *os.File) {
	ui := newUI(w)
	fmt.Fprintf(w, "%s is a fast all-in-one Actually Portable Executable (APE) builder for Go. %s\n\n",
		ui.bold("go-ape"), ui.dim("("+goapeVersion()+")"))

	fmt.Fprintf(w, "%s %s %s %s %s\n\n",
		ui.bold("Usage:"),
		ui.bold("go-ape"),
		ui.boldCyan("<command>"),
		ui.dim("[...flags]"),
		ui.dim("[...args]"))

	fmt.Fprintf(w, "%s\n", ui.bold("Commands:"))
	cmd := func(name, example, desc string) {
		fmt.Fprintf(w, "  %s %s %s\n",
			ui.boldCyan(fmt.Sprintf("%-11s", name)),
			ui.dim(fmt.Sprintf("%-22s", example)),
			desc)
	}

	cmd("build", "./cmd/app", "Compile Go/TinyGo into a single .com binary")
	cmd("run", "./cmd/app", "Build and execute a fast host APE immediately")
	cmd("pack", "-o app.com ...", "Pack pre-built binaries from any compiler")
	fmt.Fprintln(w)
	cmd("inspect", "app.com --tree", "Show targets, sizes, delta tree & manifest")
	cmd("diff", "old.com new.com", "Compare target sizes and assets across builds")
	cmd("verify", "app.com", "Verify PE/ZIP integrity, SHA-256 & signature")
	cmd("extract", "app.com linux/arm64", "Extract one native platform binary")
	cmd("bench", "app.com", "Benchmark warm startup latency vs native")
	cmd("sbom", "app.com", "Generate CycloneDX or SPDX SBOM JSON")
	fmt.Fprintln(w)
	cmd("keygen", "-o release.key", "Generate an Ed25519 signing keypair")
	cmd("sign", "--key k app.com", "Sign an APE binary in-place (Ed25519)")
	fmt.Fprintln(w)
	cmd("doctor", "", "Check toolchains, Wine/binfmt_misc & cache")
	cmd("install", "", "Install go-ape into ~/.go-ape/bin & PATH")
	cmd("update", "", "Update go-ape to the latest release")
	cmd("uninstall", "", "Remove go-ape, PATH entry & loader cache")
	cmd("completion", "zsh", "Generate shell tab-completion script")
	cmd("version", "", "Show go-ape version and container format")
	cmd("help", "<command>", "Show flags for a command (or --json)")
	fmt.Fprintln(w)

	fmt.Fprintf(w, "%s  %s\n", ui.dim("Repository:"), ui.magenta("https://github.com/JairusSW/go-ape"))
	fmt.Fprintf(w, "%s     %s\n", ui.dim("Website:"), ui.magenta("https://go-ape.jairus.dev"))
}

func runBuild(args []string) error {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(290 << 20)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	var (
		output         string
		osSpec         string
		archSpec       string
		targetsSpec    string
		compressSpec   string
		fast           bool
		reproducible   bool
		lowMemory      bool
		jsonOut        bool
		biosFlag       bool
		biosCodePath   string
		biosMessage    string
		tinygo         bool
		cgo            bool
		keepSymbols    bool
		noControlFlags bool
		autoAssimilate bool
		noLoader       bool
		fastWindows    bool
		noWineEscape   bool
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
			printCommandHelp(os.Stdout, "pack")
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
		case arg == "--fast":
			fast = true
		case arg == "--low-memory" || arg == "-low-memory":
			lowMemory = true
		case arg == "--reproducible":
			reproducible = true
		case arg == "--json":
			jsonOut = true
		case arg == "--tinygo" || arg == "-tinygo":
			tinygo = true
		case arg == "--cgo":
			cgo = true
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
		case arg == "--no-wine-escape" || arg == "-no-wine-escape":
			noWineEscape = true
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
		case arg == "--asset-dir":
			if i+1 >= len(args) {
				return errors.New("--asset-dir requires [zip-prefix=]dir-path")
			}
			i++
			da, err := loadAssetDirArg(args[i])
			if err != nil {
				return err
			}
			assets = append(assets, da...)
		case strings.HasPrefix(arg, "--asset-dir="):
			da, err := loadAssetDirArg(strings.TrimPrefix(arg, "--asset-dir="))
			if err != nil {
				return err
			}
			assets = append(assets, da...)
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
			if sugg, ok := suggestBuildFlag(arg); ok {
				return fmt.Errorf("unknown go-ape flag %q (did you mean %q?)", arg, sugg)
			}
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
	compLevel := 3
	if fast {
		compLevel = 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if lowMemory {
		if os.Getenv("GOMEMLIMIT") == "" {
			debug.SetMemoryLimit(160 << 20)
		}
		if os.Getenv("GOGC") == "" {
			debug.SetGCPercent(25)
		}
		if jobs <= 0 {
			jobs = 1
		}
	}

	nTargets := len(sel.Targets)
	if sel.BIOS {
		nTargets++
	}
	spin := startSpinner(os.Stderr, fmt.Sprintf("building %d target(s)...", nTargets), !verbose && !jsonOut)
	buildStart := time.Now()
	res, err := builder.Build(ctx, builder.Options{
		Packages:     pkgs,
		Output:       output,
		Targets:      sel.Targets,
		TinyGo:       tinygo,
		CGO:          cgo,
		GoFlags:      goFlags,
		KeepSymbols:  keepSymbols,
		Reproducible: reproducible,
		Verbose:      verbose,
		Concurrency:  jobs,
		PackOptions: ape.Options{
			Compression:      comp,
			CompressionLevel: compLevel,
			LowMemory:        lowMemory,
			NoControlFlags:   noControlFlags,
			AutoAssimilate:   autoAssimilate,
			NoLoader:         noLoader,
			FastWindows:      fastWindows,
			NoWineEscape:     noWineEscape,
			BIOS:             sel.BIOS,
			BIOSCode:         biosCode,
			BIOSMessage:      biosMessage,
			ExtraAssets:      assets,
			Metadata:         metadata,
		},
	})
	spin.Stop()
	if err != nil {
		return err
	}
	if jsonOut {
		out := struct {
			Output      string              `json:"output"`
			Size        int64               `json:"size"`
			Format      string              `json:"format,omitempty"`
			CapeVersion int                 `json:"cape_version,omitempty"`
			Compression ape.Compression     `json:"compression,omitempty"`
			Entries     []ape.ManifestEntry `json:"entries,omitempty"`
		}{
			Output: res.Output,
			Size:   res.Size,
		}
		if res.Manifest != nil {
			out.Format = res.Manifest.Format
			out.CapeVersion = res.Manifest.CapeVersion
			out.Compression = res.Manifest.Compression
			out.Entries = res.Manifest.Entries
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return err
		}
	} else if res.Manifest != nil {
		var totalRaw int64
		for _, e := range res.Manifest.Entries {
			totalRaw += e.UncompressedSize
		}
		ui := newUI(os.Stderr)
		elapsed := time.Since(buildStart)
		durStr := fmt.Sprintf("%dms", elapsed.Milliseconds())
		if elapsed >= time.Second {
			durStr = fmt.Sprintf("%.2fs", elapsed.Seconds())
		}
		codec := string(res.Manifest.Compression)
		if res.Manifest.CapeVersion > 0 {
			codec += fmt.Sprintf(" v%d", res.Manifest.CapeVersion)
		}
		meta := fmt.Sprintf("%d targets · %s", len(res.Manifest.Entries), codec)
		if totalRaw > res.Size {
			savedPct := float64(totalRaw-res.Size) * 100 / float64(totalRaw)
			meta += fmt.Sprintf(" · %.1f%% saved", savedPct)
		}
		fmt.Fprintf(os.Stderr, "\n  %s  %s  %s\n\n%s bundle %d target(s)\n",
			ui.bold(res.Output), ui.boldGreen(humanBytes(res.Size)), ui.dim("("+meta+")"),
			ui.dim("["+durStr+"]"), len(res.Manifest.Entries))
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
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(290 << 20)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	var (
		output         string
		compressSpec   string
		fast           bool
		lowMemory      bool
		noControlFlags bool
		autoAssimilate bool
		noLoader       bool
		fastWindows    bool
		noWineEscape   bool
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
			printCommandHelp(os.Stdout, "pack")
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
		case arg == "--fast":
			fast = true
		case arg == "--low-memory" || arg == "-low-memory":
			lowMemory = true
		case arg == "--no-control-flags":
			noControlFlags = true
		case arg == "--auto-assimilate":
			autoAssimilate = true
		case arg == "--no-loader":
			noLoader = true
		case arg == "--fast-windows" || arg == "-fast-windows":
			fastWindows = true
		case arg == "--no-wine-escape" || arg == "-no-wine-escape":
			noWineEscape = true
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
		case arg == "--asset-dir":
			if i+1 >= len(args) {
				return errors.New("--asset-dir requires [zip-prefix=]dir-path")
			}
			i++
			da, err := loadAssetDirArg(args[i])
			if err != nil {
				return err
			}
			assets = append(assets, da...)
		case strings.HasPrefix(arg, "--asset-dir="):
			da, err := loadAssetDirArg(strings.TrimPrefix(arg, "--asset-dir="))
			if err != nil {
				return err
			}
			assets = append(assets, da...)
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
	compLevel := 3
	if fast {
		compLevel = 1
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
	if lowMemory {
		if os.Getenv("GOMEMLIMIT") == "" {
			debug.SetMemoryLimit(160 << 20)
		}
		if os.Getenv("GOGC") == "" {
			debug.SetGCPercent(25)
		}
	}
	manifest, err := ape.PackToFile(output, payloads, ape.Options{
		Compression:      comp,
		CompressionLevel: compLevel,
		LowMemory:        lowMemory,
		NoControlFlags:   noControlFlags,
		AutoAssimilate:   autoAssimilate,
		NoLoader:         noLoader,
		FastWindows:      fastWindows,
		NoWineEscape:     noWineEscape,
		BIOS:             biosFlag,
		BIOSCode:         biosCode,
		BIOSMessage:      biosMessage,
		ExtraAssets:      assets,
		Metadata:         metadata,
	})
	if err != nil {
		return err
	}
	info, err := os.Stat(output)
	if err != nil {
		return err
	}
	ui := newUI(os.Stdout)
	fmt.Printf("%s packed %s (%s, %d targets)\n", ui.green("✓"), ui.bold(output), humanBytes(info.Size()), len(manifest.Entries))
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
			printCommandHelp(os.Stdout, "inspect")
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
	ui := newUI(os.Stdout)
	kv := func(label, val string) {
		fmt.Printf("%s %s\n", ui.dim(fmt.Sprintf("%-14s", label)), val)
	}
	kv("File:", fmt.Sprintf("%s %s", ui.bold(path), ui.dim("("+humanBytes(totalSize)+")")))
	fmtStr := manifest.Format
	if manifest.CapeVersion > 0 {
		fmtStr += fmt.Sprintf(" (CAPE v%d)", manifest.CapeVersion)
	}
	kv("Format:", fmtStr)
	peVal := fmt.Sprintf("%v", manifest.HasWindowsPE)
	if manifest.HasWindowsPE {
		peVal += ui.dim(fmt.Sprintf(" (e_lfanew=%#x, size=%s)", manifest.PEOffset, humanBytes(manifest.PESize)))
	}
	kv("Windows PE:", peVal)
	if manifest.HasBIOS {
		kv("BIOS MBR:", ui.green("true")+ui.dim(" (sector 0, 0x55AA)"))
	}
	kv("Compression:", ui.cyan(string(manifest.Compression)))
	kv("Control Flags:", fmt.Sprintf("%v", manifest.ControlFlags))
	if manifest.AutoAssimilate {
		kv("Auto-Assimilate:", ui.cyan("true"))
	}
	if len(manifest.Metadata) > 0 {
		fmt.Println(ui.bold(ui.cyan("Metadata:")))
		keys := make([]string, 0, len(manifest.Metadata))
		for k := range manifest.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  %s=%s\n", ui.bold(k), manifest.Metadata[k])
		}
	}
	fmt.Println(ui.bold(ui.cyan("Targets:")))
	for _, e := range manifest.Entries {
		delta := ""
		if e.DictSize > 0 {
			if e.DictCompressed {
				delta = ui.dim(fmt.Sprintf(" [delta:%s]", e.Compression))
			} else {
				delta = ui.dim(" [delta:pe]")
			}
		}
		shortSHA := e.SHA256
		if len(shortSHA) > 16 {
			shortSHA = shortSHA[:16]
		}
		fmt.Printf("  %s %s  %s  %s  %s  %s  %s%s\n",
			ui.bold(fmt.Sprintf("%-15s", e.OS+"/"+e.Arch)),
			ui.dim(fmt.Sprintf("%-4s", e.Role)),
			ui.cyan(fmt.Sprintf("comp=%-4s", e.Compression)),
			ui.dim(fmt.Sprintf("offset=%-10d", e.Offset)),
			fmt.Sprintf("stored=%-10s", humanBytes(e.CompressedSize)),
			ui.dim(fmt.Sprintf("raw=%-10s", humanBytes(e.UncompressedSize))),
			ui.dim("sha256="+shortSHA), delta)
	}
	return nil
}

func printInspectTree(path string, totalSize int64, manifest *ape.Manifest) {
	ui := newUI(os.Stdout)
	fmt.Printf("%s %s %s\n", ui.dim("File:       "), ui.bold(path), ui.dim("("+humanBytes(totalSize)+")"))
	compLabel := string(manifest.Compression)
	if manifest.CapeVersion > 0 {
		compLabel += fmt.Sprintf(" v%d", manifest.CapeVersion)
	}
	fmt.Printf("%s %s  %s\n", ui.dim("Format:     "), manifest.Format, ui.cyan("compression="+compLabel))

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
		pctStr := fmt.Sprintf("(%.1f%%)", ratio)
		fmt.Printf("%s%s%s%s  %s %s %s %s %s%s\n",
			ui.dim(prefix), ui.dim(conn),
			ui.bold(fmt.Sprintf("%-15s", e.OS+"/"+e.Arch)),
			ui.dim(fmt.Sprintf("%-7s", tag)),
			ui.dim("raw"), fmt.Sprintf("%-10s", humanBytes(e.UncompressedSize)),
			ui.dim("→ stored"), ui.bold(fmt.Sprintf("%-10s", humanBytes(e.CompressedSize))),
			ui.green(fmt.Sprintf("%8s", pctStr)), ui.dim(detail))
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
			fmt.Printf("\n%s %s %s %s %s\n",
				ui.dim("Total raw:"), humanBytes(totalRaw), ui.dim("→ APE:"), ui.bold(humanBytes(totalSize)),
				ui.green(fmt.Sprintf("(%.1f%%, saved %s across %d targets)", pct, humanBytes(saved), n)))
		} else {
			fmt.Printf("\n%s %s %s %s (%.1f%% across %d targets)\n",
				ui.dim("Total raw:"), humanBytes(totalRaw), ui.dim("→ APE:"), ui.bold(humanBytes(totalSize)), pct, n)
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
			printCommandHelp(os.Stdout, "bench")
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
		idx := (len(d)*95+99)/100 - 1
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

	ui := newUI(os.Stdout)
	fmt.Printf("%s %s  %s\n", ui.dim("Target:"), ui.bold(host.String()), ui.dim(fmt.Sprintf("(%d runs, %d warmup, compression=%s)", runs, warmup, manifest.Compression)))
	fmt.Printf("  %s  median %s  min %s  p95 %s  size %s\n",
		ui.dim(fmt.Sprintf("%-8s", "native")),
		ui.bold(fmt.Sprintf("%-10s", fmtMs(natMed))),
		ui.dim(fmt.Sprintf("%-10s", fmtMs(nativeDurs[0]))),
		ui.dim(fmt.Sprintf("%-10s", fmtMs(p95(nativeDurs)))),
		humanBytes(int64(len(nativeBytes))))
	fmt.Printf("  %s  median %s  min %s  p95 %s  size %s\n",
		ui.cyan(fmt.Sprintf("%-8s", "ape")),
		ui.bold(ui.cyan(fmt.Sprintf("%-10s", fmtMs(apeMed)))),
		ui.dim(fmt.Sprintf("%-10s", fmtMs(apeDurs[0]))),
		ui.dim(fmt.Sprintf("%-10s", fmtMs(p95(apeDurs)))),
		ui.bold(humanBytes(apeSize)))
	fmt.Printf("%s  %s\n", ui.dim("Overhead:"), ui.green(fmt.Sprintf("%+.2f ms median", float64(overhead)/float64(time.Millisecond))))
	return nil
}

func runVerify(args []string) error {
	var pubSpec, filePath string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-h" || args[i] == "--help":
			printCommandHelp(os.Stdout, "verify")
			return nil
		case args[i] == "--pubkey" || args[i] == "-k":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires a public key file or hex string", args[i])
			}
			i++
			pubSpec = args[i]
		case strings.HasPrefix(args[i], "--pubkey="):
			pubSpec = strings.TrimPrefix(args[i], "--pubkey=")
		case strings.HasPrefix(args[i], "-"):
			return fmt.Errorf("unknown flag %q", args[i])
		default:
			if filePath != "" {
				return fmt.Errorf("unexpected argument %q", args[i])
			}
			filePath = args[i]
		}
	}
	if filePath == "" {
		return errors.New("usage: go-ape verify [--pubkey <file|hex>] <file>")
	}
	ui := newUI(os.Stdout)
	if pubSpec != "" {
		pub, err := loadPublicKeyArg(pubSpec)
		if err != nil {
			return err
		}
		manifest, err := ape.VerifySignature(filePath, pub)
		if err != nil {
			return err
		}
		fmt.Printf("%s %s (%s, %d verified targets, ed25519 signature valid)\n", ui.green("✓"), ui.bold(filePath), manifest.Format, len(manifest.Entries))
		return nil
	}
	manifest, err := ape.Verify(filePath)
	if err != nil {
		return err
	}
	fmt.Printf("%s %s (%s, %d verified targets)\n", ui.green("✓"), ui.bold(filePath), manifest.Format, len(manifest.Entries))
	return nil
}

func runExtract(args []string) error {
	var file, targetStr, outPath string
	for i := 0; i < len(args); i++ {
		if args[i] == "-h" || args[i] == "--help" {
			printCommandHelp(os.Stdout, "extract")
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
		printCommandHelp(os.Stdout, "install-loader")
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
		printCommandHelp(os.Stdout, "install-binfmt")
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
		printCommandHelp(os.Stdout, "uninstall-binfmt")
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
