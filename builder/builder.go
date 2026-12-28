// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package builder

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/JairusSW/go-ape/ape"
)

// Options controls multi-target Go/TinyGo compilation and APE packing.
type Options struct {
	// Dir is the working directory for compilation (defaults to current working directory).
	Dir string
	// Packages are the Go package patterns to build (defaults to ["."]).
	Packages []string
	// Output is the path to the generated APE executable (e.g. "myapp.com").
	Output string
	// Targets are the OS/Arch targets to compile and bundle (defaults to DefaultTargets()).
	Targets []ape.Target
	// TinyGo uses the TinyGo compiler instead of the standard Go toolchain.
	TinyGo bool
	// CGO enables CGO_ENABLED=1 builds; cross-OS Linux/Windows targets automatically use `zig cc`.
	CGO bool
	// GoTool overrides the "go" executable path.
	GoTool string
	// TinyGoTool overrides the "tinygo" executable path.
	TinyGoTool string
	// Env specifies additional environment overrides ("KEY=VALUE") for every build.
	Env []string
	// GoFlags are extra flags forwarded directly to `go build` or `tinygo build`.
	GoFlags []string
	// TrimPath enables -trimpath for standard Go builds (default true unless DisableTrimPath).
	DisableTrimPath bool
	// KeepSymbols disables automatic -ldflags="-s -w" (Go) / -no-debug (TinyGo) stripping.
	KeepSymbols bool
	// Reproducible enforces byte-for-byte reproducible builds (-trimpath and -ldflags=-buildid=
	// even when KeepSymbols or DisableTrimPath is set, plus deterministic APE ZIP timestamps).
	Reproducible bool
	// Verbose streams compiler output to Stderr.
	Verbose bool
	// Stderr receives verbose output (defaults to os.Stderr).
	Stderr io.Writer
	// Concurrency bounds parallel target compilations (defaults to min(len(targets), NumCPU)).
	Concurrency int
	// PackOptions configures APE container packing (compression, control flags, extra assets).
	PackOptions ape.Options
	// TargetFlags optionally returns additional compiler flags for a specific target.
	TargetFlags func(ape.Target) ([]string, error)
	// TargetEnv optionally returns additional environment overrides for a specific target.
	TargetEnv func(ape.Target) ([]string, error)
	// TargetDir optionally overrides the build working directory for a specific target.
	TargetDir func(ape.Target) (string, error)
	// TargetPackages optionally overrides the package list for a specific target.
	TargetPackages func(ape.Target) ([]string, error)
}

// Result describes a completed APE build.
type Result struct {
	Output   string
	Manifest *ape.Manifest
	Size     int64
}

// Build compiles all requested targets in parallel and packs them into an APE executable.
func Build(ctx context.Context, opts Options) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	targets := opts.Targets
	biosOnly := len(targets) == 0 && (opts.PackOptions.BIOS || len(opts.PackOptions.BIOSCode) > 0)
	if len(targets) == 0 && !biosOnly {
		targets = DefaultTargets()
	}
	seenTargets := make(map[ape.Target]bool, len(targets))
	for _, t := range targets {
		if err := ValidateTarget(t); err != nil {
			return nil, err
		}
		if seenTargets[t] {
			return nil, fmt.Errorf("go-ape: duplicate target %s", t)
		}
		seenTargets[t] = true
	}

	packages := opts.Packages
	if len(packages) == 0 {
		packages = []string{"."}
	}

	output := opts.Output
	if output == "" {
		output = defaultOutputName(opts.Dir, packages)
	}

	if biosOnly {
		manifest, err := ape.PackToFile(output, nil, opts.PackOptions)
		if err != nil {
			return nil, err
		}
		st, err := os.Stat(output)
		if err != nil {
			return nil, err
		}
		return &Result{Output: output, Manifest: manifest, Size: st.Size()}, nil
	}

	toolName := "go"
	if opts.TinyGo {
		toolName = opts.TinyGoTool
		if toolName == "" {
			toolName = "tinygo"
		}
	} else if opts.GoTool != "" {
		toolName = opts.GoTool
	}
	toolPath, err := exec.LookPath(toolName)
	if err != nil {
		return nil, fmt.Errorf("go-ape: %s toolchain not found on PATH: %w", toolName, err)
	}

	tmpDir, err := os.MkdirTemp("", "go-ape-build-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = runtime.NumCPU()
		if concurrency < 1 {
			concurrency = 1
		}
	}

	buildCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	binPaths := make([]string, len(targets))
	errs := make([]error, len(targets))
	sem := make(chan struct{}, concurrency)
	dryRun := !opts.TinyGo && enabledFlag(opts.GoFlags, "-n")
	var wg sync.WaitGroup
	var stderrMu sync.Mutex

	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	for i, target := range targets {
		wg.Add(1)
		go func(idx int, t ape.Target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-buildCtx.Done():
				errs[idx] = buildCtx.Err()
				return
			}

			outName := fmt.Sprintf("%s-%s", t.OS, t.Arch)
			if t.OS == "windows" {
				outName += ".exe"
			}
			binPath := filepath.Join(tmpDir, outName)

			if err := compileTarget(buildCtx, toolPath, binPath, t, packages, opts, stderr, &stderrMu); err != nil {
				errs[idx] = fmt.Errorf("build %s: %w", t, err)
				cancel()
				return
			}
			if dryRun {
				return
			}
			if opts.TinyGo && !opts.KeepSymbols {
				stripTinyGoBinary(buildCtx, binPath, t)
			}
			binPaths[idx] = binPath
		}(i, target)
	}
	wg.Wait()

	var firstErr error
	for _, err := range errs {
		if err == nil {
			continue
		}
		if firstErr == nil || (errors.Is(firstErr, context.Canceled) && !errors.Is(err, context.Canceled)) {
			firstErr = err
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}

	if dryRun {
		return &Result{Output: output}, nil
	}

	// Read compiled binaries after all `go build` subprocesses have exited so their
	// linker peak RSS never overlaps with payload buffers in go-ape.
	payloads := make([]ape.Payload, len(targets))
	for i, t := range targets {
		data, err := os.ReadFile(binPaths[i])
		if err != nil {
			return nil, fmt.Errorf("read %s binary: %w", t, err)
		}
		if err := ape.ValidateExecutable(t, data); err != nil {
			return nil, fmt.Errorf("build %s: %w", t, err)
		}
		payloads[i] = ape.Payload{
			OS:   t.OS,
			Arch: t.Arch,
			Data: data,
		}
	}
	manifest, err := ape.PackToFile(output, payloads, opts.PackOptions)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(output)
	if err != nil {
		return nil, err
	}
	return &Result{
		Output:   output,
		Manifest: manifest,
		Size:     info.Size(),
	}, nil
}

func compileTarget(ctx context.Context, toolPath, binPath string, t ape.Target, defaultPkgs []string, opts Options, stderr io.Writer, stderrMu *sync.Mutex) error {
	dir := opts.Dir
	if opts.TargetDir != nil {
		d, err := opts.TargetDir(t)
		if err != nil {
			return err
		}
		if d != "" {
			dir = d
		}
	}
	pkgs := defaultPkgs
	if opts.TargetPackages != nil {
		p, err := opts.TargetPackages(t)
		if err != nil {
			return err
		}
		if len(p) != 0 {
			pkgs = p
		}
	}

	var targetFlags []string
	if opts.TargetFlags != nil {
		var err error
		targetFlags, err = opts.TargetFlags(t)
		if err != nil {
			return err
		}
	}

	args := []string{"build"}
	if opts.TinyGo {
		if !opts.KeepSymbols && !hasFlag(opts.GoFlags, "-no-debug") && !hasFlag(targetFlags, "-no-debug") {
			args = append(args, "-no-debug")
		}
		args = append(args, opts.GoFlags...)
		args = append(args, targetFlags...)
		args = append(args, "-o", binPath)
		args = append(args, pkgs...)
	} else {
		goMinor := detectGoMinor(ctx, toolPath)
		if goMinor >= 18 && !hasFlag(opts.GoFlags, "-buildvcs") && !hasFlag(targetFlags, "-buildvcs") {
			args = append(args, "-buildvcs=false")
		}
		if goMinor >= 13 && (!opts.DisableTrimPath || opts.Reproducible) && !hasFlag(opts.GoFlags, "-trimpath") && !hasFlag(targetFlags, "-trimpath") {
			args = append(args, "-trimpath")
		}
		if goMinor >= 16 && !hasFlag(opts.GoFlags, "-overlay") && !hasFlag(targetFlags, "-overlay") {
			if ov := prepareExecutableOverlay(ctx, toolPath, t.OS); ov != "" {
				args = append(args, "-overlay="+ov)
			}
		}
		allFlags := append(append([]string(nil), opts.GoFlags...), targetFlags...)
		// The Go command accepts -C only before its other build flags.
		for i, f := range allFlags {
			count := 1
			if f == "-C" && i+1 < len(allFlags) {
				count = 2
			} else if !strings.HasPrefix(f, "-C=") {
				continue
			}
			args = append(append([]string{"build"}, allFlags[i:i+count]...), args[1:]...)
			allFlags = append(allFlags[:i], allFlags[i+count:]...)
			break
		}
		if !opts.KeepSymbols {
			allFlags = injectStripLDFlags(allFlags)
		} else if opts.Reproducible {
			allFlags = injectBuildIDLDFlags(allFlags)
		}
		args = append(args, allFlags...)
		args = append(args, "-o", binPath)
		args = append(args, pkgs...)
	}

	envOverrides := []string{
		"GOOS=" + t.OS,
		"GOARCH=" + t.Arch,
	}
	if opts.CGO && !opts.TinyGo {
		envOverrides = append(envOverrides, "CGO_ENABLED=1")
		if t.OS != runtime.GOOS || t.Arch != runtime.GOARCH {
			zigTriple, ok := zigTargetTriple(t)
			if !ok {
				return fmt.Errorf("auto-CGO cross-build for %s is not supported via zig cc (build natively on %s and combine with `go-ape pack`)", t, t.OS)
			}
			zigPath, zerr := exec.LookPath("zig")
			if zerr != nil {
				return fmt.Errorf("auto-CGO cross-build for %s requires `zig` on PATH (install Zig or build natively and combine with `go-ape pack`)", t)
			}
			envOverrides = append(envOverrides,
				"CC="+zigPath+" cc -target "+zigTriple,
				"CXX="+zigPath+" c++ -target "+zigTriple,
			)
		}
	} else if !opts.TinyGo && !enabledFlag(append(append([]string(nil), opts.GoFlags...), targetFlags...), "-race") {
		envOverrides = append(envOverrides, "CGO_ENABLED=0")
	}
	envOverrides = append(envOverrides, opts.Env...)
	if opts.TargetEnv != nil {
		extraEnv, err := opts.TargetEnv(t)
		if err != nil {
			return err
		}
		envOverrides = append(envOverrides, extraEnv...)
	}

	cmd := exec.CommandContext(ctx, toolPath, args...)
	cmd.Dir = dir
	cmd.Env = mergeEnv(os.Environ(), envOverrides)

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	if (opts.Verbose || !opts.TinyGo && enabledFlag(opts.GoFlags, "-n")) && out.Len() > 0 {
		stderrMu.Lock()
		_, _ = fmt.Fprintf(stderr, "[go-ape %s]\n%s\n", t, strings.TrimSpace(out.String()))
		stderrMu.Unlock()
	}
	if err != nil {
		msg := strings.TrimSpace(out.String())
		if msg != "" {
			return fmt.Errorf("%w\n%s", err, msg)
		}
		return err
	}
	return nil
}

func injectBuildIDLDFlags(flags []string) []string {
	out := make([]string, 0, len(flags)+2)
	found := false
	for i := 0; i < len(flags); i++ {
		f := flags[i]
		if f == "-ldflags" && i+1 < len(flags) {
			found = true
			out = append(out, "-ldflags", appendBuildIDFlag(flags[i+1]))
			i++
			continue
		}
		if strings.HasPrefix(f, "-ldflags=") {
			found = true
			out = append(out, "-ldflags="+appendBuildIDFlag(strings.TrimPrefix(f, "-ldflags=")))
			continue
		}
		out = append(out, f)
	}
	if !found {
		out = append(out, "-ldflags=-buildid=")
	}
	return out
}

func appendBuildIDFlag(existing string) string {
	for _, f := range strings.Fields(existing) {
		if f == "-buildid" || strings.HasPrefix(f, "-buildid=") {
			return existing
		}
	}
	return strings.TrimSpace(existing + " -buildid=")
}

func injectStripLDFlags(flags []string) []string {
	out := make([]string, 0, len(flags)+2)
	found := false
	for i := 0; i < len(flags); i++ {
		f := flags[i]
		if f == "-ldflags" && i+1 < len(flags) {
			found = true
			out = append(out, "-ldflags", appendStripFlags(flags[i+1]))
			i++
			continue
		}
		if strings.HasPrefix(f, "-ldflags=") {
			found = true
			out = append(out, "-ldflags="+appendStripFlags(strings.TrimPrefix(f, "-ldflags=")))
			continue
		}
		out = append(out, f)
	}
	if !found {
		out = append(out, "-ldflags=-s -w -buildid=")
	}
	return out
}

func appendStripFlags(existing string) string {
	fields := strings.Fields(existing)
	hasS, hasW, hasBuildID := false, false, false
	for _, f := range fields {
		if f == "-s" {
			hasS = true
		}
		if f == "-w" {
			hasW = true
		}
		if f == "-buildid" || strings.HasPrefix(f, "-buildid=") {
			hasBuildID = true
		}
	}
	if !hasS {
		existing = strings.TrimSpace(existing + " -s")
	}
	if !hasW {
		existing = strings.TrimSpace(existing + " -w")
	}
	if !hasBuildID {
		existing = strings.TrimSpace(existing + " -buildid=")
	}
	return existing
}

func enabledFlag(flags []string, flag string) bool {
	for i := len(flags) - 1; i >= 0; i-- {
		if flags[i] == flag {
			return true
		}
		if strings.HasPrefix(flags[i], flag+"=") {
			value := strings.TrimPrefix(flags[i], flag+"=")
			enabled, err := strconv.ParseBool(value)
			return err == nil && enabled
		}
	}
	return false
}

func hasFlag(flags []string, prefix string) bool {
	for _, f := range flags {
		if f == prefix || strings.HasPrefix(f, prefix+"=") {
			return true
		}
	}
	return false
}

func isInvalidOutputBase(base string) bool {
	return base == "" || base == "." || base == ".." || base == "/" || base == string(filepath.Separator) || strings.HasSuffix(base, ":")
}

func defaultOutputName(dir string, pkgs []string) string {
	name := ""
	if len(pkgs) == 1 && pkgs[0] != "" && pkgs[0] != "." && pkgs[0] != "./..." {
		cleaned := strings.TrimSuffix(pkgs[0], ".go")
		base := filepath.Base(cleaned)
		if isInvalidOutputBase(base) {
			if abs, err := filepath.Abs(cleaned); err == nil {
				base = filepath.Base(abs)
			}
		}
		if !isInvalidOutputBase(base) {
			name = base
		}
	}
	if name == "" {
		wd := dir
		if wd == "" {
			wd, _ = os.Getwd()
		} else if abs, err := filepath.Abs(wd); err == nil {
			wd = abs
		}
		if wd != "" {
			name = filepath.Base(wd)
		}
	}
	if isInvalidOutputBase(name) {
		name = "app"
	}
	return name + ".com"
}

func mergeEnv(base []string, overrides []string) []string {
	norm := func(k string) string {
		if runtime.GOOS == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}
	drop := make(map[string]struct{}, len(overrides))
	for _, kv := range overrides {
		if k, _, ok := strings.Cut(kv, "="); ok {
			drop[norm(k)] = struct{}{}
		}
	}
	env := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, skip := drop[norm(k)]; skip {
				continue
			}
		}
		env = append(env, kv)
	}
	return append(env, overrides...)
}

var goMinorCache sync.Map // toolPath -> int

// detectGoMinor returns the Go 1.X minor version of toolPath (or 99 if unknown/Go 2+).
func detectGoMinor(ctx context.Context, toolPath string) int {
	if v, ok := goMinorCache.Load(toolPath); ok {
		return v.(int)
	}
	minor := 99
	out, err := exec.CommandContext(ctx, toolPath, "version").Output()
	if err == nil {
		if m, ok := parseGoMinorVersion(string(out)); ok {
			minor = m
		}
	}
	goMinorCache.Store(toolPath, minor)
	return minor
}

func parseGoMinorVersion(s string) (int, bool) {
	for _, field := range strings.Fields(s) {
		if !strings.HasPrefix(field, "go") {
			continue
		}
		ver := strings.TrimPrefix(field, "go")
		dot := strings.IndexByte(ver, '.')
		if dot <= 0 {
			continue
		}
		maj, err := strconv.Atoi(ver[:dot])
		if err != nil {
			continue
		}
		if maj >= 2 {
			return 99, true
		}
		if maj != 1 {
			continue
		}
		rest := ver[dot+1:]
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end == 0 {
			continue
		}
		min, err := strconv.Atoi(rest[:end])
		if err != nil {
			continue
		}
		return min, true
	}
	return 0, false
}

// CheckToolchain verifies that go (and tinygo if requested) is available on PATH.
func CheckToolchain(tinygo bool) error {
	if _, err := exec.LookPath("go"); err != nil {
		return errors.New("go toolchain not found on PATH")
	}
	if tinygo {
		if _, err := exec.LookPath("tinygo"); err != nil {
			return errors.New("tinygo toolchain not found on PATH")
		}
	}
	return nil
}

// stripTinyGoBinary strips residual symbol tables from TinyGo binaries when a
// compatible strip tool is available on the build host. Failure is non-fatal.
func stripTinyGoBinary(ctx context.Context, path string, t ape.Target) {
	switch t.OS {
	case "darwin":
		if runtime.GOOS == "darwin" {
			strip, sErr := exec.LookPath("strip")
			codesign, cErr := exec.LookPath("codesign")
			if sErr == nil && cErr == nil {
				if exec.CommandContext(ctx, strip, "-x", path).Run() == nil {
					_ = exec.CommandContext(ctx, codesign, "-s", "-", "-f", path).Run()
				}
			}
		}
	case "linux", "freebsd", "openbsd", "netbsd":
		if strip := findLLVMStrip(); strip != "" {
			_ = exec.CommandContext(ctx, strip, "-s", path).Run()
			return
		}
		if runtime.GOOS == t.OS && runtime.GOARCH == t.Arch {
			if strip, err := exec.LookPath("strip"); err == nil {
				_ = exec.CommandContext(ctx, strip, "-s", path).Run()
			}
		}
	}
}

func findLLVMStrip() string {
	if p, err := exec.LookPath("llvm-strip"); err == nil {
		return p
	}
	for _, candidate := range []string{
		"/opt/homebrew/opt/llvm/bin/llvm-strip",
		"/usr/local/opt/llvm/bin/llvm-strip",
	} {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}

func zigTargetTriple(t ape.Target) (string, bool) {
	switch t.OS + "/" + t.Arch {
	case "linux/amd64":
		return "x86_64-linux-musl", true
	case "linux/arm64":
		return "aarch64-linux-musl", true
	case "linux/386":
		return "x86-linux-musl", true
	case "linux/arm":
		return "arm-linux-musleabihf", true
	case "linux/riscv64":
		return "riscv64-linux-musl", true
	case "windows/amd64":
		return "x86_64-windows-gnu", true
	case "windows/arm64":
		return "aarch64-windows-gnu", true
	default:
		return "", false
	}
}
