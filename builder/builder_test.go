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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/JairusSW/go-ape/ape"
)

func TestBuildAndExecuteFullMatrix(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}

	dir := t.TempDir()
	src := `package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

func main() {
	var wg sync.WaitGroup
	ch := make(chan string, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ch <- runtime.GOOS + "/" + runtime.GOARCH
	}()
	wg.Wait()
	plat := <-ch
	if len(os.Args) > 1 && os.Args[1] == "fail" {
		fmt.Fprintf(os.Stderr, "err-code-42\n")
		os.Exit(42)
	}
	fmt.Printf("plat=%s base=%s args=%v\n", plat, filepath.Base(os.Args[0]), os.Args[1:])
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/goapetest\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(dir, "hello.com")
	res, err := Build(context.Background(), Options{
		Dir:    dir,
		Output: outPath,
		Env:    []string{"GOWORK=off"},
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(res.Manifest.Entries) != 6 {
		t.Fatalf("expected 6 targets, got %d", len(res.Manifest.Entries))
	}
	if _, err := ape.Verify(outPath); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	cacheDir := filepath.Join(t.TempDir(), "cache")
	env := append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir)

	if runtime.GOOS != "windows" {
		// 1. Cold run & warm run across available POSIX shells.
		for _, shell := range []string{"/bin/sh", "/bin/bash", "/bin/zsh"} {
			if _, err := os.Stat(shell); err != nil {
				continue
			}
			for _, pass := range []string{"cold", "warm"} {
				cmd := exec.Command(shell, outPath, "alpha", "beta")
				cmd.Env = env
				var stdout, stderr bytes.Buffer
				cmd.Stdout = &stdout
				cmd.Stderr = &stderr
				if err := cmd.Run(); err != nil {
					t.Fatalf("%s (%s) failed: %v\nstderr=%s", shell, pass, err, stderr.String())
				}
				if stderr.Len() != 0 {
					t.Fatalf("%s (%s) emitted stderr: %q", shell, pass, stderr.String())
				}
				wantPlat := "plat=" + runtime.GOOS + "/" + runtime.GOARCH
				if !strings.Contains(stdout.String(), wantPlat) ||
					!strings.Contains(stdout.String(), "base=hello.com") ||
					!strings.Contains(stdout.String(), "args=[alpha beta]") {
					t.Fatalf("%s (%s) unexpected stdout: %q", shell, pass, stdout.String())
				}
			}
		}

		// 2. Non-zero exit code propagation.
		failCmd := exec.Command("/bin/sh", outPath, "fail")
		failCmd.Env = env
		var failStderr bytes.Buffer
		failCmd.Stderr = &failStderr
		err := failCmd.Run()
		var exitErr *exec.ExitError
		if err == nil || !strings.Contains(failStderr.String(), "err-code-42") {
			t.Fatalf("expected exit 42 with stderr, got err=%v stderr=%q", err, failStderr.String())
		}
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 42 {
			t.Fatalf("exit code = %v, want 42 (%T)", err, exitErr)
		}

		// 3. --assimilate converts a copy in-place to a native executable runnable via direct execve().
		copyPath := filepath.Join(t.TempDir(), "assimilated.com")
		raw, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(copyPath, raw, 0o755); err != nil {
			t.Fatal(err)
		}
		assimCmd := exec.Command("/bin/sh", copyPath, "--assimilate")
		if out, err := assimCmd.CombinedOutput(); err != nil {
			t.Fatalf("--assimilate failed: %v\n%s", err, out)
		}
		directCmd := exec.Command(copyPath, "direct")
		out, err := directCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("direct exec after --assimilate failed: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "args=[direct]") {
			t.Fatalf("unexpected direct output: %q", out)
		}
	}

	// 4. Test macOS Rosetta 2 (darwin/amd64) on Apple Silicon if available.
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		if err := exec.Command("arch", "-x86_64", "true").Run(); err == nil {
			cmd := exec.Command("arch", "-x86_64", "/bin/sh", outPath, "rosetta")
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("Rosetta darwin/amd64 run failed: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), "plat=darwin/amd64") || !strings.Contains(string(out), "args=[rosetta]") {
				t.Fatalf("unexpected Rosetta output: %q", out)
			}
		}
	}

	// 5. Test Windows PE execution directly under Wine if available!
	if _, err := exec.LookPath("wine"); err == nil {
		cmd := exec.Command("wine", outPath, "from-wine")
		cmd.Env = append(os.Environ(), "GOAPE_NO_WINE_ESCAPE=1", "WINEDEBUG=-all", "MVK_CONFIG_LOG_LEVEL=0")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("Wine windows/amd64 run failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
		}
		if !strings.Contains(stdout.String(), "plat=windows/amd64") || !strings.Contains(stdout.String(), "args=[from-wine]") {
			t.Fatalf("unexpected Wine output: %q", stdout.String())
		}
	}
}

func TestResolveTargetsOSAndArchSelectors(t *testing.T) {
	sel, err := ResolveTargets("windows,darwin,linux,freebsd,netbsd,openbsd,bios", "amd64,arm64", "")
	if err != nil {
		t.Fatalf("ResolveTargets all 7 OSes: %v", err)
	}
	if !sel.BIOS {
		t.Fatal("expected BIOS=true")
	}
	// 6 OSes * 2 arches (amd64 + arm64) = 12 targets
	if len(sel.Targets) != 12 {
		t.Fatalf("targets = %d (%v), want 12", len(sel.Targets), sel.Targets)
	}

	selAll, err := ResolveTargets("all", "amd64", "")
	if err != nil {
		t.Fatalf("ResolveTargets all amd64: %v", err)
	}
	if !selAll.BIOS || len(selAll.Targets) != 6 {
		t.Fatalf("all/amd64 = %+v, want BIOS + 6 targets", selAll)
	}

	selMinimal, err := ResolveTargets("linux,darwin", "arm64", "")
	if err != nil {
		t.Fatalf("ResolveTargets linux,darwin arm64: %v", err)
	}
	if selMinimal.BIOS || len(selMinimal.Targets) != 2 {
		t.Fatalf("linux,darwin/arm64 = %+v", selMinimal)
	}

	if _, err := ResolveTargets("linux", "amd64", "linux/amd64"); err == nil {
		t.Fatal("expected error combining --targets with --os/--arch")
	}
	if _, err := ResolveTargets("plan9", "amd64", ""); err == nil {
		t.Fatal("expected error for unsupported OS")
	}

	// Extended architectures and aliases.
	selExt, err := ResolveTargets("linux", "arm,ppc64le,ppc64,s390x,loong64", "")
	if err != nil {
		t.Fatalf("ResolveTargets extended linux arches: %v", err)
	}
	if len(selExt.Targets) != 5 {
		t.Fatalf("extended linux targets = %d (%v), want 5", len(selExt.Targets), selExt.Targets)
	}
	selAliases, err := ResolveTargets("linux,freebsd", "armv7,powerpc64le,loongarch64", "")
	if err != nil {
		t.Fatalf("ResolveTargets arch aliases: %v", err)
	}
	// linux: arm, ppc64le, loong64 (3) + freebsd: arm (1) = 4
	if len(selAliases.Targets) != 4 {
		t.Fatalf("alias targets = %d (%v), want 4", len(selAliases.Targets), selAliases.Targets)
	}
}

func TestUncompressedFastLoaderColdAndWarm(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}
	dir := t.TempDir()
	src := `package main
import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)
func main() { fmt.Printf("fast=%s/%s base=%s args=%v\n", runtime.GOOS, runtime.GOARCH, filepath.Base(os.Args[0]), os.Args[1:]) }
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/fasttest\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "fast.com")
	if _, err := Build(context.Background(), Options{
		Dir:         dir,
		Output:      outPath,
		Env:         []string{"GOWORK=off"},
		PackOptions: ape.Options{Compression: ape.CompressionNone},
	}); err != nil {
		t.Fatalf("Build uncompressed APE: %v", err)
	}
	if _, err := ape.Verify(outPath); err != nil {
		t.Fatalf("Verify uncompressed APE: %v", err)
	}

	if runtime.GOOS != "windows" {
		// 1. Virgin empty cache dir (bootstraps .go-ape-ldr-1 and execs).
		cacheDir := filepath.Join(t.TempDir(), "fresh-cache")
		env := append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir)
		for _, pass := range []string{"virgin-cold", "warm"} {
			cmd := exec.Command("/bin/sh", outPath, "hello")
			cmd.Env = env
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("%s failed: %v\nstderr=%s", pass, err, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("%s stderr=%q", pass, stderr.String())
			}
			want := "fast=" + runtime.GOOS + "/" + runtime.GOARCH
			if !strings.Contains(stdout.String(), want) || !strings.Contains(stdout.String(), "base=fast.com") || !strings.Contains(stdout.String(), "args=[hello]") {
				t.Fatalf("%s unexpected output: %q", pass, stdout.String())
			}
		}

		// Verify Linux auto-installed the shared 1.8 KiB memfd loader; on macOS,
		// install the optional universal loader and verify zero-fork cold + Rosetta paths.
		if runtime.GOOS == "linux" {
			if _, err := os.Stat(filepath.Join(cacheDir, ".go-ape-ldr-"+ape.LoaderVersion)); err != nil {
				t.Fatalf("expected Linux auto-bootstrapped loader in cacheDir: %v", err)
			}
		} else {
			if _, err := ape.InstallHostLoader(cacheDir); err != nil {
				t.Fatalf("InstallHostLoader: %v", err)
			}
		}

		// 2. Cold unseen binary with loader already installed (zero-fork shell path!).
		// Remove cached payload while keeping .go-ape-ldr-1.
		entries, _ := os.ReadDir(cacheDir)
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".go-ape-ldr-") {
				_ = os.RemoveAll(filepath.Join(cacheDir, e.Name()))
			}
		}
		cmd := exec.Command("/bin/sh", outPath, "cold-with-ldr")
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "args=[cold-with-ldr]") || !strings.Contains(string(out), "base=fast.com") {
			t.Fatalf("cold-with-ldr failed: err=%v out=%q", err, out)
		}

		// 3. Rosetta 2 using the SAME universal .go-ape-ldr-1 in cacheDir!
		if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
			if err := exec.Command("arch", "-x86_64", "true").Run(); err == nil {
				rcmd := exec.Command("arch", "-x86_64", "/bin/sh", outPath, "rosetta-ldr")
				rcmd.Env = env
				rout, rerr := rcmd.CombinedOutput()
				if rerr != nil || !strings.Contains(string(rout), "fast=darwin/amd64") || !strings.Contains(string(rout), "args=[rosetta-ldr]") {
					t.Fatalf("Rosetta universal loader failed: err=%v out=%q", rerr, rout)
				}
			}
		}
	}
}

func TestBuildBIOSOnlyAndDuplicateTargetRejection(t *testing.T) {
	// BIOS-only build must NOT fall back to DefaultTargets() or invoke go build.
	outPath := filepath.Join(t.TempDir(), "boot.com")
	res, err := Build(context.Background(), Options{
		Output:      outPath,
		GoTool:      "nonexistent-go-toolchain-should-not-be-invoked",
		PackOptions: ape.Options{BIOS: true, BIOSMessage: "boot-only\r\n"},
	})
	if err != nil {
		t.Fatalf("BIOS-only Build: %v", err)
	}
	if !res.Manifest.HasBIOS || res.Manifest.HasWindowsPE || len(res.Manifest.Entries) != 1 {
		t.Fatalf("unexpected BIOS-only manifest: %+v", res.Manifest)
	}

	// Duplicate targets must be rejected before parallel compilation.
	if _, err := Build(context.Background(), Options{
		Output:  filepath.Join(t.TempDir(), "dup.com"),
		Targets: []ape.Target{{OS: "linux", Arch: "amd64"}, {OS: "linux", Arch: "amd64"}},
	}); err == nil || !strings.Contains(err.Error(), "duplicate target") {
		t.Fatalf("expected duplicate target error, got %v", err)
	}

	// defaultOutputName must never return "...com" for "..".
	if got := defaultOutputName("", []string{".."}); got == "...com" || got == "..com" {
		t.Fatalf("defaultOutputName(..) returned invalid name %q", got)
	}
}

func TestBuildReproducibleDeterminism(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/repro\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nimport \"fmt\"\nfunc main(){ fmt.Println(\"repro\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out1 := filepath.Join(t.TempDir(), "repro1.com")
	out2 := filepath.Join(t.TempDir(), "repro2.com")
	opts := Options{
		Dir:          dir,
		Targets:      []ape.Target{{OS: "linux", Arch: "amd64"}, {OS: "darwin", Arch: "arm64"}},
		Env:          []string{"GOWORK=off"},
		KeepSymbols:  true,
		Reproducible: true,
		PackOptions: ape.Options{
			Compression:      ape.CompressionCape,
			CompressionLevel: 1,
			ExtraAssets:      []ape.Asset{{Path: "cfg/app.txt", Data: []byte("deterministic")}},
		},
	}
	opts.Output = out1
	if _, err := Build(context.Background(), opts); err != nil {
		t.Fatalf("Build 1: %v", err)
	}
	opts.Output = out2
	if _, err := Build(context.Background(), opts); err != nil {
		t.Fatalf("Build 2: %v", err)
	}
	b1, err := os.ReadFile(out1)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := os.ReadFile(out2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("reproducible builds differ: len1=%d len2=%d", len(b1), len(b2))
	}
}

func TestParseGoMinorVersion(t *testing.T) {
	cases := []struct {
		in   string
		want int
		ok   bool
	}{
		{"go version go1.24.2 darwin/arm64", 24, true},
		{"go version go1.18.10 linux/amd64", 18, true},
		{"go version go1.13 linux/amd64", 13, true},
		{"go version go1.17rc2 darwin/amd64", 17, true},
		{"go version go2.0.0 linux/amd64", 99, true},
		{"go version devel go1.25-abc1234 linux/amd64", 25, true},
		{"garbage", 0, false},
	}
	for _, tc := range cases {
		got, ok := parseGoMinorVersion(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseGoMinorVersion(%q) = (%d, %v), want (%d, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestBuildExecutablePathMatchesCOM(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("host execution test for darwin/linux")
	}
	dir := t.TempDir()
	src := `package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	p, err := os.Executable()
	if err != nil {
		panic(err)
	}
	p, err = filepath.EvalSymlinks(p)
	if err != nil {
		panic(err)
	}
	fmt.Printf("dir=%s env=%q\n", filepath.Dir(p), os.Getenv("GOAPE_EXE"))
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/exetest\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "run")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(outDir, "hello.com")
	if _, err := Build(context.Background(), Options{
		Dir:    dir,
		Output: outPath,
		Targets: []ape.Target{
			{OS: "windows", Arch: "amd64"},
			{OS: runtime.GOOS, Arch: runtime.GOARCH},
		},
		Env: []string{"GOWORK=off"},
		PackOptions: ape.Options{
			Compression:      ape.CompressionCape,
			CompressionLevel: 1,
		},
	}); err != nil {
		t.Fatalf("Build: %v", err)
	}
	wantDir, err := filepath.EvalSymlinks(outDir)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, "cache")
	cmd := exec.Command("/bin/sh", "./hello.com")
	cmd.Dir = outDir
	cmd.Env = append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run ./hello.com: %v\n%s", err, out)
	}
	want := fmt.Sprintf("dir=%s env=\"\"", wantDir)
	if strings.TrimSpace(string(out)) != want {
		t.Fatalf("got %q, want %q", strings.TrimSpace(string(out)), want)
	}
}
