// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package goape_test

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/JairusSW/go-ape"
	"github.com/JairusSW/go-ape/ape"
)

func TestRootAPIEndToEndChdirSpacesAndConcurrency(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}

	dir := t.TempDir()
	src := `package main

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"

	"github.com/JairusSW/go-ape/zipfs"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "reexec" {
		exe, err := os.Executable()
		if err != nil { panic(err) }
		out, err := exec.Command(exe, "child").CombinedOutput()
		fmt.Print(string(out))
		if err != nil { panic(err) }
		return
	}
	// Change working directory before calling zipfs.Open() to verify Chdir immunity.
	if err := os.Chdir(os.TempDir()); err != nil {
		fmt.Fprintf(os.Stderr, "chdir: %v\n", err)
		os.Exit(2)
	}
	zfs, err := zipfs.Open()
	if err != nil {
		fmt.Fprintf(os.Stderr, "zipfs.Open: %v\n", err)
		os.Exit(3)
	}
	defer zfs.Close()
	data, err := fs.ReadFile(zfs, "assets/msg.txt")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ReadFile: %v\n", err)
		os.Exit(4)
	}
	fmt.Printf("msg=%s args=%v\n", string(data), os.Args[1:])
}
`
	repoRoot, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	goMod := fmt.Sprintf("module example.com/rootapitest\n\ngo 1.22\n\nrequire github.com/JairusSW/go-ape v0.0.0\n\nreplace github.com/JairusSW/go-ape => %s\n", repoRoot)
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// Put output binary in a directory WITH SPACES to verify shell/loader quoting.
	spaceDir := filepath.Join(t.TempDir(), "my app dir")
	if err := os.MkdirAll(spaceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(spaceDir, "hello world.com")

	res, err := goape.Build(context.Background(), ".", outPath,
		goape.WithDir(dir),
		goape.WithTargets("windows/amd64,linux/amd64,linux/arm64,darwin/arm64"),
		goape.WithAsset("assets/msg.txt", []byte("from-zipfs")),
		goape.WithMetadata("release", "1.0.0"),
		goape.WithEnv("GOWORK=off"),
	)
	if err != nil {
		t.Fatalf("goape.Build: %v", err)
	}
	if res.Size <= 0 || res.Manifest.Metadata["release"] != "1.0.0" {
		t.Fatalf("unexpected Build result: %+v", res)
	}

	m, err := goape.Inspect(outPath)
	if err != nil {
		t.Fatalf("goape.Inspect: %v", err)
	}
	if len(m.Entries) != 4 {
		t.Fatalf("entries = %d, want 4", len(m.Entries))
	}
	if _, err := goape.Verify(outPath); err != nil {
		t.Fatalf("goape.Verify: %v", err)
	}
	rawLinux, err := goape.Extract(outPath, "linux/amd64")
	if err != nil || !bytes.HasPrefix(rawLinux, []byte("\x7fELF")) {
		n := 4
		if len(rawLinux) < n {
			n = len(rawLinux)
		}
		t.Fatalf("goape.Extract linux/amd64 failed: err=%v prefix=%x", err, rawLinux[:n])
	}
	zfs, err := goape.OpenZipFile(outPath)
	if err != nil {
		t.Fatalf("goape.OpenZipFile: %v", err)
	}
	gotAsset, err := fs.ReadFile(zfs, "assets/msg.txt")
	_ = zfs.Close()
	if err != nil || string(gotAsset) != "from-zipfs" {
		t.Fatalf("OpenZipFile asset = %q, %v", gotAsset, err)
	}

	if runtime.GOOS != "windows" {
		// 16-way concurrent virgin cold-start stress test with SPACES in GOAPE_CACHE_DIR!
		cacheDir := filepath.Join(t.TempDir(), "cache with spaces")
		env := append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir)

		const workers = 16
		var wg sync.WaitGroup
		errCh := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				cmd := exec.Command("/bin/sh", outPath, fmt.Sprintf("w%d", id))
				cmd.Env = env
				out, err := cmd.CombinedOutput()
				want := fmt.Sprintf("msg=from-zipfs args=[w%d]", id)
				if err != nil || strings.TrimSpace(string(out)) != want {
					errCh <- fmt.Errorf("worker %d: err=%v out=%q want=%q", id, err, out, want)
				}
			}(i)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatal(err)
		}

		// Confirm zero payload files were written on disk on macOS/Linux (only .go-ape-ldr-*).
		if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
			entries, err := os.ReadDir(cacheDir)
			if err != nil {
				t.Fatalf("ReadDir(%s): %v", cacheDir, err)
			}
			if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".go-ape-ldr-") {
				var names []string
				for _, e := range entries {
					names = append(names, e.Name())
				}
				t.Fatalf("expected only shared loader in cache dir, got %v", names)
			}
		}
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		target := runtime.GOOS + "/" + runtime.GOARCH
		native, err := goape.Extract(outPath, target)
		if err != nil {
			t.Fatal(err)
		}
		cacheDir := t.TempDir()
		loader, err := ape.InstallHostLoader(cacheDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name     string
			mode     ape.Compression
			noLoader bool
			auto     bool
		}{
			{"portable", ape.CompressionZstd, true, false},
			{"portable-direct", ape.CompressionNone, true, false},
			{"gzip", ape.CompressionGzip, false, false},
			{"auto-zstd", ape.CompressionZstd, false, true},
			{"auto-direct", ape.CompressionZstd, false, true},
			{"auto-none", ape.CompressionNone, false, true},
			{"auto-gzip", ape.CompressionGzip, false, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				direct := strings.HasSuffix(tc.name, "-direct")
				if direct && runtime.GOOS != "linux" {
					t.Skip("Linux direct loader")
				}
				app := filepath.Join(t.TempDir(), "with assets.com")
				_, err := ape.PackToFile(app, []ape.Payload{{OS: runtime.GOOS, Arch: runtime.GOARCH, Data: native}}, ape.Options{
					Compression: tc.mode, NoLoader: tc.noLoader, AutoAssimilate: tc.auto,
					ExtraAssets: []ape.Asset{{Path: "assets/msg.txt", Data: []byte("from-zipfs")}},
				})
				if err != nil {
					t.Fatal(err)
				}
				launcher := "/bin/sh"
				if direct {
					launcher = loader
				}
				cmd := exec.Command(launcher, app, "first")
				cmd.Env = append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir, "GOAPE_NO_ASSIMILATE=")
				if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "msg=from-zipfs args=[first]" {
					t.Fatalf("first launch: %v, %s", err, out)
				}
				if tc.noLoader {
					cmd := exec.Command(launcher, app, "reexec")
					cmd.Env = append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir)
					if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "msg=from-zipfs args=[child]" {
						t.Fatalf("native self-reexec: %v, %s", err, out)
					}
				}

				if tc.auto {
					if out, err := exec.Command(app, "second").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "msg=from-zipfs args=[second]" {
						t.Fatalf("native launch: %v, %s", err, out)
					}
				}
			})
		}
	}

}

func TestRootAPIValidationErrors(t *testing.T) {
	if _, err := goape.Build(context.Background(), ".", "out.com", goape.WithJobs(0)); err == nil {
		t.Fatal("expected error for WithJobs(0)")
	}
	if _, err := goape.Build(context.Background(), ".", "out.com", goape.WithCompression("lzma")); err == nil {
		t.Fatal("expected error for unsupported compression")
	}
	if _, err := goape.Build(context.Background(), ".", "out.com",
		goape.WithOS("linux"),
		goape.WithTargetList(goape.Target{OS: "linux", Arch: "amd64"}),
	); err == nil {
		t.Fatal("expected error combining WithOS and WithTargetList")
	}
	if _, err := goape.Build(context.Background(), ".", "out.com", goape.WithAssetFile("a", "/nonexistent/path/xyz")); err == nil {
		t.Fatal("expected error for missing WithAssetFile")
	}
	if _, err := goape.Extract("nonexistent.com", "bad-target"); err == nil {
		t.Fatal("expected error for invalid Extract target")
	}
}
