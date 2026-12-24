// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCLIEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}

	dir := t.TempDir()
	src := `package main
import (
	"fmt"
	"os"
)
func main() { fmt.Printf("cli-ok:%v\n", os.Args[1:]) }
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/clitest\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	t.Setenv("GOWORK", "off")

	assetPath := filepath.Join(dir, "hello.txt")
	if err := os.WriteFile(assetPath, []byte("asset-body"), 0o644); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "cliapp.com")
	if err := run([]string{"build", "-o", outPath, "--targets", "windows/amd64,linux/amd64,darwin/arm64", "--asset", "data/hello.txt=" + assetPath, "--metadata", "env=ci", "."}); err != nil {
		t.Fatalf("go-ape build: %v", err)
	}
	if err := run([]string{"version"}); err != nil {
		t.Fatalf("go-ape version: %v", err)
	}
	if err := run([]string{"inspect", outPath}); err != nil {
		t.Fatalf("go-ape inspect: %v", err)
	}
	if err := run([]string{"inspect", "--json", outPath}); err != nil {
		t.Fatalf("go-ape inspect --json: %v", err)
	}
	if err := run([]string{"inspect", "--tree", outPath}); err != nil {
		t.Fatalf("go-ape inspect --tree: %v", err)
	}
	hostInOut := (runtime.GOOS == "darwin" && runtime.GOARCH == "arm64") ||
		(runtime.GOOS == "linux" && runtime.GOARCH == "amd64") ||
		(runtime.GOOS == "windows" && runtime.GOARCH == "amd64")
	if hostInOut {
		if err := run([]string{"bench", "-n", "2", "--warmup", "1", outPath, "--", "hi"}); err != nil {
			t.Fatalf("go-ape bench: %v", err)
		}
	}
	if err := run([]string{"verify", outPath}); err != nil {
		t.Fatalf("go-ape verify: %v", err)
	}
	extracted := filepath.Join(dir, "extracted-win.exe")
	if err := run([]string{"extract", outPath, "windows/amd64", "-o=" + extracted}); err != nil {
		t.Fatalf("go-ape extract: %v", err)
	}
	if info, err := os.Stat(extracted); err != nil || info.Size() == 0 {
		t.Fatalf("extracted binary invalid: %v, %v", info, err)
	}
	for _, sub := range []string{"pack", "inspect", "verify", "extract", "bench", "install", "update", "uninstall", "install-loader", "install-binfmt", "uninstall-binfmt"} {
		if err := run([]string{sub, "--help"}); err != nil {
			t.Fatalf("go-ape %s --help: %v", sub, err)
		}
	}

	// Exercise pack with real executables and reject an incorrect target.
	linux := filepath.Join(dir, "extracted-linux")
	if err := run([]string{"extract", outPath, "linux/amd64", "-o", linux}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"pack", "-o", filepath.Join(dir, "wrong.com"), "--target", "linux/arm64=" + linux}); err == nil {
		t.Fatal("pack accepted an amd64 executable as arm64")
	}
	packed := filepath.Join(dir, "packed.com")
	if err := run([]string{"pack", "--auto-assimilate", "-o", packed, "--windows-amd64", extracted, "--target", "linux/amd64=" + linux}); err != nil {
		t.Fatalf("go-ape pack: %v", err)
	}
	if err := run([]string{"verify", packed}); err != nil {
		t.Fatalf("go-ape verify packed: %v", err)
	}
	if err := run([]string{"inspect", packed}); err != nil {
		t.Fatalf("go-ape inspect packed: %v", err)
	}

	flagsOut := filepath.Join(dir, "flags.com")
	if err := run([]string{"build", "-C", dir, "--fast", "--reproducible", "--targets", "linux/amd64", "-o", flagsOut, "."}); err != nil {
		t.Fatalf("build -C --fast --reproducible: %v", err)
	}
	dryOut := filepath.Join(dir, "dry.com")
	if err := run([]string{"build", "-n", "--targets", "linux/amd64", "-o", dryOut, "."}); err != nil {
		t.Fatalf("build -n: %v", err)
	}
	if _, err := os.Stat(dryOut); !os.IsNotExist(err) {
		t.Fatalf("dry-run output: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "lib", "lib.go"), []byte("package lib\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"build", "--targets", "linux/amd64", "-o", filepath.Join(dir, "lib.com"), "./lib"}); err == nil {
		t.Fatal("build accepted a library archive")
	}

	if runtime.GOOS != "windows" {
		// Verify go-ape build --auto-assimilate replaces itself in-place on first run.
		autoPath := filepath.Join(dir, "autoapp.com")
		hostTarget := runtime.GOOS + "/" + runtime.GOARCH
		if err := run([]string{"build", "--auto-assimilate", "-o", autoPath, "--targets", "windows/amd64," + hostTarget, "."}); err != nil {
			t.Fatalf("go-ape build --auto-assimilate: %v", err)
		}
		autoCache := filepath.Join(t.TempDir(), "autocache")
		autoCmd1 := exec.Command("/bin/sh", autoPath, "first")
		autoCmd1.Env = append(os.Environ(), "GOAPE_CACHE_DIR="+autoCache)
		if out, err := autoCmd1.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "cli-ok:[first]" {
			t.Fatalf("first auto-assimilate run: %v, out=%q", err, out)
		}
		after, err := os.ReadFile(autoPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(string(after), "MZqHpF='") {
			t.Fatal("expected autoapp.com to be assimilated after first run")
		}
		autoCmd2 := exec.Command(autoPath, "second")
		if out, err := autoCmd2.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "cli-ok:[second]" {
			t.Fatalf("second native run after auto-assimilate: %v, out=%q", err, out)
		}
	}

	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		// Default compression (zstd + cross-OS delta) must run 100% in-memory on macOS (zero payload files in cache).
		zstdCache := filepath.Join(t.TempDir(), "zstdcache")
		cmd := exec.Command("/bin/sh", outPath, "hi")
		cmd.Env = append(os.Environ(), "GOAPE_CACHE_DIR="+zstdCache)
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "cli-ok:[hi]" {
			t.Fatalf("run built zstd APE: %v, out=%q", err, out)
		}
		entries, err := os.ReadDir(zstdCache)
		if err != nil {
			t.Fatalf("readdir zstdCache: %v", err)
		}
		if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".go-ape-ldr-") {
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("expected only shared loader in cache dir for zstd in-memory load, got: %v", names)
		}

		// Verify --assimilate on a zstd APE replaces the file with a native Mach-O executable.
		assimCopy := filepath.Join(dir, "assim.com")
		rawAPE, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(assimCopy, rawAPE, 0o755); err != nil {
			t.Fatal(err)
		}
		assimCmd := exec.Command("/bin/sh", assimCopy, "--assimilate")
		assimCmd.Env = append(os.Environ(), "GOAPE_CACHE_DIR="+zstdCache)
		if out, err := assimCmd.CombinedOutput(); err != nil {
			t.Fatalf("--assimilate zstd APE: %v, out=%q", err, out)
		}
		nativeCmd := exec.Command(assimCopy, "native-ok")
		if out, err := nativeCmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "cli-ok:[native-ok]" {
			t.Fatalf("run assimilated native binary: %v, out=%q", err, out)
		}

		// Verify cold --compress gzip binary succeeds even when .go-ape-ldr-* already exists in cacheDir.
		gzipPath := filepath.Join(dir, "cliapp-gzip.com")
		if err := run([]string{"build", "--compress", "gzip", "-o", gzipPath, "--targets", "darwin/arm64,linux/amd64", "."}); err != nil {
			t.Fatalf("go-ape build --compress gzip: %v", err)
		}
		gzCmd := exec.Command("/bin/sh", gzipPath, "gz", "ok")
		gzCmd.Env = append(os.Environ(), "GOAPE_CACHE_DIR="+zstdCache)
		gzOut, err := gzCmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(gzOut)) != "cli-ok:[gz ok]" {
			t.Fatalf("run cold gzip APE with pre-installed loader: %v, out=%q", err, gzOut)
		}

		// Verify uncompressed build also runs 100% in-memory on macOS.
		uncompPath := filepath.Join(dir, "cliapp-uncomp.com")
		if err := run([]string{"build", "--compress", "none", "-o", uncompPath, "--targets", "darwin/arm64,linux/amd64", "."}); err != nil {
			t.Fatalf("go-ape build --compress none: %v", err)
		}
		memCache := filepath.Join(t.TempDir(), "memcache")
		memCmd := exec.Command("/bin/sh", uncompPath, "mem", "ok")
		memCmd.Env = append(os.Environ(), "GOAPE_CACHE_DIR="+memCache)
		memOut, err := memCmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(memOut)) != "cli-ok:[mem ok]" {
			t.Fatalf("run uncompressed APE in-memory: %v, out=%q", err, memOut)
		}
		entries, err = os.ReadDir(memCache)
		if err != nil {
			t.Fatalf("readdir memcache: %v", err)
		}
		if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), ".go-ape-ldr-") {
			var names []string
			for _, e := range entries {
				names = append(names, e.Name())
			}
			t.Fatalf("expected only shared loader in cache dir (in-memory load), got: %v", names)
		}
	}
}

func TestPackRejectsUnknownFlagLookalike(t *testing.T) {
	err := runPack([]string{"--no-loaders", "-o", filepath.Join(t.TempDir(), "out.com")})
	if err == nil || !strings.Contains(err.Error(), "unknown flag") {
		t.Fatalf("expected unknown flag error for --no-loaders, got: %v", err)
	}
}

func TestInstallSubcommand(t *testing.T) {
	destDir := filepath.Join(t.TempDir(), "bin")
	if err := run([]string{"install", "--dir", destDir, "--no-path"}); err != nil {
		t.Fatalf("go-ape install: %v", err)
	}
	binName := "go-ape"
	if runtime.GOOS == "windows" {
		binName = "go-ape.exe"
	}
	binPath := filepath.Join(destDir, binName)
	if info, err := os.Stat(binPath); err != nil || info.Size() == 0 {
		t.Fatalf("installed binary missing or empty: info=%v err=%v", info, err)
	}

	// Test `go-ape update` against a mock GitHub Releases server with checksum verification.
	fakePayload := []byte("#!/bin/sh\necho updated-9.9.9\n")
	var archiveBuf bytes.Buffer
	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
		zw := zip.NewWriter(&archiveBuf)
		w, err := zw.Create(binName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(fakePayload); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		gw := gzip.NewWriter(&archiveBuf)
		tw := tar.NewWriter(gw)
		if err := tw.WriteHeader(&tar.Header{Name: binName, Mode: 0o755, Size: int64(len(fakePayload))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(fakePayload); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	archiveBytes := archiveBuf.Bytes()
	archiveSum := sha256.Sum256(archiveBytes)
	assetName := fmt.Sprintf("go-ape_9.9.9_%s_%s.%s", runtime.GOOS, runtime.GOARCH, ext)
	sumsTxt := fmt.Sprintf("%s  %s\n", hex.EncodeToString(archiveSum[:]), assetName)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			_, _ = w.Write([]byte(`{"tag_name":"v9.9.9"}`))
		case "/dl/download/v9.9.9/checksums.txt":
			_, _ = w.Write([]byte(sumsTxt))
		case "/dl/download/v9.9.9/" + assetName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("GOAPE_API_URL", srv.URL+"/api")
	t.Setenv("GOAPE_DOWNLOAD_BASE", srv.URL+"/dl")

	if err := run([]string{"update", "--check"}); err != nil {
		t.Fatalf("go-ape update --check: %v", err)
	}
	if err := run([]string{"update", "--dir", destDir}); err != nil {
		t.Fatalf("go-ape update: %v", err)
	}
	got, err := os.ReadFile(binPath)
	if err != nil || !bytes.Equal(got, fakePayload) {
		t.Fatalf("updated binary content mismatch: err=%v got=%q", err, got)
	}

	// Test `go-ape uninstall --dir <destDir> --keep-cache`.
	if err := run([]string{"uninstall", "--dir", destDir, "--keep-cache"}); err != nil {
		t.Fatalf("go-ape uninstall: %v", err)
	}
	if _, err := os.Stat(binPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed after uninstall, got err=%v", binPath, err)
	}
}
