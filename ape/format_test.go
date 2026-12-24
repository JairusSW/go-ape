// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"archive/zip"
	"bytes"
	"debug/pe"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPackUnixOnlyAndVerify(t *testing.T) {
	p1 := Payload{OS: "linux", Arch: "amd64", Data: []byte("\x7fELF-fake-linux-amd64-payload")}
	p2 := Payload{OS: "darwin", Arch: "arm64", Data: []byte("fake-darwin-arm64-payload")}

	for _, comp := range []Compression{CompressionCape, CompressionLZMA, CompressionZstd, CompressionGzip, CompressionNone} {
		t.Run("compress_"+string(comp), func(t *testing.T) {
			outPath := filepath.Join(t.TempDir(), "test.com")
			manifest, err := PackToFile(outPath, []Payload{p1, p2}, Options{
				Compression: comp,
				ExtraAssets: []Asset{{Path: "extra/hello.txt", Data: []byte("hi")}},
				Metadata:    map[string]string{"builder": "test"},
			})
			if err != nil {
				t.Fatalf("PackToFile: %v", err)
			}
			if manifest.HasWindowsPE {
				t.Fatal("expected HasWindowsPE=false")
			}
			if len(manifest.Entries) != 2 {
				t.Fatalf("entries = %d, want 2", len(manifest.Entries))
			}

			verified, err := Verify(outPath)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if verified.Metadata["builder"] != "test" {
				t.Fatalf("metadata = %#v", verified.Metadata)
			}

			got1, err := Extract(outPath, Target{OS: "linux", Arch: "amd64"})
			if err != nil || !bytes.Equal(got1, p1.Data) {
				t.Fatalf("Extract linux/amd64 = %q, %v", got1, err)
			}
			got2, err := Extract(outPath, Target{OS: "darwin", Arch: "arm64"})
			if err != nil || !bytes.Equal(got2, p2.Data) {
				t.Fatalf("Extract darwin/arm64 = %q, %v", got2, err)
			}

			// Verify Unix-only build drops Windows MZ header and starts with #!/bin/sh.
			raw, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.IndexByte(raw[:60], 0) != -1 {
				t.Fatalf("found NUL byte in first 60 bytes: %x", raw[:60])
			}
			if !bytes.HasPrefix(raw, []byte("#!/bin/sh\n")) {
				t.Fatalf("missing #!/bin/sh prefix on Unix-only build: %q", raw[:16])
			}

			// Verify valid PKZIP containing extra asset + manifest.
			zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
			if err != nil {
				t.Fatalf("zip.NewReader: %v", err)
			}
			foundExtra := false
			for _, f := range zr.File {
				if f.Name == "extra/hello.txt" {
					foundExtra = true
				}
			}
			if !foundExtra {
				t.Fatal("extra/hello.txt missing from zip overlay")
			}
		})
	}
}

func TestPackErrors(t *testing.T) {
	if _, _, err := Pack(nil, Options{}); err == nil {
		t.Fatal("expected error for empty payloads")
	}
	if _, _, err := Pack([]Payload{{OS: "linux", Arch: "amd64", Data: []byte("a")}, {OS: "linux", Arch: "amd64", Data: []byte("b")}}, Options{}); err == nil {
		t.Fatal("expected error for duplicate targets")
	}
	if _, _, err := Pack([]Payload{{OS: "windows", Arch: "amd64", Data: []byte("not-a-pe")}}, Options{}); err == nil {
		t.Fatal("expected error for invalid Windows PE")
	}
	if _, _, err := Pack([]Payload{{OS: "linux", Arch: "amd64", Data: []byte("a")}}, Options{Compression: "lz4"}); err == nil {
		t.Fatal("expected error for unsupported compression")
	}
}

func TestPackWithRealWindowsPE(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}
	dir := t.TempDir()
	src := `package main
import "fmt"
func main() { fmt.Println("pe-ok") }
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/petest\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	winExe := filepath.Join(dir, "win.exe")
	cmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", winExe, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build windows/amd64: %v\n%s", err, out)
	}
	winBytes, err := os.ReadFile(winExe)
	if err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(dir, "app.com")
	manifest, err := PackToFile(outPath, []Payload{
		{OS: "windows", Arch: "amd64", Data: winBytes},
		{OS: "linux", Arch: "amd64", Data: []byte("\x7fELF-linux")},
		{OS: "darwin", Arch: "arm64", Data: []byte("\xcf\xfa\xed\xfe-darwin")},
	}, Options{})
	if err != nil {
		t.Fatalf("PackToFile with real Windows PE: %v", err)
	}
	if !manifest.HasWindowsPE || manifest.PEOffset == 0 || manifest.PESize == 0 {
		t.Fatalf("unexpected PE manifest fields: %+v", manifest)
	}
	if _, err := Verify(outPath); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.PEFileChecksum || verifyPEChecksum(raw, manifest.PEOffset) != nil {
		t.Fatal("PE checksum does not cover the entire APE")
	}
	extracted, err := Extract(outPath, Target{OS: "windows", Arch: "amd64"})
	if err != nil {
		t.Fatalf("Extract windows/amd64: %v", err)
	}
	if !bytes.Equal(extracted, winBytes) {
		t.Fatalf("extracted compressed Windows PE does not match original (%d != %d)", len(extracted), len(winBytes))
	}

	// Also verify FastWindows: true embeds the raw uncompressed PE at offset 0 with a valid PE checksum.
	fastOut := filepath.Join(t.TempDir(), "hello_fast.com")
	fastManifest, err := PackToFile(fastOut, []Payload{
		{OS: "windows", Arch: "amd64", Data: winBytes},
		{OS: "linux", Arch: "amd64", Data: []byte("\x7fELF-linux")},
	}, Options{FastWindows: true})
	if err != nil {
		t.Fatalf("PackToFile FastWindows: %v", err)
	}
	fastExtracted, err := Extract(fastOut, Target{OS: "windows", Arch: "amd64"})
	if err != nil || verifyPEChecksum(fastExtracted, fastManifest.PEOffset) != nil {
		t.Fatalf("FastWindows extracted PE has invalid checksum: %v", err)
	}

	// Open the entire .com file directly with Go's debug/pe parser.
	pf, err := pe.Open(outPath)
	if err != nil {
		t.Fatalf("debug/pe.Open(%s): %v", outPath, err)
	}
	defer pf.Close()
	if pf.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		t.Fatalf("PE machine = %#x, want AMD64", pf.Machine)
	}

	// Verify --go-ape-info runs cleanly on Unix with zero stderr.
	if runtime.GOOS != "windows" {
		infoCmd := exec.Command("/bin/sh", outPath, "--go-ape-info")
		var stdout, stderr bytes.Buffer
		infoCmd.Stdout = &stdout
		infoCmd.Stderr = &stderr
		if err := infoCmd.Run(); err != nil {
			t.Fatalf("--go-ape-info failed: %v\nstderr=%s", err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr from --go-ape-info: %q", stderr.String())
		}
		if !strings.Contains(stdout.String(), "windows/amd64") || !strings.Contains(stdout.String(), "darwin/arm64") {
			t.Fatalf("unexpected --go-ape-info output: %q", stdout.String())
		}
	}
}

func TestPackWithBIOSMBRAndAllSevenOSes(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/biostest\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	winExe := filepath.Join(dir, "win.exe")
	cmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", winExe, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build windows/amd64: %v\n%s", err, out)
	}
	winBytes, err := os.ReadFile(winExe)
	if err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(dir, "all7.com")
	payloads := []Payload{
		{OS: "windows", Arch: "amd64", Data: winBytes},
		{OS: "linux", Arch: "amd64", Data: []byte("\x7fELF-linux-amd64")},
		{OS: "linux", Arch: "arm64", Data: []byte("\x7fELF-linux-arm64")},
		{OS: "darwin", Arch: "amd64", Data: []byte("\xcf\xfa\xed\xfe-darwin-amd64")},
		{OS: "darwin", Arch: "arm64", Data: []byte("\xcf\xfa\xed\xfe-darwin-arm64")},
		{OS: "freebsd", Arch: "amd64", Data: []byte("\x7fELF-freebsd-amd64")},
		{OS: "freebsd", Arch: "arm64", Data: []byte("\x7fELF-freebsd-arm64")},
		{OS: "openbsd", Arch: "amd64", Data: []byte("\x7fELF-openbsd-amd64")},
		{OS: "openbsd", Arch: "arm64", Data: []byte("\x7fELF-openbsd-arm64")},
		{OS: "netbsd", Arch: "amd64", Data: []byte("\x7fELF-netbsd-amd64")},
		{OS: "netbsd", Arch: "arm64", Data: []byte("\x7fELF-netbsd-arm64")},
	}
	manifest, err := PackToFile(outPath, payloads, Options{BIOS: true})
	if err != nil {
		t.Fatalf("PackToFile all 7 OSes + BIOS: %v", err)
	}
	if !manifest.HasWindowsPE || !manifest.HasBIOS {
		t.Fatalf("expected HasWindowsPE && HasBIOS, got %+v", manifest)
	}
	if _, err := Verify(outPath); err != nil {
		t.Fatalf("Verify all 7 OSes + BIOS: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if raw[0x1FE] != 0x55 || raw[0x1FF] != 0xAA {
		t.Fatalf("MBR signature = %02x %02x, want 55 AA", raw[0x1FE], raw[0x1FF])
	}
	pf, err := pe.Open(outPath)
	if err != nil {
		t.Fatalf("debug/pe.Open with BIOS MBR: %v", err)
	}
	defer pf.Close()

	// Verify detects tampered BIOS MBR bytes.
	tamperedMBR := append([]byte(nil), raw...)
	tamperedMBR[0x50] ^= 0xFF
	tamperedMBRPath := filepath.Join(dir, "tampered-mbr.com")
	if err := os.WriteFile(tamperedMBRPath, tamperedMBR, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(tamperedMBRPath); err == nil {
		t.Fatal("expected Verify to reject tampered BIOS MBR")
	}

	// Verify detects tampered Windows PE body bytes via PE checksum.
	tamperedPE := append([]byte(nil), raw...)
	tamperedPE[manifest.PESize-16] ^= 0xFF
	tamperedPEPath := filepath.Join(dir, "tampered-pe.com")
	if err := os.WriteFile(tamperedPEPath, tamperedPE, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(tamperedPEPath); err == nil {
		t.Fatal("expected Verify to reject tampered Windows PE")
	}
	if runtime.GOOS != "windows" {
		infoCmd := exec.Command("/bin/sh", outPath, "--go-ape-info")
		var stdout, stderr bytes.Buffer
		infoCmd.Stdout = &stdout
		infoCmd.Stderr = &stderr
		if err := infoCmd.Run(); err != nil {
			t.Fatalf("--go-ape-info failed: %v\nstderr=%s", err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("unexpected stderr with BIOS MBR: %q", stderr.String())
		}
		for _, want := range []string{"windows/amd64", "freebsd/amd64", "openbsd/arm64", "netbsd/amd64", "bios/x86"} {
			if !strings.Contains(stdout.String(), want) {
				t.Fatalf("--go-ape-info missing %q: %q", want, stdout.String())
			}
		}
	}
}

func TestPackDeterministic(t *testing.T) {
	payloads := []Payload{
		{OS: "linux", Arch: "amd64", Data: bytes.Repeat([]byte("linux-amd64-code"), 512)},
		{OS: "darwin", Arch: "arm64", Data: bytes.Repeat([]byte("darwin-arm64-code"), 512)},
		{OS: "linux", Arch: "arm64", Data: bytes.Repeat([]byte("darwin-arm64-code"), 510)},
	}
	for _, comp := range []Compression{CompressionCape, CompressionLZMA, CompressionZstd, CompressionGzip, CompressionNone} {
		t.Run(string(comp), func(t *testing.T) {
			opts := Options{
				Compression: comp,
				ExtraAssets: []Asset{
					{Path: "b/two.txt", Data: []byte("2")},
					{Path: "a/one.txt", Data: []byte("1")},
				},
				Metadata: map[string]string{"v": "1", "a": "2"},
			}
			b1, _, err := Pack(payloads, opts)
			if err != nil {
				t.Fatalf("Pack #1: %v", err)
			}
			b2, _, err := Pack(payloads, opts)
			if err != nil {
				t.Fatalf("Pack #2: %v", err)
			}
			if !bytes.Equal(b1, b2) {
				t.Fatalf("Pack(%s) output is not bit-for-bit deterministic", comp)
			}
		})
	}
}

func TestExtraAssetValidation(t *testing.T) {
	base := []Payload{{OS: "linux", Arch: "amd64", Data: []byte("\x7fELF-test")}}
	badPaths := []string{
		"",
		"/etc/passwd",
		"../escape.txt",
		"a/../b.txt",
		"a/./b.txt",
		`a\b.txt`,
		".go-ape/manifest.json",
		".go-ape",
		"a//b.txt",
	}
	for _, p := range badPaths {
		if _, _, err := Pack(base, Options{ExtraAssets: []Asset{{Path: p, Data: []byte("x")}}}); err == nil {
			t.Fatalf("expected error for invalid extra asset path %q", p)
		}
	}
	if _, _, err := Pack(base, Options{ExtraAssets: []Asset{
		{Path: "dup.txt", Data: []byte("1")},
		{Path: "dup.txt", Data: []byte("2")},
	}}); err == nil {
		t.Fatal("expected error for duplicate extra asset path")
	}
	for _, paths := range [][2]string{{"node", "node/leaf"}, {"node/leaf", "node"}} {
		if _, _, err := Pack(base, Options{ExtraAssets: []Asset{{Path: paths[0]}, {Path: paths[1]}}}); err == nil {
			t.Fatalf("expected file and directory collision error for %v", paths)
		}
	}

}

func TestVerifyDetectsTamperingAndTruncation(t *testing.T) {
	p1 := Payload{OS: "darwin", Arch: "arm64", Data: bytes.Repeat([]byte("shared-arm64-instructions-12345678"), 1024)}
	p2 := Payload{OS: "linux", Arch: "arm64", Data: append([]byte("LIN!"), bytes.Repeat([]byte("shared-arm64-instructions-12345678"), 1020)...)}
	outPath := filepath.Join(t.TempDir(), "delta.com")
	m, err := PackToFile(outPath, []Payload{p1, p2}, Options{Compression: CompressionZstd})
	if err != nil {
		t.Fatalf("PackToFile: %v", err)
	}
	if _, err := Verify(outPath); err != nil {
		t.Fatalf("Verify clean file: %v", err)
	}

	// Verify linux/arm64 actually used darwin/arm64 as Zstd delta dictionary.
	foundDelta := false
	for _, e := range m.Entries {
		if e.OS == "linux" && e.Arch == "arm64" && e.DictSize > 0 && e.DictCompressed {
			foundDelta = true
		}
	}
	if !foundDelta {
		t.Fatalf("expected linux/arm64 to use darwin/arm64 as Zstd delta dictionary: %+v", m.Entries)
	}

	// Flip a byte inside a stored payload and confirm Verify rejects it.
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[m.Entries[0].Offset+4] ^= 0xFF
	tamperedPath := filepath.Join(t.TempDir(), "tampered.com")
	if err := os.WriteFile(tamperedPath, tampered, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(tamperedPath); err == nil {
		t.Fatal("expected Verify to reject tampered payload")
	}

	// Truncated file must fail cleanly without panicking.
	truncPath := filepath.Join(t.TempDir(), "trunc.com")
	if err := os.WriteFile(truncPath, raw[:len(raw)/2], 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(truncPath); err == nil {
		t.Fatal("expected Verify to reject truncated APE")
	}

	// Garbage file must fail cleanly.
	garbagePath := filepath.Join(t.TempDir(), "garbage.com")
	if err := os.WriteFile(garbagePath, []byte("not an ape file"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(garbagePath); err == nil {
		t.Fatal("expected Verify to reject garbage file")
	}
}

func TestAutoAssimilateExecutionAndHeaderBudget(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}
	dir := t.TempDir()
	src := `package main
import (
	"fmt"
	"os"
	"strings"
)
func main() { fmt.Println("auto-ok:" + strings.Join(os.Args[1:], ",")) }
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/autotest\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// Build Windows PE to verify AutoAssimilate + BIOS + all 7 OSes still fits in SizeOfHeaders <= 0x1000.
	winExe := filepath.Join(dir, "win.exe")
	wcmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", winExe, ".")
	wcmd.Dir = dir
	wcmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off")
	if out, err := wcmd.CombinedOutput(); err != nil {
		t.Fatalf("build windows/amd64: %v\n%s", err, out)
	}
	winBytes, err := os.ReadFile(winExe)
	if err != nil {
		t.Fatal(err)
	}

	budgetPath := filepath.Join(dir, "all7-auto.com")
	budgetPayloads := []Payload{
		{OS: "windows", Arch: "amd64", Data: winBytes},
		{OS: "linux", Arch: "amd64", Data: []byte("\x7fELF-linux-amd64")},
		{OS: "linux", Arch: "arm64", Data: []byte("\x7fELF-linux-arm64")},
		{OS: "darwin", Arch: "amd64", Data: []byte("\xcf\xfa\xed\xfe-darwin-amd64")},
		{OS: "darwin", Arch: "arm64", Data: []byte("\xcf\xfa\xed\xfe-darwin-arm64")},
		{OS: "freebsd", Arch: "amd64", Data: []byte("\x7fELF-freebsd-amd64")},
		{OS: "freebsd", Arch: "arm64", Data: []byte("\x7fELF-freebsd-arm64")},
		{OS: "openbsd", Arch: "amd64", Data: []byte("\x7fELF-openbsd-amd64")},
		{OS: "openbsd", Arch: "arm64", Data: []byte("\x7fELF-openbsd-arm64")},
		{OS: "netbsd", Arch: "amd64", Data: []byte("\x7fELF-netbsd-amd64")},
		{OS: "netbsd", Arch: "arm64", Data: []byte("\x7fELF-netbsd-arm64")},
	}
	m, err := PackToFile(budgetPath, budgetPayloads, Options{BIOS: true, AutoAssimilate: true,
		ExtraAssets: []Asset{{Path: "asset.txt", Data: []byte("keep")}},
	})
	if err != nil {
		t.Fatalf("PackToFile AutoAssimilate + BIOS + all 7 OSes: %v", err)
	}
	if !m.AutoAssimilate {
		t.Fatal("expected manifest.AutoAssimilate=true")
	}
	if _, err := Verify(budgetPath); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	pf, err := pe.Open(budgetPath)
	if err != nil {
		t.Fatalf("pe.Open: %v", err)
	}
	defer pf.Close()

	if runtime.GOOS == "windows" {
		return
	}

	// Build native host binary and test actual auto-assimilation across compression modes.
	hostBin := filepath.Join(dir, "host.bin")
	hcmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", hostBin, ".")
	hcmd.Dir = dir
	hcmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOWORK=off")
	if out, err := hcmd.CombinedOutput(); err != nil {
		t.Fatalf("build host: %v\n%s", err, out)
	}
	hostBytes, err := os.ReadFile(hostBin)
	if err != nil {
		t.Fatal(err)
	}

	for _, comp := range []Compression{CompressionCape, CompressionLZMA, CompressionZstd, CompressionGzip, CompressionNone} {
		t.Run(string(comp), func(t *testing.T) {
			subDir := t.TempDir()
			cacheDir := filepath.Join(subDir, "cache")
			appPath := filepath.Join(subDir, "app.com")
			_, err := PackToFile(appPath, []Payload{
				{OS: "windows", Arch: "amd64", Data: winBytes},
				{OS: runtime.GOOS, Arch: runtime.GOARCH, Data: hostBytes},
			}, Options{Compression: comp, AutoAssimilate: true})
			if err != nil {
				t.Fatalf("PackToFile(%s): %v", comp, err)
			}

			env := append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir)

			// 1. --go-ape-info must NOT assimilate.
			infoCmd := exec.Command("/bin/sh", appPath, "--go-ape-info")
			infoCmd.Env = env
			if out, err := infoCmd.CombinedOutput(); err != nil {
				t.Fatalf("--go-ape-info: %v\n%s", err, out)
			}
			head, err := os.ReadFile(appPath)
			if err != nil || !bytes.HasPrefix(head, []byte("MZqHpF='")) {
				t.Fatalf("expected APE prefix preserved after --go-ape-info")
			}

			// 2. GOAPE_NO_ASSIMILATE=1 must run normally without assimilating.
			noAssimCmd := exec.Command("/bin/sh", appPath, "opt-out")
			noAssimCmd.Env = append(env, "GOAPE_NO_ASSIMILATE=1")
			out, err := noAssimCmd.CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "auto-ok:opt-out" {
				t.Fatalf("GOAPE_NO_ASSIMILATE run = %q, %v", out, err)
			}
			head, err = os.ReadFile(appPath)
			if err != nil || !bytes.HasPrefix(head, []byte("MZqHpF='")) {
				t.Fatalf("expected APE prefix preserved with GOAPE_NO_ASSIMILATE=1")
			}

			// 3. Read-only file (0555) must run normally without assimilating (skipped as root, where [ -w ] is always true).
			if os.Geteuid() != 0 {
				if err := os.Chmod(appPath, 0o555); err != nil {
					t.Fatal(err)
				}
				roCmd := exec.Command("/bin/sh", appPath, "readonly")
				roCmd.Env = env
				out, err = roCmd.CombinedOutput()
				if err != nil || strings.TrimSpace(string(out)) != "auto-ok:readonly" {
					t.Fatalf("readonly run = %q, %v", out, err)
				}
				head, err = os.ReadFile(appPath)
				if err != nil || !bytes.HasPrefix(head, []byte("MZqHpF='")) {
					t.Fatalf("expected APE prefix preserved when file is read-only")
				}
			}

			// 4. Writable normal run must auto-assimilate and execute with args.
			if err := os.Chmod(appPath, 0o755); err != nil {
				t.Fatal(err)
			}
			run1 := exec.Command("/bin/sh", appPath, "first", "run")
			run1.Env = env
			out, err = run1.CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "auto-ok:first,run" {
				t.Fatalf("first writable run = %q, %v", out, err)
			}
			after, err := os.ReadFile(appPath)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.HasPrefix(after, []byte("MZqHpF='")) {
				t.Fatalf("expected file to be assimilated to native binary, still has APE prefix")
			}
			if !bytes.Equal(after, hostBytes) {
				t.Fatalf("assimilated binary bytes (%d) do not match native host binary (%d)", len(after), len(hostBytes))
			}

			// 5. Subsequent run executes natively with 0ms wrapper overhead.
			run2 := exec.Command(appPath, "second", "run")
			run2.Env = env
			out, err = run2.CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "auto-ok:second,run" {
				t.Fatalf("second native run = %q, %v", out, err)
			}
		})
	}
}

func TestExtendedArchesAndPEHeaderBudgetError(t *testing.T) {
	// 1. Extended arches auto-select zstd where a native loader exists and gzip elsewhere.
	payloads := []Payload{
		{OS: "linux", Arch: "amd64", Data: []byte("\x7fELF-linux-amd64")},
		{OS: "linux", Arch: "arm", Data: []byte("\x7fELF-linux-arm")},
		{OS: "linux", Arch: "ppc64le", Data: []byte("\x7fELF-linux-ppc64le")},
		{OS: "linux", Arch: "ppc64", Data: []byte("\x7fELF-linux-ppc64")},
		{OS: "linux", Arch: "s390x", Data: []byte("\x7fELF-linux-s390x")},
		{OS: "linux", Arch: "loong64", Data: []byte("\x7fELF-linux-loong64")},
		{OS: "freebsd", Arch: "arm", Data: []byte("\x7fELF-freebsd-arm")},
		{OS: "openbsd", Arch: "arm", Data: []byte("\x7fELF-openbsd-arm")},
		{OS: "netbsd", Arch: "arm", Data: []byte("\x7fELF-netbsd-arm")},
	}
	outPath := filepath.Join(t.TempDir(), "ext-arches.com")
	m, err := PackToFile(outPath, payloads, Options{Compression: CompressionZstd})
	if err != nil {
		t.Fatalf("PackToFile extended arches: %v", err)
	}
	if _, err := Verify(outPath); err != nil {
		t.Fatalf("Verify extended arches: %v", err)
	}
	for _, e := range m.Entries {
		if e.OS == "linux" && e.Arch == "amd64" {
			if e.Compression != CompressionZstd {
				t.Fatalf("linux/amd64 compression = %s, want zstd", e.Compression)
			}
		} else if e.Compression != CompressionGzip {
			t.Fatalf("%s/%s compression = %s, want gzip fallback", e.OS, e.Arch, e.Compression)
		}
	}

	// 2. Packing too many targets alongside Windows PE + BIOS returns an actionable budget error.
	if _, err := exec.LookPath("go"); err != nil {
		return
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/budgettest\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	winExe := filepath.Join(dir, "win.exe")
	wcmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", winExe, ".")
	wcmd.Dir = dir
	wcmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off")
	if out, err := wcmd.CombinedOutput(); err != nil {
		t.Fatalf("build windows/amd64: %v\n%s", err, out)
	}
	winBytes, err := os.ReadFile(winExe)
	if err != nil {
		t.Fatal(err)
	}
	huge := append([]Payload{
		{OS: "windows", Arch: "amd64", Data: winBytes},
		{OS: "darwin", Arch: "amd64", Data: []byte("a")},
		{OS: "darwin", Arch: "arm64", Data: []byte("a")},
		{OS: "linux", Arch: "arm64", Data: []byte("a")},
		{OS: "linux", Arch: "riscv64", Data: []byte("a")},
		{OS: "linux", Arch: "386", Data: []byte("a")},
		{OS: "linux", Arch: "arm", Data: []byte("a")},
		{OS: "linux", Arch: "ppc64le", Data: []byte("a")},
		{OS: "linux", Arch: "ppc64", Data: []byte("a")},
		{OS: "linux", Arch: "s390x", Data: []byte("a")},
		{OS: "linux", Arch: "loong64", Data: []byte("a")},
		{OS: "freebsd", Arch: "amd64", Data: []byte("a")},
		{OS: "freebsd", Arch: "arm64", Data: []byte("a")},
		{OS: "freebsd", Arch: "riscv64", Data: []byte("a")},
		{OS: "freebsd", Arch: "386", Data: []byte("a")},
		{OS: "freebsd", Arch: "arm", Data: []byte("a")},
		{OS: "openbsd", Arch: "amd64", Data: []byte("a")},
		{OS: "openbsd", Arch: "arm64", Data: []byte("a")},
		{OS: "openbsd", Arch: "riscv64", Data: []byte("a")},
		{OS: "openbsd", Arch: "386", Data: []byte("a")},
		{OS: "openbsd", Arch: "arm", Data: []byte("a")},
		{OS: "netbsd", Arch: "amd64", Data: []byte("a")},
		{OS: "netbsd", Arch: "arm64", Data: []byte("a")},
		{OS: "netbsd", Arch: "386", Data: []byte("a")},
		{OS: "netbsd", Arch: "arm", Data: []byte("a")},
	}, payloads...)
	// All 26+ targets + Windows + BIOS must succeed automatically via the two-stage overflow stub!
	allOut := filepath.Join(t.TempDir(), "all27.com")
	manifest, err := PackToFile(allOut, huge, Options{BIOS: true, Compression: CompressionGzip})
	if err != nil {
		t.Fatalf("PackToFile all targets + Windows + BIOS failed: %v", err)
	}
	if !manifest.HasWindowsPE || !manifest.HasBIOS {
		t.Fatalf("expected HasWindowsPE && HasBIOS, got %+v", manifest)
	}
	if _, err := Verify(allOut); err != nil {
		t.Fatalf("Verify all27.com: %v", err)
	}
	// Verify --go-ape-info works through the two-stage overflow trampoline in /bin/sh!
	if runtime.GOOS != "windows" {
		cmd := exec.Command("/bin/sh", allOut, "--go-ape-info")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "linux/loong64") || !strings.Contains(string(out), "netbsd/arm") {
			t.Fatalf("all27.com --go-ape-info failed: err=%v out=%q", err, out)
		}
	}
}

func TestPackWindowsARM64NativeLoader(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/winarm64\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nimport \"fmt\"\nfunc main(){ fmt.Println(\"winarm64\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	winExe := filepath.Join(dir, "win-arm64.exe")
	wcmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", winExe, ".")
	wcmd.Dir = dir
	wcmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=arm64", "CGO_ENABLED=0", "GOWORK=off")
	if out, err := wcmd.CombinedOutput(); err != nil {
		t.Fatalf("build windows/arm64: %v\n%s", err, out)
	}
	winBytes, err := os.ReadFile(winExe)
	if err != nil {
		t.Fatal(err)
	}

	for _, comp := range []Compression{CompressionCape, CompressionZstd, CompressionLZMA} {
		t.Run(string(comp), func(t *testing.T) {
			outPath := filepath.Join(t.TempDir(), "arm64.com")
			manifest, err := PackToFile(outPath, []Payload{
				{OS: "windows", Arch: "arm64", Data: winBytes},
				{OS: "linux", Arch: "arm64", Data: []byte("\x7fELF-fake-linux-arm64")},
			}, Options{Compression: comp})
			if err != nil {
				t.Fatalf("PackToFile: %v", err)
			}
			if !manifest.HasWindowsPE {
				t.Fatal("expected HasWindowsPE=true")
			}
			raw, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			// Verify the embedded loader PE is an ARM64 PE64 (Machine=0xAA64) and stub contains #z:wa tag.
			pf, err := pe.NewFile(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("pe.NewFile: %v", err)
			}
			defer pf.Close()
			if pf.Machine != pe.IMAGE_FILE_MACHINE_ARM64 {
				t.Fatalf("PE machine = %#x, want ARM64 (%#x)", pf.Machine, pe.IMAGE_FILE_MACHINE_ARM64)
			}
			if !bytes.Contains(raw[:4096], []byte("#z:wa ")) {
				t.Fatal("missing #z:wa stub tag for windows/arm64 loader")
			}
			// Compressed PE must be much smaller than raw Windows ARM64 binary.
			if int64(len(raw)) >= int64(len(winBytes)) {
				t.Fatalf("compressed windows/arm64 APE (%d) not smaller than raw PE (%d)", len(raw), len(winBytes))
			}
			if _, err := Verify(outPath); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			got, err := Extract(outPath, Target{OS: "windows", Arch: "arm64"})
			if err != nil || !bytes.Equal(got, winBytes) {
				t.Fatalf("Extract windows/arm64 mismatch: err=%v len=%d want=%d", err, len(got), len(winBytes))
			}
		})
	}

	// Dual Windows (windows/amd64 + windows/arm64 in the SAME .com):
	// Primary PE is windows/amd64 (0x8664) with both #z:wx and #z:wa tags in the stub.
	winX64Exe := filepath.Join(dir, "win-amd64.exe")
	wcmd2 := exec.Command("go", "build", "-ldflags=-s -w", "-o", winX64Exe, ".")
	wcmd2.Dir = dir
	wcmd2.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off")
	if out, err := wcmd2.CombinedOutput(); err != nil {
		t.Fatalf("build windows/amd64: %v\n%s", err, out)
	}
	winX64Bytes, err := os.ReadFile(winX64Exe)
	if err != nil {
		t.Fatal(err)
	}
	dualPath := filepath.Join(t.TempDir(), "dual-win.com")
	if _, err := PackToFile(dualPath, []Payload{
		{OS: "windows", Arch: "amd64", Data: winX64Bytes},
		{OS: "windows", Arch: "arm64", Data: winBytes},
		{OS: "linux", Arch: "arm64", Data: []byte("\x7fELF-fake-linux-arm64")},
	}, Options{Compression: CompressionCape, CompressionLevel: 1}); err != nil {
		t.Fatalf("PackToFile dual windows: %v", err)
	}
	dualRaw, err := os.ReadFile(dualPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(dualRaw[:4096], []byte("#z:wx ")) || !bytes.Contains(dualRaw[:4096], []byte("#z:wa ")) {
		t.Fatal("dual Windows APE missing #z:wx or #z:wa stub tags")
	}
	if _, err := Verify(dualPath); err != nil {
		t.Fatalf("Verify dual windows: %v", err)
	}
	if got, err := Extract(dualPath, Target{OS: "windows", Arch: "amd64"}); err != nil || !bytes.Equal(got, winX64Bytes) {
		t.Fatalf("Extract dual windows/amd64 mismatch: %v", err)
	}
	if got, err := Extract(dualPath, Target{OS: "windows", Arch: "arm64"}); err != nil || !bytes.Equal(got, winBytes) {
		t.Fatalf("Extract dual windows/arm64 mismatch: %v", err)
	}
}

func TestCapeCompressionLevelsAndDeterminism(t *testing.T) {
	// Synthesize realistic repetitive executable-like payload (~96 KiB).
	payload := make([]byte, 96<<10)
	for i := range payload {
		payload[i] = byte((i*31 + (i >> 6) + (i & 3)) & 0xff)
	}
	copy(payload[0:4], "FAKE")

	if lvl, err := ParseCompressionLevel("fast"); err != nil || lvl != 1 {
		t.Fatalf("ParseCompressionLevel(fast) = %d, %v", lvl, err)
	}
	if lvl, err := ParseCompressionLevel("default"); err != nil || lvl != 2 {
		t.Fatalf("ParseCompressionLevel(default) = %d, %v", lvl, err)
	}
	if lvl, err := ParseCompressionLevel("best"); err != nil || lvl != 3 {
		t.Fatalf("ParseCompressionLevel(best) = %d, %v", lvl, err)
	}
	if _, err := ParseCompressionLevel("ultra"); err == nil {
		t.Fatal("expected error for invalid level")
	}

	for _, lvl := range []int{1, 2, 3} {
		out1, _, err := Pack([]Payload{
			{OS: "linux", Arch: "amd64", Data: payload},
		}, Options{
			Compression:      CompressionCape,
			CompressionLevel: lvl,
			ExtraAssets:      []Asset{{Path: "a.txt", Data: []byte("hello")}},
		})
		if err != nil {
			t.Fatalf("Pack level %d: %v", lvl, err)
		}
		out2, _, err := Pack([]Payload{
			{OS: "linux", Arch: "amd64", Data: payload},
		}, Options{
			Compression:      CompressionCape,
			CompressionLevel: lvl,
			ExtraAssets:      []Asset{{Path: "a.txt", Data: []byte("hello")}},
		})
		if err != nil {
			t.Fatalf("Pack level %d (2nd): %v", lvl, err)
		}
		if !bytes.Equal(out1, out2) {
			t.Fatalf("Pack level %d is not byte-for-byte deterministic", lvl)
		}
		p := filepath.Join(t.TempDir(), "lvl.com")
		if err := os.WriteFile(p, out1, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(p); err != nil {
			t.Fatalf("Verify level %d: %v", lvl, err)
		}
	}
}
