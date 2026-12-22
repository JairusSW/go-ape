// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 go-ape authors and contributors

package ape

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// TestAdversarialPERelocateNoPanic feeds crafted/malformed PE32+ headers into relocatePE
// to catch uint32 overflow, slice out-of-bounds, and malformed directory panics.
func TestAdversarialPERelocateNoPanic(t *testing.T) {
	stub := make([]byte, 128)
	copy(stub, "MZqHpF='test'")

	// 1. Crafted PE32+ with DebugDirectory whose rawPtr + offset wraps uint32!
	buf := make([]byte, 4096)
	buf[0], buf[1] = 'M', 'Z'
	peOff := uint32(0x80)
	binary.LittleEndian.PutUint32(buf[0x3C:0x40], peOff)
	copy(buf[peOff:peOff+4], "PE\x00\x00")
	coffOff := peOff + 4
	binary.LittleEndian.PutUint16(buf[coffOff+2:coffOff+4], 1)     // NumberOfSections = 1
	binary.LittleEndian.PutUint16(buf[coffOff+16:coffOff+18], 240) // SizeOfOptionalHeader = 240
	binary.LittleEndian.PutUint16(buf[coffOff+18:coffOff+20], 0x0002)
	optOff := coffOff + 20
	binary.LittleEndian.PutUint16(buf[optOff:optOff+2], pe32PlusMagic)
	binary.LittleEndian.PutUint32(buf[optOff+16:optOff+20], 0x1000) // EntryPoint
	binary.LittleEndian.PutUint32(buf[optOff+32:optOff+36], 0x1000) // SectionAlignment
	binary.LittleEndian.PutUint32(buf[optOff+36:optOff+40], 0x200)  // FileAlignment
	binary.LittleEndian.PutUint32(buf[optOff+60:optOff+64], 0x200)  // SizeOfHeaders
	binary.LittleEndian.PutUint32(buf[optOff+108:optOff+112], 16)   // NumberOfRvaAndSizes
	// Debug data directory (index 6): RVA = 0x1000, Size = 0x100
	dbgDir := optOff + 112 + 6*8
	binary.LittleEndian.PutUint32(buf[dbgDir:dbgDir+4], 0x1000)
	binary.LittleEndian.PutUint32(buf[dbgDir+4:dbgDir+8], 0x100)
	// Section 0: VSize=0x1000, VAddr=0x1000, RawSize=0x200, RawPtr=0xFFFFFFF0 (triggers uint32 wrap!)
	secOff := optOff + 240
	copy(buf[secOff:secOff+5], ".text")
	binary.LittleEndian.PutUint32(buf[secOff+8:secOff+12], 0x1000)
	binary.LittleEndian.PutUint32(buf[secOff+12:secOff+16], 0x1000)
	binary.LittleEndian.PutUint32(buf[secOff+16:secOff+20], 0x200)
	binary.LittleEndian.PutUint32(buf[secOff+20:secOff+24], 0xFFFFFFF0)

	// Must return an error, NOT panic!
	if _, _, _, err := relocatePE(buf, stub); err == nil {
		t.Fatal("expected error for overflowed RawPtr PE")
	}

	// 2. Same but with RawPtr = 0x400 and huge DebugDirectory Size = 0xFFFFFFFF (wraps i*28).
	binary.LittleEndian.PutUint32(buf[secOff+20:secOff+24], 0x400)
	binary.LittleEndian.PutUint32(buf[dbgDir+4:dbgDir+8], 0xFFFFFFFF)
	_, _, _, _ = relocatePE(buf, stub) // must not panic or hang

	// 3. Truncated/garbage inputs of every length 0..256.
	for n := 0; n <= 256; n++ {
		_, _, _, _ = relocatePE(buf[:n], stub)
	}
}

// TestAdversarialGzipBombRejectedWithoutOOM ensures Verify rejects a gzip bomb
// whose decompressed size far exceeds manifest UncompressedSize without OOMing.
func TestAdversarialGzipBombRejectedWithoutOOM(t *testing.T) {
	// Build a 10 MiB zero-filled gzip stream (~10 KiB compressed) but claim UncompressedSize=16.
	var gzBuf bytes.Buffer
	gw, _ := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	zeros := make([]byte, 64*1024)
	for i := 0; i < 160; i++ { // 10 MiB
		_, _ = gw.Write(zeros)
	}
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()

	// Craft a minimal APE with this gzip entry claiming UncompressedSize=16.
	var out bytes.Buffer
	out.WriteString("MZqHpF='bomb'\n")
	zw := zip.NewWriter(&out)
	zw.SetOffset(int64(out.Len()))
	_ = zw.Flush()
	localStart := out.Len()
	fh := &zip.FileHeader{Name: ".go-ape/linux-amd64.gz", Method: zip.Store}
	w, err := zw.CreateHeader(fh)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(gzBytes)
	_ = zw.Flush()
	raw := out.Bytes()
	nameLen := int(binary.LittleEndian.Uint16(raw[localStart+26 : localStart+28]))
	extraLen := int(binary.LittleEndian.Uint16(raw[localStart+28 : localStart+30]))
	dataOff := int64(localStart + 30 + nameLen + extraLen)

	m := Manifest{
		Format:      FormatVersion,
		Compression: CompressionGzip,
		Entries: []ManifestEntry{{
			OS:               "linux",
			Arch:             "amd64",
			Role:             "unix",
			ZipPath:          ".go-ape/linux-amd64.gz",
			Offset:           dataOff,
			CompressedSize:   int64(len(gzBytes)),
			UncompressedSize: 16,
			Compression:      CompressionGzip,
			SHA256:           strings.Repeat("0", 64),
		}},
	}
	mb, _ := json.Marshal(m)
	mw, _ := zw.Create(ManifestZipPath)
	_, _ = mw.Write(mb)
	_ = zw.Close()

	p := filepath.Join(t.TempDir(), "bomb.com")
	if err := os.WriteFile(p, out.Bytes(), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(p); err == nil {
		t.Fatal("expected Verify to reject gzip bomb")
	}
}

// TestAdversarialShellEdgeCasesAndConcurrentAutoAssimilate stresses:
// - Tricky CLI args (-n, -e, !, (, =, empty string)
// - Filenames with leading hyphen (-app.com) and single quotes (a'b.com)
// - 16-way concurrent --auto-assimilate race condition
func TestAdversarialShellEdgeCasesAndConcurrentAutoAssimilate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub test")
	}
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
func main() { fmt.Println("ARGS:" + strings.Join(os.Args[1:], "|")) }
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/adv\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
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

	// 1. Tricky CLI args and tricky filenames (-dash.com, single'quote.com).
	for _, fname := range []string{"-dash.com", "single'quote.com"} {
		appPath := filepath.Join(dir, fname)
		if _, err := PackToFile(appPath, []Payload{{OS: runtime.GOOS, Arch: runtime.GOARCH, Data: hostBytes}}, Options{}); err != nil {
			t.Fatalf("PackToFile(%s): %v", fname, err)
		}
		cacheDir := filepath.Join(t.TempDir(), "cache")
		env := append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir)
		for _, arg := range []string{"!", "(", "=", "-n", "-e", "", "a b; echo pwned"} {
			cmd := exec.Command("/bin/sh", appPath, arg, "tail")
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			want := "ARGS:" + arg + "|tail"
			if err != nil || strings.TrimSpace(string(out)) != want {
				t.Fatalf("fname=%q arg=%q: err=%v out=%q want=%q", fname, arg, err, out, want)
			}
		}
	}

	// 2. 16-way concurrent --auto-assimilate race test!
	raceDir := filepath.Join(dir, "race")
	if err := os.MkdirAll(raceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	racePath := filepath.Join(raceDir, "race-auto.com")
	if _, err := PackToFile(racePath, []Payload{{OS: runtime.GOOS, Arch: runtime.GOARCH, Data: hostBytes}}, Options{AutoAssimilate: true}); err != nil {
		t.Fatalf("PackToFile race-auto: %v", err)
	}
	raceCache := filepath.Join(t.TempDir(), "race-cache")
	raceEnv := append(os.Environ(), "GOAPE_CACHE_DIR="+raceCache, "LC_ALL=C")

	const workers = 16
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			arg := fmt.Sprintf("w%d", id)
			want := "ARGS:" + arg
			var out []byte
			var err error
			for attempt := 0; attempt < 2; attempt++ {
				cmd := exec.Command("/bin/sh", "-c", `"$1" "$2"`, "_", racePath, arg)
				cmd.Env = raceEnv
				out, err = cmd.CombinedOutput()
				if err == nil && strings.TrimSpace(string(out)) == want {
					return
				}
				// The outer shell can get ENOEXEC for the APE and then reopen the
				// replacement ELF or Mach-O as shell input. Retry only if the
				// expected native file has already replaced the APE.
				diagnostic := string(out)
				outerError := strings.Contains(diagnostic, racePath+":") &&
					(strings.Contains(diagnostic, "cannot execute binary file") ||
						strings.Contains(diagnostic, "Exec format error") ||
						strings.Contains(diagnostic, "Syntax error:"))
				if attempt == 0 && outerError {
					if current, readErr := os.ReadFile(racePath); readErr == nil && bytes.Equal(current, hostBytes) {
						continue
					}
				}
				break
			}
			errCh <- fmt.Errorf("worker %d: err=%v out=%q want=%q", id, err, out, want)
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	// Verify racePath is assimilated to the exact native binary with zero leftover temp files.
	after, err := os.ReadFile(racePath)
	if err != nil || !bytes.Equal(after, hostBytes) {
		t.Fatalf("post-race binary mismatch: err=%v len=%d want=%d", err, len(after), len(hostBytes))
	}
	entries, err := os.ReadDir(raceDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "race-auto.com" {
		t.Fatalf("unexpected leftover files in raceDir: %v, %v", entries, err)
	}
}

// TestBIOSOnlyAndWindowsOnlyPackVerify tests minimal single-role APE edge cases
// and verifies that tampered extra assets are caught by Verify.
func TestBIOSOnlyAndWindowsOnlyPackVerify(t *testing.T) {
	biosPath := filepath.Join(t.TempDir(), "bios-only.com")
	m, err := PackToFile(biosPath, nil, Options{
		BIOS:        true,
		BIOSMessage: "hello bios\r\n",
		ExtraAssets: []Asset{{Path: "cfg/app.txt", Data: bytes.Repeat([]byte("asset-integrity-check-"), 16)}},
	})
	if err != nil {
		t.Fatalf("PackToFile BIOS-only: %v", err)
	}
	if !m.HasBIOS || m.HasWindowsPE || len(m.Entries) != 1 {
		t.Fatalf("unexpected BIOS-only manifest: %+v", m)
	}
	if _, err := Verify(biosPath); err != nil {
		t.Fatalf("Verify BIOS-only: %v", err)
	}

	// Corrupt a byte inside the extra asset's zip data and confirm Verify rejects it.
	raw, err := os.ReadFile(biosPath)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name == "cfg/app.txt" {
			off, err := f.DataOffset()
			if err != nil {
				t.Fatal(err)
			}
			tampered := append([]byte(nil), raw...)
			tampered[off] ^= 0xFF
			tp := filepath.Join(t.TempDir(), "tampered-asset.com")
			if err := os.WriteFile(tp, tampered, 0o755); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(tp); err == nil {
				t.Fatal("expected Verify to reject tampered extra asset")
			}
		}
	}
}

// TestLinuxARM64LoaderPageAlignment64K ensures embedded linux/arm64 native loaders
// never place two PT_LOAD segments within the same 64 KiB page (which would crash
// on 16 KiB Raspberry Pi 5 / Asahi Linux and 64 KiB RHEL/Graviton kernels).
func TestLinuxARM64LoaderPageAlignment64K(t *testing.T) {
	for _, tc := range []struct {
		name string
		gz   []byte
	}{
		{"linux_arm64_zstd", linuxARM64LoaderGZ},
		{"linux_arm64_lzma", linuxARM64LZMALoaderGZ},
	} {
		raw, err := gunzipBytes(tc.gz)
		if err != nil {
			t.Fatalf("%s gunzip: %v", tc.name, err)
		}
		ef, err := elf.NewFile(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("%s elf.NewFile: %v", tc.name, err)
		}
		var loads []*elf.Prog
		for _, p := range ef.Progs {
			if p.Type == elf.PT_LOAD {
				loads = append(loads, p)
			}
		}
		const page64k = uint64(65536)
		for i := 0; i < len(loads); i++ {
			loA := loads[i].Vaddr &^ (page64k - 1)
			hiA := (loads[i].Vaddr + loads[i].Memsz + page64k - 1) &^ (page64k - 1)
			for j := i + 1; j < len(loads); j++ {
				loB := loads[j].Vaddr &^ (page64k - 1)
				hiB := (loads[j].Vaddr + loads[j].Memsz + page64k - 1) &^ (page64k - 1)
				if !(hiA <= loB || loA >= hiB) {
					t.Fatalf("%s: PT_LOAD[%d] (%#x..%#x) and PT_LOAD[%d] (%#x..%#x) collide on 64 KiB page boundary",
						tc.name, i, loads[i].Vaddr, loads[i].Vaddr+loads[i].Memsz, j, loads[j].Vaddr, loads[j].Vaddr+loads[j].Memsz)
				}
			}
		}
		_ = ef.Close()
	}
}

// TestCorruptLZMAAndEXDiffRejectCleanly checks that crafted/truncated LZMA1, GLZM,
// and GXDF streams return errors cleanly without panicking or allocating huge buffers.
func TestCorruptLZMAAndEXDiffRejectCleanly(t *testing.T) {
	// 1. Truncated 5-byte zero LZMA1 stream must not silently decode to zeros.
	if _, err := lzma1DecodeRaw([]byte{0, 0, 0, 0, 0}, 1024, lzmaPropByte); err == nil {
		t.Fatal("expected truncated 5-byte LZMA1 stream to fail")
	}

	// 2. Crafted GLZM claiming huge rawLen with sizeHint=0 must fail without OOM.
	var glzm [glzmHeaderSize + glzmEntrySize + 5]byte
	binary.LittleEndian.PutUint32(glzm[0:4], glzmMagic)
	binary.LittleEndian.PutUint32(glzm[4:8], 1)
	binary.LittleEndian.PutUint32(glzm[8:12], 5)
	binary.LittleEndian.PutUint32(glzm[12:16], 0x7FFFFFFF)
	binary.LittleEndian.PutUint32(glzm[16:20], lzmaPropByte)
	if _, err := decompressLZMA(glzm[:], 0); err == nil {
		t.Fatal("expected oversized GLZM with sizeHint=0 to fail")
	}

	// 3. Overlapping GXDF chunks must fail contiguity check.
	var gxdf [gxdfHeaderSize * 2]byte
	for _, base := range []int{0, gxdfHeaderSize} {
		binary.LittleEndian.PutUint32(gxdf[base:base+4], gxdfMagic)
		binary.LittleEndian.PutUint32(gxdf[base+4:base+8], 0) // overlapping outOff=0
		binary.LittleEndian.PutUint32(gxdf[base+8:base+12], 0)
	}
	if _, err := applyEXDiffStream(gxdf[:], []byte{1, 2, 3, 4}, 16); err == nil {
		t.Fatal("expected overlapping/incomplete GXDF stream to fail")
	}

	// 4. Huge rawSize in applyEXDiffStream must fail without OOM.
	if _, err := applyEXDiffStream(nil, nil, 1<<40); err == nil {
		t.Fatal("expected huge rawSize in applyEXDiffStream to fail")
	}
}

// TestRosetta2DarwinAMD64AssimilateOnARM64 verifies that on Apple Silicon, the universal
// Darwin loader's #z:dx fallback applies x86-64 BCJ decode (not ARM64 BCJ decode!),
// producing a byte-for-byte identical darwin/amd64 Mach-O executable.
func TestRosetta2DarwinAMD64AssimilateOnARM64(t *testing.T) {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" {
		t.Skip("apple silicon macOS only")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not found")
	}
	td := t.TempDir()
	src := filepath.Join(td, "main.go")
	if err := os.WriteFile(src, []byte("package main\nimport \"fmt\"\nfunc main(){ fmt.Println(\"rosetta-ok\") }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(td, "go.mod"), []byte("module rosettatest\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	x64Bin := filepath.Join(td, "darwin-amd64")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-s -w", "-o", x64Bin, ".")
	cmd.Dir = td
	cmd.Env = append(os.Environ(), "GOOS=darwin", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build darwin/amd64: %v\n%s", err, out)
	}
	wantBytes, err := os.ReadFile(x64Bin)
	if err != nil {
		t.Fatal(err)
	}

	for _, comp := range []Compression{CompressionCape, CompressionLZMA, CompressionZstd} {
		apePath := filepath.Join(td, "rosetta-"+string(comp)+".com")
		if _, err := PackToFile(apePath, []Payload{{OS: "darwin", Arch: "amd64", Data: wantBytes}}, Options{Compression: comp}); err != nil {
			t.Fatalf("PackToFile(%s): %v", comp, err)
		}
		cacheDir := filepath.Join(td, "cache-"+string(comp))
		assimilateCmd := exec.Command("/bin/sh", apePath, "--assimilate")
		assimilateCmd.Env = append(os.Environ(), "GOAPE_CACHE_DIR="+cacheDir)
		if out, err := assimilateCmd.CombinedOutput(); err != nil {
			t.Fatalf("--assimilate (%s) failed: %v\n%s", comp, err, out)
		}
		gotBytes, err := os.ReadFile(apePath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Fatalf("Rosetta 2 darwin/amd64 (%s) assimilated bytes mismatch (len %d vs %d) — BCJ ISA mismatch!", comp, len(gotBytes), len(wantBytes))
		}
	}
}
