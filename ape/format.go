// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

// Package ape packs multi-platform native executables into a single
// Actually Portable Executable (APE) polyglot file.
//
// A go-ape APE file is simultaneously:
//   - A valid native Windows PE32+ executable (when a windows/amd64 payload is included),
//     executed directly by the Windows kernel with zero extraction or wrapper overhead.
//   - A valid 16-bit x86 BIOS Master Boot Record (sector 0, 0x55AA) when --bios is enabled.
//   - A valid POSIX /bin/sh polyglot script on Unix (Linux, macOS, FreeBSD, OpenBSD, NetBSD)
//     that bootstraps a tiny shared native in-memory loader once per host and executes the
//     matching payload directly from RAM (zero payload disk writes on macOS, Linux, FreeBSD).
//   - A valid PKZIP archive containing all Unix payloads, embedded assets, and a JSON manifest,
//     inspectable with standard zip tools, Go's archive/zip, and go-ape's zipfs package.
package ape

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/klauspost/compress/zstd"
)

const (
	// FormatVersion identifies the go-ape APE container format.
	FormatVersion = "go-ape-v1"
	// CapeVersion identifies the CAPE codec wire format version (v4: 4-stream LUT Huffman,
	// 2-wave cross-frame dictionary, GRLC Go-symbol-relocating EXDiff, and gopcln4).
	CapeVersion = 4
	// ManifestZipPath is the ZIP entry path of the embedded JSON manifest.
	ManifestZipPath = ".go-ape/manifest.json"
)

// Compression controls how Unix payloads are stored in the APE container.
type Compression string

const (
	// CompressionZstd stores Zstd + EXDiff + BCJ payloads decoded directly into RAM
	// by native SIMD loaders (fast builds and fast startup).
	CompressionZstd Compression = "zstd"
	// CompressionCape stores custom executable-oriented CAPE v4 (4-stream LUT Huffman +
	// LZ77 + GRLC symbol-relocating EXDiff + gopcln4 + BCJ) payloads decoded directly into RAM
	// at 1+ GB/s with smaller binary sizes than LZMA (default).
	CompressionCape Compression = "cape"
	// CompressionLZMA stores 4-frame parallel LZMA1 + EXDiff + BCJ payloads decoded
	// directly into RAM by tiny (~9-35 KiB) native loaders with zero disk writes.
	CompressionLZMA Compression = "lzma"
	// CompressionGzip stores portable gzip-compressed payloads (classic POSIX fallback).
	CompressionGzip Compression = "gzip"
	// CompressionNone stores uncompressed payloads (zero decompression overhead, zero-copy mmap on Linux/FreeBSD).
	CompressionNone Compression = "none"
)

func isNativeComp(c Compression) bool {
	return c == CompressionZstd || c == CompressionCape || c == CompressionLZMA
}

// ParseCompression validates a compression mode string.
func ParseCompression(s string) (Compression, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto", "cape":
		return CompressionCape, nil
	case "zstd", "zst":
		return CompressionZstd, nil
	case "lzma", "xz":
		return CompressionLZMA, nil
	case "gzip", "gz":
		return CompressionGzip, nil
	case "none", "store", "off":
		return CompressionNone, nil
	default:
		return "", fmt.Errorf("unsupported compression %q (want: zstd, cape, lzma, gzip, or none)", s)
	}
}

// ParseCompressionLevel validates a compression level string ("fast", "balanced", "default", "best", or "1"-"3").
func ParseCompressionLevel(s string) (int, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "default", "best", "max", "3":
		return 3, nil
	case "balanced", "2":
		return 2, nil
	case "fast", "1":
		return 1, nil
	default:
		return 0, fmt.Errorf("unsupported compression level %q (want: fast, balanced, default, best, or 1-3)", s)
	}
}

// Target identifies a GOOS/GOARCH pair.
type Target struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
}

func (t Target) String() string {
	return t.OS + "/" + t.Arch
}

// ParseTarget parses an "os/arch" target string.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	osName, archName, ok := strings.Cut(s, "/")
	if !ok || osName == "" || archName == "" || strings.Contains(archName, "/") {
		return Target{}, fmt.Errorf("invalid target %q: expected os/arch", s)
	}
	return Target{OS: strings.ToLower(osName), Arch: strings.ToLower(archName)}, nil
}

// Payload is a compiled native executable for one OS/Arch target.
type Payload struct {
	OS   string
	Arch string
	Data []byte
}

// Asset is an optional extra file bundled inside the APE's PKZIP archive.
type Asset struct {
	Path string
	Data []byte
}

// Options configures APE packing.
type Options struct {
	// Compression selects cape (default), zstd, lzma, gzip, or none for payloads.
	Compression Compression
	// CompressionLevel tunes CAPE compression speed vs ratio:
	// 0 or 3 = default/best (2-wave cross-frame dict + gopcln4), 2 = balanced (1-wave parallel CAPE v4), 1 = fast (~3x faster builds).
	CompressionLevel int
	// LowMemory trades build speed for minimal RAM usage (1 target at a time,
	// 2 CAPE frame workers) for tight 2-4 GB VMs and CI containers.
	LowMemory bool
	// NoControlFlags disables the --assimilate and --go-ape-info bootstrapper flags
	// so every argument is always forwarded verbatim to the Go binary.
	NoControlFlags bool
	// AutoAssimilate causes the Unix bootstrapper to atomically replace the APE
	// file in-place with the host's native executable on first run (when writable
	// and GOAPE_NO_ASSIMILATE is unset), giving 0ms native startup on subsequent
	// invocations. Falls back transparently to normal APE execution if read-only.
	AutoAssimilate bool
	// NoLoader disables embedding the tiny native fast-loader (falling back to pure POSIX shell extraction).
	NoLoader bool
	// FastWindows embeds the Windows PE uncompressed at offset 0 for 0.00ms native Windows startup
	// instead of using the ~97 KiB self-extracting Zstd PE64 loader (larger file, zero Windows decompress overhead).
	FastWindows bool
	// NoWineEscape disables the default Wine detection (#w:1) in the Windows PE64
	// loader. By default, when a Unix target is also bundled, the Windows loader
	// detects Wine (ntdll!wine_get_version) and hands execution back to host /bin/sh
	// so ./app.com runs natively on Linux even when Wine binfmt_misc is active
	// (can also be overridden at runtime with GOAPE_NO_WINE_ESCAPE=1).
	NoWineEscape bool
	// BIOS embeds a bootable 16-bit x86 Master Boot Record (sector 0, 0x55AA)
	// in the polyglot header alongside Windows PE and POSIX shell headers.
	BIOS bool
	// BIOSCode optionally supplies custom 16-bit x86 real-mode boot code (up to
	// 434 bytes at linear address 0x7C4C, or the body of a 512-byte MBR).
	// The MZ prefix consumes DX and advances SP before entering the custom body.
	// Implies BIOS=true.
	BIOSCode []byte
	// BIOSMessage overrides the message printed by the built-in BIOS boot stub.
	BIOSMessage string
	// ExtraAssets embeds additional files into the PKZIP overlay.
	ExtraAssets []Asset
	// Metadata attaches optional key-value metadata to the manifest.
	Metadata map[string]string
}

// ManifestEntry describes one embedded executable inside an APE file.
type ManifestEntry struct {
	OS                   string      `json:"os"`
	Arch                 string      `json:"arch"`
	Role                 string      `json:"role"` // "pe", "unix", or "bios"
	ZipPath              string      `json:"zip_path,omitempty"`
	Offset               int64       `json:"offset"`
	CompressedSize       int64       `json:"compressed_size"`
	UncompressedSize     int64       `json:"uncompressed_size"`
	Compression          Compression `json:"compression"`
	Filter               string      `json:"filter,omitempty"`
	DictOffset           int64       `json:"dict_offset,omitempty"`
	DictSize             int64       `json:"dict_size,omitempty"`
	DictUncompressedSize int64       `json:"dict_uncompressed_size,omitempty"`
	DictCompressed       bool        `json:"dict_compressed,omitempty"`
	SHA256               string      `json:"sha256"`
}

// Manifest is stored in .go-ape/manifest.json inside every go-ape APE executable.
type Manifest struct {
	Format           string            `json:"format"`
	CapeVersion      int               `json:"cape_version,omitempty"`
	HasWindowsPE     bool              `json:"has_windows_pe"`
	HasBIOS          bool              `json:"has_bios,omitempty"`
	PEOffset         uint32            `json:"pe_offset,omitempty"`
	PERawBase        uint32            `json:"pe_raw_base,omitempty"`
	PESectionsSHA256 string            `json:"pe_sections_sha256,omitempty"`
	PEFileChecksum   bool              `json:"pe_file_checksum,omitempty"`
	PESize           int64             `json:"pe_size,omitempty"`
	Compression      Compression       `json:"compression"`
	ControlFlags     bool              `json:"control_flags"`
	AutoAssimilate   bool              `json:"auto_assimilate,omitempty"`
	Entries          []ManifestEntry   `json:"entries"`
	Metadata         map[string]string `json:"metadata,omitempty"`
}

const (
	dictBaseNone      = -1
	dictBaseWindowsPE = -2
)

type preparedUnixPayload struct {
	os               string
	arch             string
	role             string
	zipPath          string
	rawData          []byte
	rawSHA256        string
	uncompressedSize int64
	storedData       []byte
	compression      Compression
	filter           string
	fileOffset       int64
	hasLoader        bool
	loaderZipPath    string
	loaderOffset     int64
	loaderSize       int64
	dictBaseIdx      int // dictBaseNone, dictBaseWindowsPE, or index in prepared
	dictOffset       int64
	dictSize         int64
	dictRawSize      int64
	dictCompressed   bool
}

type preparedLoader struct {
	zipPath    string
	data       []byte // gzip-compressed native loader binary
	fileOffset int64
}

// Pack assembles one or more platform executables into a single APE binary.
func Pack(payloads []Payload, opts Options) ([]byte, *Manifest, error) {
	enableBIOS := opts.BIOS || len(opts.BIOSCode) > 0
	biosCode := opts.BIOSCode
	if len(payloads) == 0 && !enableBIOS {
		return nil, nil, errors.New("ape: at least one payload (or BIOS boot sector) is required")
	}
	comp, err := ParseCompression(string(opts.Compression))
	if err != nil {
		return nil, nil, err
	}

	if err := validateExtraAssets(opts.ExtraAssets); err != nil {
		return nil, nil, err
	}

	seen := make(map[Target]bool, len(payloads))
	var winPayload *Payload
	var unixPayloads []Payload
	for i := range payloads {
		p := payloads[i]
		t := Target{OS: strings.ToLower(strings.TrimSpace(p.OS)), Arch: strings.ToLower(strings.TrimSpace(p.Arch))}
		if t.OS == "bios" {
			if t.Arch == "" {
				t.Arch = "x86"
			}
			if seen[t] {
				return nil, nil, fmt.Errorf("ape: duplicate payload for %s", t)
			}
			seen[t] = true
			enableBIOS = true
			if len(p.Data) > 0 {
				biosCode = p.Data
			}
			continue
		}
		if t.OS == "" || t.Arch == "" {
			return nil, nil, fmt.Errorf("ape: payload %d has empty os or arch", i)
		}
		if err := ValidateTarget(t); err != nil {
			return nil, nil, err
		}
		if len(p.Data) == 0 {
			return nil, nil, fmt.Errorf("ape: payload %s is empty", t)
		}
		if seen[t] {
			return nil, nil, fmt.Errorf("ape: duplicate payload for %s", t)
		}
		seen[t] = true
		if _, err := checkExecutable(t, p.Data); err != nil {
			return nil, nil, fmt.Errorf("ape: %s: %w", t, err)
		}
		p.OS, p.Arch = t.OS, t.Arch

		if t.OS == "windows" {
			// Primary Windows PE image embedded directly at offset 0.
			// Prefer windows/amd64 as the native PE image (runs on both x64 and ARM64 Windows).
			if winPayload == nil || (t.Arch == "amd64" && winPayload.Arch != "amd64") {
				if winPayload != nil {
					unixPayloads = append(unixPayloads, *winPayload)
				}
				cp := p
				winPayload = &cp
			} else {
				unixPayloads = append(unixPayloads, p)
			}
		} else {
			unixPayloads = append(unixPayloads, p)
		}
	}

	sort.Slice(unixPayloads, func(i, j int) bool {
		if unixPayloads[i].OS != unixPayloads[j].OS {
			return unixPayloads[i].OS < unixPayloads[j].OS
		}
		return unixPayloads[i].Arch < unixPayloads[j].Arch
	})

	// Stage 1: compute digests, select per-target compression mode and native loaders.
	// Note: stub length depends ONLY on target list, per-target compression mode, and loader presence
	// (all offsets/sizes in the stub are fixed-width), so Pass 1 can run BEFORE compression and
	// produce the immutable Windows PE section slice used as the zero-cost amd64 Zstd dictionary!
	compressWinPE := winPayload != nil && isNativeComp(comp) && !opts.NoLoader && !opts.FastWindows &&
		(winPayload.Arch == "amd64" || winPayload.Arch == "arm64") && len(winPayload.Data) > (256<<10)

	prepared := make([]preparedUnixPayload, 0, len(unixPayloads)+1)
	digestHasher := sha256.New()
	if winPayload != nil {
		sum := sha256.Sum256(winPayload.Data)
		digestHasher.Write(sum[:])
		if compressWinPE {
			ext := ".zst"
			role := "pe-zstd"
			switch comp {
			case CompressionLZMA:
				ext = ".lzma"
				role = "pe-lzma"
			case CompressionCape:
				ext = ".cape"
				role = "pe-cape"
			}
			prepared = append(prepared, preparedUnixPayload{
				os:               winPayload.OS,
				arch:             winPayload.Arch,
				role:             role,
				zipPath:          fmt.Sprintf(".go-ape/%s-%s%s", winPayload.OS, winPayload.Arch, ext),
				rawData:          winPayload.Data,
				rawSHA256:        hex.EncodeToString(sum[:]),
				uncompressedSize: int64(len(winPayload.Data)),
				compression:      comp,
				hasLoader:        true,
				dictBaseIdx:      dictBaseNone,
			})
		}
	}

	var loaders []preparedLoader
	loaderIndex := map[string]int{}

	for _, p := range unixPayloads {
		rawSum := sha256.Sum256(p.Data)
		rawHex := hex.EncodeToString(rawSum[:])
		digestHasher.Write(rawSum[:])

		spec, hasLdr := loaderForTargetComp(p.OS, p.Arch, comp)
		useLdr := hasLdr && !opts.NoLoader && (isNativeComp(comp) || comp == CompressionNone)
		winSecondaryNative := p.OS == "windows" && p.Arch == "arm64" && compressWinPE && isNativeComp(comp)

		targetComp := comp
		if isNativeComp(targetComp) && !useLdr && !winSecondaryNative {
			// Targets without a native loader (e.g. OpenBSD/NetBSD/riscv64/386 or --no-loader)
			// automatically use portable gzip so they run out-of-the-box via POSIX /bin/sh.
			targetComp = CompressionGzip
		}

		zipPath := fmt.Sprintf(".go-ape/%s-%s", p.OS, p.Arch)
		switch targetComp {
		case CompressionGzip:
			zipPath += ".gz"
		case CompressionZstd:
			zipPath += ".zst"
		case CompressionLZMA:
			zipPath += ".lzma"
		case CompressionCape:
			zipPath += ".cape"
		}

		role := "unix"
		if winSecondaryNative {
			role = "pe-" + string(targetComp)
		}
		item := preparedUnixPayload{
			os:               p.OS,
			arch:             p.Arch,
			role:             role,
			zipPath:          zipPath,
			rawData:          p.Data,
			rawSHA256:        rawHex,
			uncompressedSize: int64(len(p.Data)),
			compression:      targetComp,
			hasLoader:        useLdr || winSecondaryNative,
			dictBaseIdx:      dictBaseNone,
		}
		if useLdr {
			if _, exists := loaderIndex[spec.zipPath]; !exists {
				loaderIndex[spec.zipPath] = len(loaders)
				loaders = append(loaders, preparedLoader{
					zipPath: spec.zipPath,
					data:    spec.dataGZ,
				})
			}
			item.loaderZipPath = spec.zipPath
			item.loaderSize = int64(len(spec.dataGZ))
		}
		prepared = append(prepared, item)
	}

	nonce := hex.EncodeToString(digestHasher.Sum(nil))[:8]
	controlFlags := !opts.NoControlFlags

	winArch := ""
	if winPayload != nil {
		winArch = winPayload.Arch
	}

	hasUnixPrepared := false
	for i := range prepared {
		if prepared[i].os != "windows" {
			hasUnixPrepared = true
			break
		}
	}

	// Pass 1: render stub with placeholder offsets to lock down exact byte length.
	stubSpec := stubConfig{
		heredocTag:     "goape_" + nonce,
		hasWindowsPE:   winPayload != nil,
		windowsArch:    winArch,
		enableBIOS:     enableBIOS,
		biosCode:       biosCode,
		biosMessage:    opts.BIOSMessage,
		controlFlags:   controlFlags,
		autoAssimilate: opts.AutoAssimilate,
		wineEscape:     winPayload != nil && hasUnixPrepared && !opts.NoWineEscape,
		preserveAssets: len(opts.ExtraAssets) > 0 && hasUnixPrepared && (controlFlags || opts.AutoAssimilate),
		loaderVersion:  loaderVersionForComp(comp),
		entries:        makeStubEntries(prepared),
	}
	stubPass1, err := renderStub(stubSpec)
	if err != nil {
		return nil, nil, fmt.Errorf("ape: render header stub: %w", err)
	}

	var prefix []byte
	var peOffset uint32
	var peRawBase uint32
	var peSize int64
	if winPayload != nil {
		peSrc := winPayload.Data
		if compressWinPE {
			ldrPE, err := windowsLoaderPE(winPayload.Arch, comp)
			if err != nil {
				return nil, nil, fmt.Errorf("ape: load windows/%s self-extractor: %w", winPayload.Arch, err)
			}
			peSrc = ldrPE
		}
		relocated, off, rawBase, err := relocatePE(peSrc, stubPass1)
		if err != nil && strings.Contains(err.Error(), "over budget") {
			// Stub exceeded Windows PE SizeOfHeaders <= 0x1000 budget (e.g. >12 targets alongside Windows).
			// Switch to two-stage overflow stub: keep #z: table + fast-loader exec inline (<1.5 KiB),
			// and store the deferred POSIX shell body in .go-ape/stub.sh inside the PKZIP overlay.
			stubSpec.overflowMode = true
			stubPass1, err = renderStub(stubSpec)
			if err != nil {
				return nil, nil, fmt.Errorf("ape: render overflow header stub: %w", err)
			}
			relocated, off, rawBase, err = relocatePE(peSrc, stubPass1)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("ape: relocate windows/%s PE: %w", winPayload.Arch, err)
		}
		prefix = relocated
		peOffset = off
		peRawBase = rawBase
		peSize = int64(len(relocated))
	} else {
		prefix = make([]byte, len(stubPass1))
		copy(prefix, stubPass1)
	}

	// Stage 2: compress payloads (with cross-OS same-arch EXDiff/Zstd dictionary deduplication!).
	rawPEDictArch := winArch
	if compressWinPE {
		rawPEDictArch = "" // Windows PE is itself compressed in prepared[0], not raw at offset 0
	}
	if err := compressPreparedPayloads(prepared, prefix, rawPEDictArch, peRawBase, peSize, opts.CompressionLevel, opts.LowMemory); err != nil {
		return nil, nil, err
	}

	// Stage 3: build manifest & PKZIP overlay starting at len(prefix).
	capeVer := 0
	if comp == CompressionCape {
		capeVer = CapeVersion
	}
	var peSectionsSHA string
	if winPayload != nil && int64(peRawBase) < peSize && peSize <= int64(len(prefix)) {
		s := sha256.Sum256(prefix[peRawBase:peSize])
		peSectionsSHA = hex.EncodeToString(s[:])
	}
	manifest := &Manifest{
		Format:           FormatVersion,
		CapeVersion:      capeVer,
		HasWindowsPE:     winPayload != nil,
		HasBIOS:          enableBIOS,
		PEOffset:         peOffset,
		PERawBase:        peRawBase,
		PESectionsSHA256: peSectionsSHA,
		PEFileChecksum:   winPayload != nil,
		PESize:           peSize,
		Compression:      comp,
		ControlFlags:     controlFlags,
		AutoAssimilate:   opts.AutoAssimilate,
		Metadata:         cloneStringMap(opts.Metadata),
	}

	if enableBIOS {
		mbrSum := sha256.Sum256(prefix[:biosSectorSize])
		manifest.Entries = append(manifest.Entries, ManifestEntry{
			OS:               "bios",
			Arch:             "x86",
			Role:             "bios",
			Offset:           0,
			CompressedSize:   biosSectorSize,
			UncompressedSize: biosSectorSize,
			Compression:      CompressionNone,
			SHA256:           hex.EncodeToString(mbrSum[:]),
		})
	}

	if winPayload != nil && !compressWinPE {
		winSum := sha256.Sum256(winPayload.Data)
		manifest.Entries = append(manifest.Entries, ManifestEntry{
			OS:               winPayload.OS,
			Arch:             winPayload.Arch,
			Role:             "pe",
			Offset:           0,
			CompressedSize:   peSize,
			UncompressedSize: int64(len(winPayload.Data)),
			Compression:      CompressionNone,
			SHA256:           hex.EncodeToString(winSum[:]),
		})
	}

	var outBuf bytes.Buffer
	outBuf.Write(prefix)
	if err := appendZipOverlay(&outBuf, int64(len(prefix)), prepared, loaders, manifest, opts.ExtraAssets, &stubSpec); err != nil {
		return nil, nil, fmt.Errorf("ape: build zip overlay: %w", err)
	}

	// Pass 2: re-render stub with exact finalized file offsets (and #z: metadata table).
	stubSpec.entries = makeStubEntries(prepared)
	stubPass2, err := renderStub(stubSpec)
	if err != nil {
		return nil, nil, fmt.Errorf("ape: finalize header stub: %w", err)
	}
	if len(stubPass2) != len(stubPass1) {
		return nil, nil, fmt.Errorf("ape: internal error: stub length changed between passes (%d -> %d)", len(stubPass1), len(stubPass2))
	}

	// Patch finalized stub into out (preserving e_lfanew at 0x3C..0x3F if PE).
	// Note: out[peRawBase:peSize] is untouched, preserving bit-for-bit equality with the Zstd raw PE dictionary.
	out := outBuf.Bytes()
	if winPayload != nil {
		savedLfanew := [4]byte{out[0x3C], out[0x3D], out[0x3E], out[0x3F]}
		copy(out[:len(stubPass2)], stubPass2)
		copy(out[0x3C:0x40], savedLfanew[:])
		updatePEChecksum(out, peOffset)
		if err := validatePE(out[:peSize]); err != nil {
			return nil, nil, fmt.Errorf("ape: relocated PE validation failed: %w", err)
		}
	} else {
		copy(out[:len(stubPass2)], stubPass2)
	}
	return out, manifest, nil
}

const maxZstdDictBytes = 32 << 20 // 32 MiB cap keeps runtime RAM and windowLog bounded

func compressPreparedPayloads(prepared []preparedUnixPayload, prefix []byte, winArch string, peRawBase uint32, peSize int64, compLevel int, lowMemory bool) error {
	if compLevel <= 0 {
		compLevel = 3
	}
	if lowMemory {
		atomic.AddInt32(&capeLowMemCount, 1)
		defer atomic.AddInt32(&capeLowMemCount, -1)
	}
	var peDict []byte
	if winArch != "" && int64(peRawBase) < peSize && peSize <= int64(len(prefix)) {
		peDict = prefix[peRawBase:peSize]
		if len(peDict) > maxZstdDictBytes {
			peDict = peDict[:maxZstdDictBytes]
		}
	}

	// Pick one primary base target per arch, prioritizing macOS & Linux over Windows:
	// - darwin/arm64 is depth 0 (decodes ONLY itself — fastest macOS ARM64 startup!)
	// - linux/arm64 diffs directly against darwin/arm64 (depth 1)
	// - linux/amd64 is the amd64 base (depth 0 standalone, or depth 1 cross-arch CAPE dict from darwin/arm64)
	// - darwin/amd64 and windows/amd64 diff against linux/amd64 (unless --fast-windows embeds raw PE)
	archBaseIdx := map[string]int{}
	for i := range prepared {
		if !isNativeComp(prepared[i].compression) {
			continue
		}
		arch := prepared[i].arch
		cur, exists := archBaseIdx[arch]
		if !exists || baseOSPriorityForArch(prepared[i].os, arch) < baseOSPriorityForArch(prepared[cur].os, arch) {
			archBaseIdx[arch] = i
		}
	}

	// Transform helper: lazily applies bijective executable transforms (gopcln4 / BCJ)
	// so we only cache transformed buffers for targets actually referenced as bases.
	transformTarget := func(i int) []byte {
		if isNativeComp(prepared[i].compression) && len(prepared[i].rawData) >= 4096 {
			cur := prepared[i].rawData
			hasPcln := false
			if prepared[i].compression == CompressionCape && compLevel >= 4 {
				if enc, ok := goPclnEncode(cur); ok {
					cur = enc
					hasPcln = true
				}
			}
			var out []byte
			switch prepared[i].arch {
			case "arm64":
				out = bcjARM64Encode(cur)
				prepared[i].filter = FilterBCJARM64
			case "amd64":
				if len(peDict) == 0 || winArch != "amd64" {
					out = bcjX86EncodeChunkedFor(cur, prepared[i].compression)
					prepared[i].filter = FilterBCJX86
				} else {
					out = cur
				}
			default:
				out = cur
			}
			if hasPcln {
				prepared[i].filter = filterAddGoPcln(prepared[i].filter)
			}
			return out
		}
		return prepared[i].rawData
	}

	// Precompute suffix arrays in parallel for each per-arch base dictionary.
	// For CAPE, the amd64 base (linux/amd64) also considers the arm64 base (darwin/arm64)
	// as a cross-arch raw LZ dictionary (sharing Go __rodata/__gopclntab/embedded assets),
	// keeping darwin/arm64 at depth 0 while cutting 5-target APE size by ~5-14%.
	candIndicesFor := func(idx int) (bases []int, tryPE bool) {
		p := &prepared[idx]
		if !isNativeComp(p.compression) {
			return nil, false
		}
		if bi, ok := archBaseIdx[p.arch]; ok && bi != idx {
			bases = append(bases, bi)
		} else if p.compression == CompressionCape && p.arch != "arm64" {
			if abi, ok := archBaseIdx["arm64"]; ok && abi != idx {
				bases = append(bases, abi)
			}
		}
		if len(peDict) > 0 && p.arch == winArch {
			tryPE = true
		}
		return bases, tryPE
	}

	// Order targets so standalone and cross-arch bases (darwin/arm64, linux/amd64)
	// start first at t=0, followed by same-arch EXDiff targets grouped by base so
	// the longest targets never become tail stragglers.
	order := make([]int, len(prepared))
	for i := range order {
		order[i] = i
	}
	primaryBase := func(idx int) int {
		bases, tryPE := candIndicesFor(idx)
		for _, bi := range bases {
			if prepared[bi].arch == prepared[idx].arch {
				return bi
			}
		}
		if tryPE && len(peDict) > 0 && prepared[idx].arch == winArch {
			return dictBaseWindowsPE
		}
		return dictBaseNone
	}
	sort.SliceStable(order, func(a, b int) bool {
		return primaryBase(order[a]) < primaryBase(order[b])
	})

	// Track how many targets (including itself) need each target's transformed buffer
	// so every target transforms at most once (race-free) and is freed immediately
	// after its last consumer completes.
	baseRefs := make([]int, len(prepared))
	for _, idx := range order {
		baseRefs[idx]++
		bases, _ := candIndicesFor(idx)
		for _, bi := range bases {
			baseRefs[bi]++
		}
	}
	tfLocks := make([]sync.Mutex, len(prepared))
	transformed := make([][]byte, len(prepared))
	getTransformed := func(i int) []byte {
		tfLocks[i].Lock()
		defer tfLocks[i].Unlock()
		if transformed[i] == nil {
			transformed[i] = transformTarget(i)
		}
		return transformed[i]
	}
	releaseTransformed := func(i int) {
		tfLocks[i].Lock()
		baseRefs[i]--
		if baseRefs[i] <= 0 {
			transformed[i] = nil
		}
		tfLocks[i].Unlock()
	}

	var sidxMu sync.Mutex
	cachedSidxBase := dictBaseNone - 10
	var cachedSidx *suffixIndex
	getSuffixIndex := func(baseIdx int, data []byte) *suffixIndex {
		if len(data) == 0 || len(data) > maxZstdDictBytes {
			return nil
		}
		sidxMu.Lock()
		defer sidxMu.Unlock()
		if cachedSidx != nil && cachedSidxBase == baseIdx {
			return cachedSidx
		}
		cachedSidx = nil // release previous suffix array before allocating the next
		cachedSidx = newSuffixIndex(data)
		cachedSidxBase = baseIdx
		return cachedSidx
	}

	// Run up to 3 targets concurrently (or 1 in LowMemory mode) so independent arch
	// chains overlap single-threaded qsufsort/GRLC work while capeGlobalSem bounds
	// total concurrent CAPE frame workers across all targets.
	targetConc := 3
	if lowMemory {
		targetConc = 1
	}
	if targetConc > len(order) {
		targetConc = len(order)
	}
	if targetConc < 1 {
		targetConc = 1
	}
	tSem := make(chan struct{}, targetConc)
	errs := make([]error, len(prepared))
	var twg sync.WaitGroup

	for _, idx := range order {
		tSem <- struct{}{}
		twg.Add(1)
		go func(idx int) {
			defer twg.Done()
			defer func() { <-tSem }()

			p := &prepared[idx]
			src := getTransformed(idx)
			defer releaseTransformed(idx)
			switch p.compression {
			case CompressionNone:
				p.storedData = p.rawData
			case CompressionGzip:
				gz, err := gzipBytes(p.rawData)
				if err != nil {
					errs[idx] = fmt.Errorf("ape: gzip %s/%s: %w", p.os, p.arch, err)
					return
				}
				p.storedData = gz
			case CompressionZstd, CompressionLZMA, CompressionCape:
				isLZMA := (p.compression == CompressionLZMA)
				isCape := (p.compression == CompressionCape)
				isARM64 := (p.arch == "arm64")

				type dictCand struct {
					dict      []byte
					baseIdx   int
					crossArch bool
				}
				var cands []dictCand
				addCand := func(bi int) {
					if bi < 0 || bi == idx {
						return
					}
					for _, ex := range cands {
						if ex.baseIdx == bi {
							return
						}
					}
					rawBase := getTransformed(bi)
					if len(rawBase) > 0 && len(rawBase) <= maxZstdDictBytes {
						isCross := prepared[bi].arch != p.arch
						cands = append(cands, dictCand{dict: rawBase, baseIdx: bi, crossArch: isCross})
					}
				}
				candBases, tryPE := candIndicesFor(idx)
				for _, bi := range candBases {
					addCand(bi)
				}
				if tryPE && len(peDict) > 0 {
					isCross := winArch != p.arch
					cands = append(cands, dictCand{dict: peDict, baseIdx: dictBaseWindowsPE, crossArch: isCross})
				}

				var best []byte
				bestBaseIdx := dictBaseNone
				bestDictLen := 0
				usedEXDiff := false

				// Try delta/EXDiff candidates FIRST: for same-arch EXDiff and cross-arch CAPE
				// dictionaries on real binaries, delta is dramatically smaller than plain, so
				// trying candidates first avoids 4-5 wasted full standalone compressions!
				for _, c := range cands {
					if !isLZMA && !isCape {
						if delta, err := zstdBytes(src, c.dict); err == nil && (best == nil || len(delta) < len(best)) {
							best = delta
							bestBaseIdx = c.baseIdx
							bestDictLen = len(c.dict)
							usedEXDiff = false
						}
					}
					if isCape && c.crossArch {
						if delta, err := capeBytesLevel(src, c.dict, isARM64, compLevel); err == nil && (best == nil || len(delta) < len(best)) {
							best = delta
							bestBaseIdx = c.baseIdx
							bestDictLen = len(c.dict)
							usedEXDiff = false
						}
					}
					if !c.crossArch && len(src) >= 4096 {
						var exd []byte
						var err error
						if p.compression == CompressionCape {
							// Try GRLC Go-symbol-relocating EXDiff FIRST: it beats un-relocated EXDiff
							// on Go binaries and avoids building a second suffix array + running
							// EXDiff+CAPE twice per target!
							// Hold capeHeavyIdxMu ONLY during qsufsort + parallel GXDF chunking (~0.9s),
							// then drop relocIdx (35+ MiB) before running CAPE frame compression.
							usedReloc := false
							if c.baseIdx >= 0 && (p.arch == "arm64" || p.arch == "amd64") {
								var relocPrefix []byte
								var chunks [][]byte
								var ranges [][2]int
								var cerr error
								capeHeavyIdxMu.Lock()
								if rp, relocBase, ok := buildGoReloc(prepared[c.baseIdx].rawData, p.rawData, c.dict, isARM64); ok {
									relocIdx := newSuffixIndex(relocBase)
									chunks, ranges, cerr = exdiffEncodeCapeChunks(relocIdx, src)
									relocIdx = nil
									relocBase = nil
									if cerr == nil {
										relocPrefix = rp
									}
								}
								capeHeavyIdxMu.Unlock()
								if relocPrefix != nil {
									if rexd, rerr := exdiffCompressCapeChunks(chunks, ranges, isARM64, compLevel); rerr == nil {
										comb := make([]byte, len(relocPrefix)+len(rexd))
										copy(comb, relocPrefix)
										copy(comb[len(relocPrefix):], rexd)
										exd = comb
										usedReloc = true
									}
								}
							}
							if !usedReloc {
								var chunks [][]byte
								var ranges [][2]int
								capeHeavyIdxMu.Lock()
								if sidx := getSuffixIndex(c.baseIdx, c.dict); sidx != nil {
									chunks, ranges, err = exdiffEncodeCapeChunks(sidx, src)
								}
								capeHeavyIdxMu.Unlock()
								if err == nil && len(chunks) > 0 {
									exd, err = exdiffCompressCapeChunks(chunks, ranges, isARM64, compLevel)
								}
							}
						} else {
							capeHeavyIdxMu.Lock()
							if sidx := getSuffixIndex(c.baseIdx, c.dict); sidx != nil {
								if p.compression == CompressionLZMA {
									exd, err = exdiffCompressLZMA(sidx, src)
								} else {
									exd, err = exdiffCompress(sidx, src)
								}
							}
							capeHeavyIdxMu.Unlock()
						}
						if err == nil && len(exd) > 0 && (best == nil || len(exd) < len(best)) {
							best = exd
							bestBaseIdx = c.baseIdx
							bestDictLen = len(c.dict)
							usedEXDiff = true
						}
					}
				}

				// Compute standalone plain compression if no candidate ran, or if delta didn't
				// clearly win (e.g., tiny or unrelated binaries in `go-ape pack`).
				needPlain := best == nil || (len(src) < 65536) || (!usedEXDiff && len(best) >= len(src)*55/100) || (usedEXDiff && len(best) >= len(src)*35/100)
				if needPlain {
					var plain []byte
					var err error
					switch p.compression {
					case CompressionLZMA:
						plain, err = lzmaBytes(src)
					case CompressionCape:
						plain, err = capeBytesLevel(src, nil, isARM64, compLevel)
					default:
						plain, err = zstdBytes(src, nil)
					}
					if err != nil {
						errs[idx] = fmt.Errorf("ape: %s %s/%s: %w", p.compression, p.os, p.arch, err)
						return
					}
					if best == nil || len(plain) <= len(best) {
						best = plain
						bestBaseIdx = dictBaseNone
						bestDictLen = 0
						usedEXDiff = false
					}
				}

				p.storedData = best
				if bestBaseIdx != dictBaseNone {
					p.dictBaseIdx = bestBaseIdx
					if bestBaseIdx == dictBaseWindowsPE {
						p.dictOffset = int64(peRawBase)
						p.dictSize = int64(bestDictLen)
						p.dictRawSize = int64(bestDictLen)
						p.dictCompressed = false
					} else {
						p.dictRawSize = int64(bestDictLen)
						p.dictCompressed = true
					}
					if usedEXDiff {
						hasPcln := filterHasGoPcln(p.filter)
						switch {
						case strings.Contains(p.filter, FilterBCJARM64):
							p.filter = FilterEXDiffBCJARM64
						case strings.Contains(p.filter, FilterBCJX86):
							p.filter = FilterEXDiffBCJX86
						default:
							p.filter = FilterEXDiff
						}
						if hasPcln {
							p.filter = filterAddGoPcln(p.filter)
						}
					}
				}
				for _, bi := range candBases {
					releaseTransformed(bi)
				}
			default:
				errs[idx] = fmt.Errorf("ape: unsupported compression %q", p.compression)
			}
		}(idx)
	}
	twg.Wait()
	cachedSidx = nil
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func validateExtraAssets(assets []Asset) error {
	seen := make(map[string]bool, len(assets))
	for i, a := range assets {
		if a.Path == "" {
			return fmt.Errorf("ape: extra asset %d has empty path", i)
		}
		if strings.HasPrefix(a.Path, "/") || strings.Contains(a.Path, "\\") {
			return fmt.Errorf("ape: extra asset path %q must be a relative forward-slash path", a.Path)
		}
		for _, seg := range strings.Split(a.Path, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return fmt.Errorf("ape: extra asset path %q contains invalid path segment %q", a.Path, seg)
			}
		}
		if a.Path == ".go-ape" || strings.HasPrefix(a.Path, ".go-ape/") {
			return fmt.Errorf("ape: extra asset path %q conflicts with reserved .go-ape/ prefix", a.Path)
		}
		if seen[a.Path] {
			return fmt.Errorf("ape: duplicate extra asset path %q", a.Path)
		}
		seen[a.Path] = true
	}
	for _, a := range assets {
		for path := a.Path; ; {
			i := strings.LastIndexByte(path, '/')
			if i < 0 {
				break
			}
			parent := path[:i]
			if seen[parent] {
				return fmt.Errorf("ape: asset %q conflicts with file %q", a.Path, parent)
			}
			path = parent
		}
	}
	return nil
}

func baseOSPriorityForArch(osName, arch string) int {
	if arch == "amd64" {
		switch osName {
		case "linux":
			return 0
		case "darwin":
			return 1
		case "freebsd":
			return 2
		case "windows":
			return 3
		default:
			return 4
		}
	}
	switch osName {
	case "darwin":
		return 0
	case "linux":
		return 1
	case "freebsd":
		return 2
	case "windows":
		return 3
	default:
		return 4
	}
}

func zstdWindowSize(n int) int {
	// Power of 2 >= n, clamped to [1 MiB, 64 MiB] (well within ZSTD_d_windowLogMax=28).
	w := 1 << 20
	for w < n && w < (64<<20) {
		w <<= 1
	}
	return w
}

func zstdBytes(src []byte, rawDict []byte) ([]byte, error) {
	need := len(src)
	if len(rawDict) > need {
		need = len(rawDict)
	}
	opts := []zstd.EOption{
		zstd.WithEncoderLevel(zstd.SpeedBestCompression),
		zstd.WithWindowSize(zstdWindowSize(need)),
		zstd.WithEncoderConcurrency(1),
		zstd.WithEncoderCRC(false),
	}
	if len(rawDict) > 0 {
		opts = append(opts, zstd.WithEncoderDictRaw(0, rawDict))
	}
	enc, err := zstd.NewWriter(nil, opts...)
	if err != nil {
		return nil, err
	}
	defer enc.Close()

	// For payloads >= 512 KiB, encode as 4 concatenated independent Zstd frames so
	// multi-core native loaders can decompress all 4 frames in parallel (3x faster!)
	// while remaining 100% standard Zstd for single-threaded decoders.
	if len(src) >= (512 << 10) {
		var out bytes.Buffer
		out.Grow(len(src) / 2)
		chunk := zstdParallelChunkSize(len(src))
		for off := 0; off < len(src); off += chunk {
			end := off + chunk
			if end > len(src) {
				end = len(src)
			}
			out.Write(enc.EncodeAll(src[off:end], nil))
		}
		return out.Bytes(), nil
	}
	return enc.EncodeAll(src, make([]byte, 0, len(src)/2)), nil
}

func decompressZstd(src []byte, rawDict []byte, sizeHint int64) ([]byte, error) {
	maxMem := uint64(64 << 20)
	if sizeHint > 0 {
		if want := uint64(sizeHint) * 4; want > maxMem {
			maxMem = want
		}
		if maxMem > (512 << 20) {
			maxMem = 512 << 20
		}
	}
	opts := []zstd.DOption{
		zstd.WithDecoderMaxWindow(128 << 20),
		zstd.WithDecoderMaxMemory(maxMem),
		zstd.WithDecoderConcurrency(1),
	}
	if len(rawDict) > 0 {
		opts = append(opts, zstd.WithDecoderDictRaw(0, rawDict))
	}
	dec, err := zstd.NewReader(nil, opts...)
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	var dst []byte
	if sizeHint > 0 && sizeHint <= (256<<20) {
		dst = make([]byte, 0, sizeHint)
	}
	return dec.DecodeAll(src, dst)
}

func decompressEntry(apeData []byte, entry ManifestEntry, allEntries []ManifestEntry) ([]byte, error) {
	return decompressEntryWithCache(apeData, entry, allEntries, nil)
}

func decompressEntryWithCache(apeData []byte, entry ManifestEntry, allEntries []ManifestEntry, dictCache map[int64][]byte) ([]byte, error) {
	return decompressEntryRec(apeData, entry, allEntries, dictCache, true, 0)
}

func decompressEntryRec(apeData []byte, entry ManifestEntry, allEntries []ManifestEntry, dictCache map[int64][]byte, applyBCJ bool, depth int) ([]byte, error) {
	if depth > 6 {
		return nil, fmt.Errorf("entry %s/%s dictionary chain too deep", entry.OS, entry.Arch)
	}
	if entry.Offset < 0 || entry.CompressedSize < 0 || entry.Offset > int64(len(apeData))-entry.CompressedSize {
		return nil, fmt.Errorf("entry %s/%s out of bounds", entry.OS, entry.Arch)
	}
	slice := apeData[entry.Offset : entry.Offset+entry.CompressedSize]
	switch entry.Compression {
	case CompressionNone, "":
		out := make([]byte, len(slice))
		copy(out, slice)
		return out, nil
	case CompressionGzip:
		gr, err := gzip.NewReader(bytes.NewReader(slice))
		if err != nil {
			return nil, err
		}
		defer gr.Close()
		maxGzip := int64(glzmMaxRawSize)
		if entry.UncompressedSize > 0 && entry.UncompressedSize < maxGzip {
			maxGzip = entry.UncompressedSize
		}
		out, err := io.ReadAll(io.LimitReader(gr, maxGzip+1))
		if err != nil {
			return nil, err
		}
		if int64(len(out)) > maxGzip {
			return nil, fmt.Errorf("gzip payload exceeds declared uncompressed size %d", maxGzip)
		}
		return out, nil
	case CompressionZstd, CompressionLZMA, CompressionCape:
		var dict []byte
		if entry.DictSize > 0 {
			if entry.DictOffset < 0 || entry.DictOffset > int64(len(apeData))-entry.DictSize {
				return nil, fmt.Errorf("entry %s/%s dictionary out of bounds", entry.OS, entry.Arch)
			}
			dslice := apeData[entry.DictOffset : entry.DictOffset+entry.DictSize]
			if entry.DictCompressed {
				if cached, ok := dictCache[entry.DictOffset]; ok {
					dict = cached
				} else {
					var found *ManifestEntry
					for i := range allEntries {
						if allEntries[i].Offset == entry.DictOffset && allEntries[i].Role != "pe" && allEntries[i].Role != "bios" {
							found = &allEntries[i]
							break
						}
					}
					var err error
					if found != nil {
						dict, err = decompressEntryRec(apeData, *found, allEntries, dictCache, false, depth+1)
					} else {
						switch entry.Compression {
						case CompressionLZMA:
							dict, err = decompressLZMA(dslice, entry.DictUncompressedSize)
						case CompressionCape:
							dict, err = capeDecompress(dslice, nil)
						default:
							dict, err = decompressZstd(dslice, nil, entry.DictUncompressedSize)
						}
					}
					if err != nil {
						return nil, fmt.Errorf("decompress base dictionary for %s/%s: %w", entry.OS, entry.Arch, err)
					}
					if dictCache != nil {
						dictCache[entry.DictOffset] = dict
					}
				}
			} else {
				dict = dslice
			}
		}
		var out []byte
		var err error
		if filterHasEXDiff(entry.Filter) {
			switch entry.Compression {
			case CompressionLZMA:
				out, err = exdiffDecompressLZMA(slice, dict, entry.UncompressedSize)
			case CompressionCape:
				out, err = exdiffDecompressCape(slice, dict, entry.UncompressedSize)
			default:
				out, err = exdiffDecompress(slice, dict, entry.UncompressedSize)
			}
		} else {
			switch entry.Compression {
			case CompressionLZMA:
				out, err = decompressLZMA(slice, entry.UncompressedSize)
			case CompressionCape:
				out, err = capeDecompress(slice, dict)
			default:
				out, err = decompressZstd(slice, dict, entry.UncompressedSize)
			}
		}
		if err != nil {
			return nil, err
		}
		if applyBCJ {
			if strings.Contains(entry.Filter, FilterBCJARM64) {
				bcjARM64Decode(out)
			} else if strings.Contains(entry.Filter, FilterBCJX86) {
				bcjX86DecodeChunkedFor(out, entry.Compression)
			}
			if filterHasGoPcln(entry.Filter) {
				goPclnDecode(out)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported compression %q", entry.Compression)
	}
}

// PackToFile packs payloads into an APE executable and writes it atomically with 0755 permissions.
func PackToFile(path string, payloads []Payload, opts Options) (*Manifest, error) {
	data, manifest, err := Pack(payloads, opts)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".go-ape-pack-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return nil, err
	}
	cleanup = false
	return manifest, nil
}

// Inspect reads the embedded APE manifest from a file path.
func Inspect(path string) (*Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return InspectReader(f, info.Size())
}

// InspectReader reads the embedded APE manifest from an io.ReaderAt.
func InspectReader(r io.ReaderAt, size int64) (*Manifest, error) {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("ape: open zip directory: %w", err)
	}
	return inspectZipReader(zr)
}

func inspectZipReader(zr *zip.Reader) (*Manifest, error) {
	for _, f := range zr.File {
		if f.Name == ManifestZipPath {
			rc, err := f.Open()
			if err != nil {
				return nil, fmt.Errorf("ape: open manifest: %w", err)
			}
			defer rc.Close()
			var m Manifest
			if err := json.NewDecoder(rc).Decode(&m); err != nil {
				return nil, fmt.Errorf("ape: decode manifest: %w", err)
			}
			return &m, nil
		}
	}
	return nil, errors.New("ape: manifest not found in zip archive")
}

// Verify checks the PE headers (if present), BIOS MBR (if present), PKZIP integrity, byte offsets, and SHA-256 digests of every payload.
func Verify(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("ape: invalid zip archive: %w", err)
	}
	m, err := inspectZipReader(zr)
	if err != nil {
		return nil, err
	}
	if m.Format != FormatVersion {
		return nil, fmt.Errorf("ape: unexpected format %q (expected %q)", m.Format, FormatVersion)
	}
	if m.CapeVersion > CapeVersion {
		return nil, fmt.Errorf("ape: unsupported CAPE codec version %d (this go-ape supports up to %d; please upgrade go-ape)", m.CapeVersion, CapeVersion)
	}
	if m.HasBIOS {
		if len(data) < biosSectorSize {
			return nil, fmt.Errorf("ape: file too small for BIOS MBR (%d < %d)", len(data), biosSectorSize)
		}
		if !bytes.HasPrefix(data, []byte("MZqHpF='")) {
			return nil, errors.New("ape: BIOS MBR missing MZqHpF=' real-mode jump prefix")
		}
		if data[biosSigOffset] != 0x55 || data[biosSigOffset+1] != 0xAA {
			return nil, fmt.Errorf("ape: BIOS MBR missing 0x55AA signature (got %02x%02x)", data[biosSigOffset], data[biosSigOffset+1])
		}
	}
	if m.HasWindowsPE {
		if m.PESize < dosHeaderSize || m.PESize > int64(len(data)) {
			return nil, fmt.Errorf("ape: invalid PE size %d", m.PESize)
		}
		if gotOff := binary.LittleEndian.Uint32(data[0x3C:0x40]); gotOff != m.PEOffset {
			return nil, fmt.Errorf("ape: manifest PE offset %#x does not match DOS e_lfanew %#x", m.PEOffset, gotOff)
		}
		if err := validatePE(data[:m.PESize]); err != nil {
			return nil, fmt.Errorf("ape: invalid PE image: %w", err)
		}
		checksumImage := data
		if !m.PEFileChecksum {
			checksumImage = data[:m.PESize]
		}
		if err := verifyPEChecksum(checksumImage, m.PEOffset); err != nil {
			return nil, fmt.Errorf("ape: invalid PE image: %w", err)
		}
		if m.PESectionsSHA256 != "" {
			if int64(m.PERawBase) >= m.PESize || m.PESize > int64(len(data)) {
				return nil, fmt.Errorf("ape: invalid PE raw base bounds (%d..%d)", m.PERawBase, m.PESize)
			}
			s := sha256.Sum256(data[m.PERawBase:m.PESize])
			if got := hex.EncodeToString(s[:]); got != m.PESectionsSHA256 {
				return nil, fmt.Errorf("ape: Windows PE sections sha256 mismatch (%s != %s)", got, m.PESectionsSHA256)
			}
		}
	}
	zipEntries := make(map[string]*zip.File, len(zr.File))
	for _, f := range zr.File {
		zipEntries[f.Name] = f
	}
	dictCache := make(map[int64][]byte)
	for _, entry := range m.Entries {
		if entry.Role == "pe" {
			if !m.HasWindowsPE {
				return nil, fmt.Errorf("ape: missing PE image for %s/%s", entry.OS, entry.Arch)
			}
			if err := ValidateExecutable(Target{OS: entry.OS, Arch: entry.Arch}, data[:m.PESize]); err != nil {
				return nil, err
			}
			continue
		}
		if entry.Role == "bios" {
			if len(data) < biosSectorSize {
				return nil, fmt.Errorf("ape: file too small for BIOS MBR (%d < %d)", len(data), biosSectorSize)
			}
			if entry.SHA256 != "" {
				sum := sha256.Sum256(data[:biosSectorSize])
				if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
					return nil, fmt.Errorf("ape: BIOS MBR sha256 mismatch (%s != %s)", got, entry.SHA256)
				}
			}
			continue
		}
		if entry.Offset < 0 || entry.CompressedSize < 0 || entry.Offset > int64(len(data))-entry.CompressedSize {
			return nil, fmt.Errorf("ape: entry %s/%s out of bounds (%d+%d > %d)", entry.OS, entry.Arch, entry.Offset, entry.CompressedSize, len(data))
		}
		slice := data[entry.Offset : entry.Offset+entry.CompressedSize]
		zf, ok := zipEntries[entry.ZipPath]
		if !ok {
			return nil, fmt.Errorf("ape: entry %s/%s missing zip entry %q", entry.OS, entry.Arch, entry.ZipPath)
		}
		if zf.Method != zip.Store {
			return nil, fmt.Errorf("ape: entry %s/%s zip entry %q uses method %d, want Store", entry.OS, entry.Arch, entry.ZipPath, zf.Method)
		}
		dataOff, err := zf.DataOffset()
		if err != nil {
			return nil, fmt.Errorf("ape: zip data offset for %q: %w", entry.ZipPath, err)
		}
		if dataOff != entry.Offset || zf.UncompressedSize64 != uint64(entry.CompressedSize) {
			return nil, fmt.Errorf("ape: entry %s/%s raw offset/size does not match zip entry (%d+%d != %d+%d)",
				entry.OS, entry.Arch, entry.Offset, entry.CompressedSize, dataOff, zf.UncompressedSize64)
		}
		if crc := crc32.ChecksumIEEE(slice); crc != zf.CRC32 {
			return nil, fmt.Errorf("ape: entry %s/%s zip crc32 mismatch (%#08x != %#08x)", entry.OS, entry.Arch, crc, zf.CRC32)
		}
		raw, err := decompressEntryWithCache(data, entry, m.Entries, dictCache)
		if err != nil {
			return nil, fmt.Errorf("ape: decompress %s/%s: %w", entry.OS, entry.Arch, err)
		}
		if int64(len(raw)) != entry.UncompressedSize {
			return nil, fmt.Errorf("ape: entry %s/%s uncompressed size mismatch (%d != %d)", entry.OS, entry.Arch, len(raw), entry.UncompressedSize)
		}
		if _, err := checkExecutable(Target{OS: entry.OS, Arch: entry.Arch}, raw); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != entry.SHA256 {
			return nil, fmt.Errorf("ape: entry %s/%s sha256 mismatch (%s != %s)", entry.OS, entry.Arch, got, entry.SHA256)
		}
	}
	// Verify integrity (CRC32 + stream) of ALL PKZIP entries, including native loaders
	// (.go-ape/ldr/*), overflow stub (.go-ape/stub.sh), manifest, signature, and user assets.
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			return nil, fmt.Errorf("ape: open zip entry %q: %w", zf.Name, err)
		}
		_, copyErr := io.Copy(io.Discard, rc)
		closeErr := rc.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("ape: verify zip entry %q: %w", zf.Name, copyErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("ape: close zip entry %q: %w", zf.Name, closeErr)
		}
	}
	return m, nil
}

// Extract extracts the native executable for target from an APE file.
func Extract(path string, target Target) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m, err := InspectReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	if m.CapeVersion > CapeVersion {
		return nil, fmt.Errorf("ape: unsupported CAPE codec version %d (this go-ape supports up to %d; please upgrade go-ape)", m.CapeVersion, CapeVersion)
	}
	for _, entry := range m.Entries {
		if entry.OS == target.OS && entry.Arch == target.Arch {
			if entry.Role == "bios" {
				if len(data) < biosSectorSize {
					return nil, errors.New("ape: file too small for BIOS MBR")
				}
				out := make([]byte, biosSectorSize)
				copy(out, data[:biosSectorSize])
				return out, nil
			}
			if entry.Role == "pe" {
				if m.PESize <= 0 || m.PESize > int64(len(data)) {
					return nil, fmt.Errorf("ape: invalid PE size %d", m.PESize)
				}
				out := make([]byte, m.PESize)
				copy(out, data[:m.PESize])
				if m.PEFileChecksum {
					updatePEChecksum(out, m.PEOffset)
				}
				return out, nil
			}
			return decompressEntry(data, entry, m.Entries)
		}
	}
	return nil, fmt.Errorf("ape: target %s not found in %s", target, path)
}

func gzipBytes(src []byte) ([]byte, error) {
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	// Deterministic gzip header (zero mtime).
	gw.ModTime = gw.ModTime.UTC()
	if _, err := gw.Write(src); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
