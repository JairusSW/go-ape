// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// LoaderVersion identifies the on-disk cache filename (.go-ape-ldr-<version>)
// shared across all default (CAPE / uncompressed) go-ape executables on a host.
const LoaderVersion = "3e"

// CapeLoaderVersion identifies the on-disk cache filename for --compress=cape executables.
const CapeLoaderVersion = LoaderVersion

// ZstdLoaderVersion identifies the on-disk cache filename for --compress=zstd executables.
const ZstdLoaderVersion = "2z"

// LZMALoaderVersion identifies the on-disk cache filename for --compress=lzma executables.
const LZMALoaderVersion = "2l"

func loaderVersionForComp(comp Compression) string {
	switch comp {
	case CompressionLZMA:
		return LZMALoaderVersion
	case CompressionZstd:
		return ZstdLoaderVersion
	default:
		return LoaderVersion
	}
}

// Embedded native fast-loaders (gzip-compressed to minimize APE overhead;
// decompressed once per host into ~/.cache/go-ape/.go-ape-ldr-<ver>).

//go:embed loaders/darwin_universal.bin.gz
var darwinUniversalLoaderGZ []byte

//go:embed loaders/linux_amd64.bin.gz
var linuxAMD64LoaderGZ []byte

//go:embed loaders/linux_arm64.bin.gz
var linuxARM64LoaderGZ []byte

//go:embed loaders/freebsd_amd64.bin.gz
var freebsdAMD64LoaderGZ []byte

//go:embed loaders/freebsd_arm64.bin.gz
var freebsdARM64LoaderGZ []byte

//go:embed loaders/windows_amd64.bin.gz
var windowsAMD64LoaderGZ []byte

//go:embed loaders/windows_arm64.bin.gz
var windowsARM64LoaderGZ []byte

//go:embed loaders/darwin_universal_lzma.bin.gz
var darwinUniversalLZMALoaderGZ []byte

//go:embed loaders/linux_amd64_lzma.bin.gz
var linuxAMD64LZMALoaderGZ []byte

//go:embed loaders/linux_arm64_lzma.bin.gz
var linuxARM64LZMALoaderGZ []byte

//go:embed loaders/freebsd_amd64_lzma.bin.gz
var freebsdAMD64LZMALoaderGZ []byte

//go:embed loaders/freebsd_arm64_lzma.bin.gz
var freebsdARM64LZMALoaderGZ []byte

//go:embed loaders/windows_amd64_lzma.bin.gz
var windowsAMD64LZMALoaderGZ []byte

//go:embed loaders/windows_arm64_lzma.bin.gz
var windowsARM64LZMALoaderGZ []byte

//go:embed loaders/darwin_universal_cape.bin.gz
var darwinUniversalCapeLoaderGZ []byte

//go:embed loaders/linux_amd64_cape.bin.gz
var linuxAMD64CapeLoaderGZ []byte

//go:embed loaders/linux_arm64_cape.bin.gz
var linuxARM64CapeLoaderGZ []byte

//go:embed loaders/freebsd_amd64_cape.bin.gz
var freebsdAMD64CapeLoaderGZ []byte

//go:embed loaders/freebsd_arm64_cape.bin.gz
var freebsdARM64CapeLoaderGZ []byte

//go:embed loaders/windows_amd64_cape.bin.gz
var windowsAMD64CapeLoaderGZ []byte

//go:embed loaders/windows_arm64_cape.bin.gz
var windowsARM64CapeLoaderGZ []byte

var (
	winLoaderOnce          sync.Once
	winLoaderPE            []byte
	winLoaderErr           error
	winLZMALoaderOnce      sync.Once
	winLZMALoaderPE        []byte
	winLZMALoaderErr       error
	winCapeLoaderOnce      sync.Once
	winCapeLoaderPE        []byte
	winCapeLoaderErr       error
	winARM64LoaderOnce     sync.Once
	winARM64LoaderPE       []byte
	winARM64LoaderErr      error
	winARM64LZMALoaderOnce sync.Once
	winARM64LZMALoaderPE   []byte
	winARM64LZMALoaderErr  error
	winARM64CapeLoaderOnce sync.Once
	winARM64CapeLoaderPE   []byte
	winARM64CapeLoaderErr  error
)

func gunzipBytes(gz []byte) ([]byte, error) {
	gr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	defer gr.Close()
	return io.ReadAll(gr)
}

// windowsLoaderPE returns the decompressed freestanding Windows PE64
// self-extracting in-memory loader embedded at offset 0 of compressed APEs.
func windowsLoaderPE(arch string, comp Compression) ([]byte, error) {
	if arch == "arm64" {
		switch comp {
		case CompressionZstd:
			winARM64LoaderOnce.Do(func() {
				winARM64LoaderPE, winARM64LoaderErr = gunzipBytes(windowsARM64LoaderGZ)
			})
			return winARM64LoaderPE, winARM64LoaderErr
		case CompressionCape:
			winARM64CapeLoaderOnce.Do(func() {
				winARM64CapeLoaderPE, winARM64CapeLoaderErr = gunzipBytes(windowsARM64CapeLoaderGZ)
			})
			return winARM64CapeLoaderPE, winARM64CapeLoaderErr
		default:
			winARM64LZMALoaderOnce.Do(func() {
				winARM64LZMALoaderPE, winARM64LZMALoaderErr = gunzipBytes(windowsARM64LZMALoaderGZ)
			})
			return winARM64LZMALoaderPE, winARM64LZMALoaderErr
		}
	}
	switch comp {
	case CompressionZstd:
		winLoaderOnce.Do(func() {
			winLoaderPE, winLoaderErr = gunzipBytes(windowsAMD64LoaderGZ)
		})
		return winLoaderPE, winLoaderErr
	case CompressionCape:
		winCapeLoaderOnce.Do(func() {
			winCapeLoaderPE, winCapeLoaderErr = gunzipBytes(windowsAMD64CapeLoaderGZ)
		})
		return winCapeLoaderPE, winCapeLoaderErr
	default:
		winLZMALoaderOnce.Do(func() {
			winLZMALoaderPE, winLZMALoaderErr = gunzipBytes(windowsAMD64LZMALoaderGZ)
		})
		return winLZMALoaderPE, winLZMALoaderErr
	}
}

type embeddedLoaderSpec struct {
	zipPath string
	dataGZ  []byte
}

func loaderForTargetComp(osName, arch string, comp Compression) (embeddedLoaderSpec, bool) {
	switch osName {
	case "darwin":
		if arch == "arm64" || arch == "amd64" {
			switch comp {
			case CompressionLZMA:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-darwin.gz", dataGZ: darwinUniversalLZMALoaderGZ}, true
			case CompressionZstd:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-darwin.gz", dataGZ: darwinUniversalLoaderGZ}, true
			default:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-darwin.gz", dataGZ: darwinUniversalCapeLoaderGZ}, true
			}
		}
	case "linux":
		switch arch {
		case "amd64":
			switch comp {
			case CompressionLZMA:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-linux-amd64.gz", dataGZ: linuxAMD64LZMALoaderGZ}, true
			case CompressionZstd:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-linux-amd64.gz", dataGZ: linuxAMD64LoaderGZ}, true
			default:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-linux-amd64.gz", dataGZ: linuxAMD64CapeLoaderGZ}, true
			}
		case "arm64":
			switch comp {
			case CompressionLZMA:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-linux-arm64.gz", dataGZ: linuxARM64LZMALoaderGZ}, true
			case CompressionZstd:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-linux-arm64.gz", dataGZ: linuxARM64LoaderGZ}, true
			default:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-linux-arm64.gz", dataGZ: linuxARM64CapeLoaderGZ}, true
			}
		}
	case "freebsd":
		switch arch {
		case "amd64":
			switch comp {
			case CompressionLZMA:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-freebsd-amd64.gz", dataGZ: freebsdAMD64LZMALoaderGZ}, true
			case CompressionZstd:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-freebsd-amd64.gz", dataGZ: freebsdAMD64LoaderGZ}, true
			default:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-freebsd-amd64.gz", dataGZ: freebsdAMD64CapeLoaderGZ}, true
			}
		case "arm64":
			switch comp {
			case CompressionLZMA:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-freebsd-arm64.gz", dataGZ: freebsdARM64LZMALoaderGZ}, true
			case CompressionZstd:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-freebsd-arm64.gz", dataGZ: freebsdARM64LoaderGZ}, true
			default:
				return embeddedLoaderSpec{zipPath: ".go-ape/ldr-freebsd-arm64.gz", dataGZ: freebsdARM64CapeLoaderGZ}, true
			}
		}
	}
	return embeddedLoaderSpec{}, false
}

func loaderForTarget(osName, arch string) (embeddedLoaderSpec, bool) {
	return loaderForTargetComp(osName, arch, CompressionCape)
}

func hasNativeLoader(osName, arch string) bool {
	_, ok := loaderForTarget(osName, arch)
	return ok
}

// HostLoaderBinary returns the decompressed native go-ape fast-loader executable
// for the current host OS and architecture.
func HostLoaderBinary() ([]byte, error) {
	spec, ok := loaderForTarget(runtime.GOOS, runtime.GOARCH)
	if !ok {
		return nil, fmt.Errorf("ape: no native fast-loader available for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	gr, err := gzip.NewReader(bytes.NewReader(spec.dataGZ))
	if err != nil {
		return nil, fmt.Errorf("ape: open embedded loader gzip: %w", err)
	}
	defer gr.Close()
	return io.ReadAll(gr)
}

// InstallHostLoader writes the native go-ape fast-loader for the current host
// into cacheDir (or the default go-ape cache directory if cacheDir is empty),
// enabling zero-fork, zero-disk-write cold starts for all go-ape binaries.
func InstallHostLoader(cacheDir string) (string, error) {
	raw, err := HostLoaderBinary()
	if err != nil {
		return "", err
	}
	if cacheDir == "" {
		if env := os.Getenv("GOAPE_CACHE_DIR"); env != "" {
			cacheDir = env
		} else if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
			cacheDir = filepath.Join(xdg, "go-ape")
		} else if home, err := os.UserHomeDir(); err == nil && home != "" {
			cacheDir = filepath.Join(home, ".cache", "go-ape")
		} else {
			cacheDir = filepath.Join(os.TempDir(), fmt.Sprintf(".go-ape-%d", os.Getuid()))
		}
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(cacheDir, ".go-ape-ldr-"+LoaderVersion)
	return writeExecutableAtomically(dst, raw)
}

func writeExecutableAtomically(dst string, raw []byte) (string, error) {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".go-ape-ldr-tmp-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return "", err
	}
	cleanup = false
	return dst, nil
}
