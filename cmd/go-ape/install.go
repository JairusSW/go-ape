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
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/JairusSW/go-ape/ape"
)

func defaultInstallDir() (string, error) {
	if envDir := strings.TrimSpace(os.Getenv("GOAPE_INSTALL_DIR")); envDir != "" {
		return filepath.Abs(envDir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	return filepath.Join(home, ".go-ape", "bin"), nil
}

func runInstall(args []string) error {
	var (
		installDir string
		noPath     bool
		noLoader   bool
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			_, _ = io.WriteString(os.Stdout, `Usage: go-ape install [--dir <path>] [--no-path] [--no-loader]

Installs go-ape into ~/.go-ape/bin (or %USERPROFILE%\.go-ape\bin on Windows),
adds it to your shell PATH, and pre-warms the native fast-loader.

Works directly via go run:
  go run github.com/JairusSW/go-ape/cmd/go-ape@latest install
`)
			return nil
		case arg == "--dir" || arg == "--install-dir":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			installDir = args[i]
		case strings.HasPrefix(arg, "--dir="):
			installDir = strings.TrimPrefix(arg, "--dir=")
		case strings.HasPrefix(arg, "--install-dir="):
			installDir = strings.TrimPrefix(arg, "--install-dir=")
		case arg == "--no-path":
			noPath = true
		case arg == "--no-loader":
			noLoader = true
		default:
			return fmt.Errorf("unknown install flag %q", arg)
		}
	}

	var err error
	if installDir == "" {
		installDir, err = defaultInstallDir()
		if err != nil {
			return err
		}
	}
	absDir, err := filepath.Abs(installDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absDir, 0o755); err != nil {
		return fmt.Errorf("create install dir %s: %w", absDir, err)
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current executable: %w", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		exe = resolved
	}

	binName := "go-ape"
	if runtime.GOOS == "windows" {
		binName = "go-ape.exe"
	}
	dest := filepath.Join(absDir, binName)

	if sameFile(exe, dest) {
		fmt.Printf("go-ape: already installed at %s\n", dest)
	} else {
		if err := copyBinaryAtomic(exe, dest); err != nil {
			return fmt.Errorf("install binary to %s: %w", dest, err)
		}
	}

	// Pre-warm native fast-loader on supported Unix hosts (prompt when interactive).
	if !noLoader && os.Getenv("GOAPE_NO_LOADER") != "1" && runtime.GOOS != "windows" {
		wantLoader := true
		if isTTY(os.Stdin) {
			fmt.Print("go-ape: pre-warm native fast-loader for faster startup? [Y/n] ")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			ans := strings.ToLower(strings.TrimSpace(line))
			if ans == "n" || ans == "no" {
				wantLoader = false
			}
		}
		if wantLoader {
			if p, lerr := ape.InstallHostLoader(""); lerr == nil && p != "" {
				fmt.Printf("go-ape: pre-warmed native fast-loader -> %s\n", p)
			}
		}
	}

	var pathNote string
	if !noPath && os.Getenv("GOAPE_NO_PATH") != "1" {
		note, perr := ensureDirOnPath(absDir)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "go-ape: warning: could not update PATH automatically: %v\n", perr)
		} else {
			pathNote = note
		}
	}

	fmt.Printf("go-ape: installed go-ape %s -> %s\n", goapeVersion(), dest)
	if pathNote != "" {
		fmt.Printf("go-ape: %s\n", pathNote)
	}
	if handler, ok := ape.DetectLinuxBinfmtMZConflict(); ok {
		fmt.Printf("go-ape: tip: Linux binfmt_misc handler %q intercepts MZ headers (Wine/WSL); run `sudo go-ape install-binfmt` once for 0ms native execution without Wine handoff\n", handler)
	}
	return nil
}

func runUpdate(args []string) error {
	var (
		version    string
		installDir string
		checkOnly  bool
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			_, _ = io.WriteString(os.Stdout, `Usage: go-ape update [--version <vX.Y.Z>] [--dir <path>] [--check]

Downloads the latest (or specified) release of go-ape from GitHub Releases,
verifies its SHA-256 checksum, and atomically replaces the installed binary.
`)
			return nil
		case arg == "--version" || arg == "-v":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			version = args[i]
		case strings.HasPrefix(arg, "--version="):
			version = strings.TrimPrefix(arg, "--version=")
		case arg == "--dir" || arg == "--install-dir":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			installDir = args[i]
		case strings.HasPrefix(arg, "--dir="):
			installDir = strings.TrimPrefix(arg, "--dir=")
		case arg == "--check":
			checkOnly = true
		default:
			return fmt.Errorf("unknown update flag %q", arg)
		}
	}

	repo := strings.TrimSpace(os.Getenv("GOAPE_REPO"))
	if repo == "" {
		repo = "JairusSW/go-ape"
	}
	apiBase := strings.TrimRight(strings.TrimSpace(os.Getenv("GOAPE_API_URL")), "/")
	if apiBase == "" {
		apiBase = "https://api.github.com/repos/" + repo + "/releases"
	}
	dlBase := strings.TrimRight(strings.TrimSpace(os.Getenv("GOAPE_DOWNLOAD_BASE")), "/")
	if dlBase == "" {
		dlBase = "https://github.com/" + repo + "/releases"
	}

	client := &http.Client{Timeout: 60 * time.Second}

	tag := strings.TrimSpace(version)
	explicit := tag != "" && tag != "latest"
	if !explicit {
		resolved, err := fetchLatestReleaseTag(client, apiBase+"/latest")
		if err != nil {
			return fmt.Errorf("check latest release: %w", err)
		}
		tag = resolved
	} else if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}

	curVer := strings.TrimPrefix(goapeVersion(), "v")
	wantVer := strings.TrimPrefix(tag, "v")
	if !explicit && curVer == wantVer {
		fmt.Printf("go-ape: already up to date (v%s)\n", curVer)
		return nil
	}
	if checkOnly {
		fmt.Printf("go-ape: update available: v%s -> %s\n", curVer, tag)
		return nil
	}

	dest, err := resolveUpdateTarget(installDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}

	fmt.Printf("go-ape: updating v%s -> %s (%s/%s)...\n", curVer, tag, runtime.GOOS, runtime.GOARCH)

	sumsMap := map[string]string{}
	if sumsData, err := httpGetBytes(client, dlBase+"/download/"+tag+"/checksums.txt"); err == nil {
		for _, line := range strings.Split(string(sumsData), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				sumsMap[strings.TrimPrefix(fields[1], "*")] = strings.ToLower(fields[0])
			}
		}
	}

	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
	}
	asset := fmt.Sprintf("go-ape_%s_%s_%s.%s", wantVer, runtime.GOOS, runtime.GOARCH, ext)
	binData, err := downloadAndExtractRelease(client, dlBase+"/download/"+tag, asset, sumsMap)
	if err != nil {
		// Fall back to universal go-ape.com APE binary.
		apeData, apeErr := httpGetBytes(client, dlBase+"/download/"+tag+"/go-ape.com")
		if apeErr != nil {
			return fmt.Errorf("download %s: %w", asset, err)
		}
		if err := verifyBytesChecksum(apeData, "go-ape.com", sumsMap); err != nil {
			return err
		}
		binData = apeData
	}

	if err := writeBinaryAtomic(dest, binData); err != nil {
		return fmt.Errorf("write updated binary to %s: %w", dest, err)
	}
	_, _ = ape.InstallHostLoader("")
	fmt.Printf("go-ape: updated to %s -> %s\n", tag, dest)
	return nil
}

func runUninstall(args []string) error {
	var (
		installDir string
		keepCache  bool
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			_, _ = io.WriteString(os.Stdout, `Usage: go-ape uninstall [--dir <path>] [--keep-cache]

Removes go-ape from ~/.go-ape/bin (or %USERPROFILE%\.go-ape\bin on Windows),
cleans its PATH entry from shell config files, and clears the cached fast-loader.
`)
			return nil
		case arg == "--dir" || arg == "--install-dir":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires an argument", arg)
			}
			i++
			installDir = args[i]
		case strings.HasPrefix(arg, "--dir="):
			installDir = strings.TrimPrefix(arg, "--dir=")
		case arg == "--keep-cache":
			keepCache = true
		default:
			return fmt.Errorf("unknown uninstall flag %q", arg)
		}
	}

	var err error
	if installDir == "" {
		installDir, err = defaultInstallDir()
		if err != nil {
			return err
		}
	}
	absDir, err := filepath.Abs(installDir)
	if err != nil {
		return err
	}

	binName := "go-ape"
	if runtime.GOOS == "windows" {
		binName = "go-ape.exe"
	}
	binPath := filepath.Join(absDir, binName)
	removedBin := false
	if _, err := os.Stat(binPath); err == nil {
		if err := os.Remove(binPath); err != nil {
			if runtime.GOOS == "windows" {
				// Windows won't delete a running exe, but allows renaming it out of the way.
				oldPath := binPath + ".old"
				_ = os.Remove(oldPath)
				if rerr := os.Rename(binPath, oldPath); rerr != nil {
					return fmt.Errorf("remove %s: %w", binPath, err)
				}
			} else {
				return fmt.Errorf("remove %s: %w", binPath, err)
			}
		}
		removedBin = true
	}
	// Clean up empty ~/.go-ape/bin and ~/.go-ape dirs (best-effort).
	_ = os.Remove(absDir)
	if filepath.Base(absDir) == "bin" && filepath.Base(filepath.Dir(absDir)) == ".go-ape" {
		_ = os.Remove(filepath.Dir(absDir))
	}

	cleanedRCs := removeDirFromPath(absDir)

	removedCache := false
	if !keepCache {
		if cacheDir := defaultCacheDir(); cacheDir != "" {
			if _, err := os.Stat(cacheDir); err == nil {
				if err := os.RemoveAll(cacheDir); err == nil {
					removedCache = true
				}
			}
		}
	}

	if removedBin {
		fmt.Printf("go-ape: removed %s\n", binPath)
	} else {
		fmt.Printf("go-ape: no binary found at %s\n", binPath)
	}
	for _, rc := range cleanedRCs {
		fmt.Printf("go-ape: removed PATH entry from %s\n", rc)
	}
	if removedCache {
		fmt.Println("go-ape: cleared fast-loader cache")
	}
	return nil
}

func defaultCacheDir() string {
	if c := strings.TrimSpace(os.Getenv("GOAPE_CACHE_DIR")); c != "" {
		return c
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "go-ape")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "go-ape")
	}
	return ""
}

func resolveUpdateTarget(installDir string) (string, error) {
	binName := "go-ape"
	if runtime.GOOS == "windows" {
		binName = "go-ape.exe"
	}
	if installDir != "" {
		abs, err := filepath.Abs(installDir)
		if err != nil {
			return "", err
		}
		return filepath.Join(abs, binName), nil
	}
	defDir, err := defaultInstallDir()
	if err != nil {
		return "", err
	}
	defBin := filepath.Join(defDir, binName)
	if _, err := os.Stat(defBin); err == nil {
		return defBin, nil
	}
	if exe, err := os.Executable(); err == nil {
		if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exe = resolved
		}
		// Avoid overwriting temporary `go run` binaries.
		if !strings.Contains(exe, "go-build") {
			return exe, nil
		}
	}
	return defBin, nil
}

func fetchLatestReleaseTag(client *http.Client, url string) (string, error) {
	body, err := httpGetBytes(client, url)
	if err != nil {
		return "", err
	}
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return "", fmt.Errorf("parse release response: %w", err)
	}
	if rel.TagName == "" {
		return "", errors.New("release response missing tag_name")
	}
	return rel.TagName, nil
}

func httpGetBytes(client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "go-ape/"+goapeVersion())
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

func verifyBytesChecksum(data []byte, asset string, sums map[string]string) error {
	expected, ok := sums[asset]
	if !ok || expected == "" {
		return nil
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if actual != expected {
		return fmt.Errorf("checksum mismatch for %s (got %s, want %s)", asset, actual, expected)
	}
	return nil
}

func downloadAndExtractRelease(client *http.Client, baseURL, asset string, sums map[string]string) ([]byte, error) {
	raw, err := httpGetBytes(client, baseURL+"/"+asset)
	if err != nil {
		return nil, err
	}
	if err := verifyBytesChecksum(raw, asset, sums); err != nil {
		return nil, err
	}
	wantBin := "go-ape"
	if runtime.GOOS == "windows" {
		wantBin = "go-ape.exe"
	}
	if strings.HasSuffix(asset, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) == wantBin {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(rc)
			}
		}
		return nil, fmt.Errorf("archive %s missing %s", asset, wantBin)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if filepath.Base(hdr.Name) == wantBin && hdr.Typeflag == tar.TypeReg {
			return io.ReadAll(tr)
		}
	}
	return nil, fmt.Errorf("archive %s missing %s", asset, wantBin)
}

func writeBinaryAtomic(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".go-ape-update-*")
	if err != nil {
		return err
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
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(dst); err == nil {
			old := dst + ".old"
			_ = os.Remove(old)
			_ = os.Rename(dst, old)
		}
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func sameFile(a, b string) bool {
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ia, ib)
}

func copyBinaryAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".go-ape-install-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		if _, err := os.Stat(dst); err == nil {
			old := dst + ".old"
			_ = os.Remove(old)
			_ = os.Rename(dst, old)
		}
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func pathContainsDir(pathEnv, dir string) bool {
	cleanDir := filepath.Clean(dir)
	for _, entry := range filepath.SplitList(pathEnv) {
		if entry == "" {
			continue
		}
		cleanEntry := filepath.Clean(entry)
		if runtime.GOOS == "windows" {
			if strings.EqualFold(cleanEntry, cleanDir) {
				return true
			}
		} else if cleanEntry == cleanDir {
			return true
		}
	}
	return false
}

func ensureDirOnPath(dir string) (string, error) {
	if pathContainsDir(os.Getenv("PATH"), dir) {
		return "", nil
	}
	if runtime.GOOS == "windows" {
		psScript := fmt.Sprintf(`
$dir = %q
$cur = [Environment]::GetEnvironmentVariable('Path', 'User')
$items = @()
if ($cur) { $items = $cur -split ';' | Where-Object { $_ -ne '' } }
$found = $false
foreach ($i in $items) { if ($i.TrimEnd('\') -ieq $dir.TrimEnd('\')) { $found = $true; break } }
if (-not $found) {
  $next = if ($cur) { "$dir;$cur" } else { $dir }
  [Environment]::SetEnvironmentVariable('Path', $next, 'User')
}
`, dir)
		cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", psScript)
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("update Windows User PATH: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return fmt.Sprintf("added %s to User PATH (open a new terminal to use go-ape)", dir), nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	shellName := filepath.Base(os.Getenv("SHELL"))
	var rcPath, line string
	switch shellName {
	case "zsh":
		rcPath = filepath.Join(home, ".zshrc")
		line = fmt.Sprintf(`export PATH="%s:$PATH"`, dir)
	case "bash":
		rcPath = filepath.Join(home, ".bashrc")
		if _, err := os.Stat(rcPath); errors.Is(err, os.ErrNotExist) {
			rcPath = filepath.Join(home, ".bash_profile")
		}
		line = fmt.Sprintf(`export PATH="%s:$PATH"`, dir)
	case "fish":
		rcPath = filepath.Join(home, ".config", "fish", "config.fish")
		line = fmt.Sprintf(`fish_add_path -m "%s"`, dir)
	default:
		rcPath = filepath.Join(home, ".profile")
		line = fmt.Sprintf(`export PATH="%s:$PATH"`, dir)
	}

	if existing, err := os.ReadFile(rcPath); err == nil {
		if strings.Contains(string(existing), dir) {
			return fmt.Sprintf("run: export PATH=\"%s:$PATH\" (or open a new terminal)", dir), nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(rcPath), 0o755); err != nil {
		return "", err
	}
	f, err := os.OpenFile(rcPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return "", err
	}
	_, werr := fmt.Fprintf(f, "\n# go-ape\n%s\n", line)
	cerr := f.Close()
	if werr != nil {
		return "", werr
	}
	if cerr != nil {
		return "", cerr
	}
	return fmt.Sprintf("added %s to PATH in %s — run: export PATH=\"%s:$PATH\" (or open a new terminal)", dir, rcPath, dir), nil
}

func removeDirFromPath(dir string) []string {
	if runtime.GOOS == "windows" {
		psScript := fmt.Sprintf(`
$dir = %q.TrimEnd('\')
$cur = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($cur) {
  $items = $cur -split ';' | Where-Object { $_ -ne '' -and $_.TrimEnd('\') -ine $dir }
  $next = $items -join ';'
  if ($next -ne $cur) {
    [Environment]::SetEnvironmentVariable('Path', $next, 'User')
    Write-Output 'User PATH'
  }
}
`, dir)
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", psScript).Output()
		if err == nil && strings.TrimSpace(string(out)) != "" {
			return []string{"Windows User PATH"}
		}
		return nil
	}

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	candidates := []string{
		filepath.Join(home, ".zshrc"),
		filepath.Join(home, ".bashrc"),
		filepath.Join(home, ".bash_profile"),
		filepath.Join(home, ".profile"),
		filepath.Join(home, ".config", "fish", "config.fish"),
	}
	var cleaned []string
	for _, rc := range candidates {
		raw, err := os.ReadFile(rc)
		if err != nil || !strings.Contains(string(raw), dir) {
			continue
		}
		lines := strings.Split(string(raw), "\n")
		out := make([]string, 0, len(lines))
		changed := false
		for i := 0; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "# go-ape" && i+1 < len(lines) && strings.Contains(lines[i+1], dir) {
				i++ // skip both comment and PATH line
				changed = true
				continue
			}
			if strings.Contains(lines[i], dir) {
				changed = true
				continue
			}
			out = append(out, lines[i])
		}
		if changed {
			if err := os.WriteFile(rc, []byte(strings.Join(out, "\n")), 0o644); err == nil {
				cleaned = append(cleaned, rc)
			}
		}
	}
	return cleaned
}
