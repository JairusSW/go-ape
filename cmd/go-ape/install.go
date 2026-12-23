// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/JairusSW/go-ape/ape"
)

func runInstall(args []string) error {
	var (
		installDir string
		noPath     bool
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-h" || arg == "--help":
			_, _ = io.WriteString(os.Stdout, `Usage: go-ape install [--dir <path>] [--no-path]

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
		default:
			return fmt.Errorf("unknown install flag %q", arg)
		}
	}

	if installDir == "" {
		if envDir := strings.TrimSpace(os.Getenv("GOAPE_INSTALL_DIR")); envDir != "" {
			installDir = envDir
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("determine home directory: %w", err)
			}
			installDir = filepath.Join(home, ".go-ape", "bin")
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

	// Best-effort fast-loader pre-warm on supported hosts.
	_, _ = ape.InstallHostLoader("")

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
