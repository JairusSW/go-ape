// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package builder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

var goRootCache sync.Map // toolPath -> string

func detectGoRoot(ctx context.Context, toolPath string) string {
	if v, ok := goRootCache.Load(toolPath); ok {
		return v.(string)
	}
	root := ""
	out, err := exec.CommandContext(ctx, toolPath, "env", "GOROOT").Output()
	if err == nil {
		root = strings.TrimSpace(string(out))
	}
	goRootCache.Store(toolPath, root)
	return root
}

const goapeExePatchVersion = "v1"

const goapeExePatchCode = `
var goapeExePath = goapeInitExecutable()

func goapeInitExecutable() string {
	v := Getenv("GOAPE_EXE")
	if v == "" {
		return ""
	}
	sep := -1
	for i := 0; i < len(v); i++ {
		if v[i] == ':' {
			sep = i
			break
		}
	}
	if sep <= 0 || sep+1 >= len(v) {
		return ""
	}
	pid := 0
	for i := 0; i < sep; i++ {
		c := v[i]
		if c < '0' || c > '9' {
			return ""
		}
		pid = pid*10 + int(c-'0')
	}
	if pid != Getpid() {
		return ""
	}
	_ = Unsetenv("GOAPE_EXE")
	return goapeCleanPath(v[sep+1:])
}

func goapeCleanPath(p string) string {
	if p == "" {
		return ""
	}
	abs := p[0] == '/'
	var parts []string
	i := 0
	for i < len(p) {
		for i < len(p) && p[i] == '/' {
			i++
		}
		if i >= len(p) {
			break
		}
		j := i
		for j < len(p) && p[j] != '/' {
			j++
		}
		seg := p[i:j]
		i = j
		if seg == "." {
			continue
		}
		if seg == ".." {
			if len(parts) > 0 && parts[len(parts)-1] != ".." {
				parts = parts[:len(parts)-1]
			} else if !abs {
				parts = append(parts, "..")
			}
			continue
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		if abs {
			return "/"
		}
		return "."
	}
	n := len(parts) - 1
	if abs {
		n++
	}
	for _, s := range parts {
		n += len(s)
	}
	buf := make([]byte, 0, n)
	if abs {
		buf = append(buf, '/')
	}
	for idx, s := range parts {
		if idx > 0 {
			buf = append(buf, '/')
		}
		buf = append(buf, s...)
	}
	return string(buf)
}
`

func stdlibExecutableRelPath(goos string) string {
	switch goos {
	case "linux":
		return filepath.Join("src", "os", "executable_procfs.go")
	case "freebsd", "netbsd":
		return filepath.Join("src", "os", "executable_sysctl.go")
	case "openbsd":
		return filepath.Join("src", "os", "executable_path.go")
	default:
		return ""
	}
}

// prepareExecutableOverlay creates (or reuses from cache) a Go -overlay JSON file
// that patches os.executable() on Linux/BSD to honor the PID-scoped GOAPE_EXE
// environment variable set by go-ape's loaders and POSIX shell stub.
// Returns "" if no overlay is needed or cannot be prepared cleanly.
func prepareExecutableOverlay(ctx context.Context, toolPath, goos string) string {
	rel := stdlibExecutableRelPath(goos)
	if rel == "" {
		return ""
	}
	goroot := detectGoRoot(ctx, toolPath)
	if goroot == "" {
		return ""
	}
	origPath := filepath.Join(goroot, rel)
	origBytes, err := os.ReadFile(origPath)
	if err != nil {
		return ""
	}
	const sig = "func executable() (string, error) {"
	origStr := string(origBytes)
	if !strings.Contains(origStr, sig) {
		return ""
	}
	patched := strings.Replace(origStr, sig, sig+"\n\tif goapeExePath != \"\" {\n\t\treturn goapeExePath, nil\n\t}", 1) + goapeExePatchCode

	sum := sha256.Sum256([]byte(goapeExePatchVersion + "\x00" + origPath + "\x00" + patched))
	key := hex.EncodeToString(sum[:8])

	cacheRoot, err := os.UserCacheDir()
	if err != nil || cacheRoot == "" {
		cacheRoot = os.TempDir()
	}
	dir := filepath.Join(cacheRoot, "go-ape", "overlays", key)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	patchedPath := filepath.Join(dir, filepath.Base(origPath))
	overlayPath := filepath.Join(dir, "overlay.json")

	if _, err := os.Stat(overlayPath); err == nil {
		if _, err2 := os.Stat(patchedPath); err2 == nil {
			return overlayPath
		}
	}

	if err := writeFileAtomic(patchedPath, []byte(patched)); err != nil {
		return ""
	}
	overlayDoc := struct {
		Replace map[string]string `json:"Replace"`
	}{
		Replace: map[string]string{origPath: patchedPath},
	}
	overlayBytes, err := json.Marshal(overlayDoc)
	if err != nil {
		return ""
	}
	if err := writeFileAtomic(overlayPath, overlayBytes); err != nil {
		return ""
	}
	return overlayPath
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".goape-ov-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
