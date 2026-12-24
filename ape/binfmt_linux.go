// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

//go:build linux

package ape

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	binfmtDir          = "/proc/sys/fs/binfmt_misc"
	binfmtRegisterPath = "/proc/sys/fs/binfmt_misc/register"
	binfmtEntryPath    = "/proc/sys/fs/binfmt_misc/go-ape"
	binfmtPersistDir   = "/etc/binfmt.d"
	binfmtPersistPath  = "/etc/binfmt.d/zz-go-ape.conf"
	binfmtDefaultPath  = "/usr/local/bin/go-ape-ldr"
)

// InstallBinfmt installs the native go-ape fast-loader at loaderPath (default
// /usr/local/bin/go-ape-ldr) and registers it with Linux binfmt_misc for go-ape's
// MZqHpF=' polyglot magic, eliminating /bin/sh startup overhead and taking priority
// over Wine / WSLInterop MZ handlers. Also writes /etc/binfmt.d/zz-go-ape.conf
// when /etc/binfmt.d exists so registration persists across reboots.
// Requires root privileges on Linux.
func InstallBinfmt(loaderPath string) (string, error) {
	if loaderPath == "" {
		loaderPath = binfmtDefaultPath
	}
	absPath, err := filepath.Abs(loaderPath)
	if err != nil {
		return "", fmt.Errorf("ape: resolve binfmt loader path %q: %w", loaderPath, err)
	}
	if strings.ContainsAny(absPath, ":\r\n\x00") {
		return "", fmt.Errorf("ape: invalid binfmt loader path %q (must not contain ':' or control characters)", absPath)
	}
	loaderPath = absPath
	raw, err := HostLoaderBinary()
	if err != nil {
		return "", err
	}
	if _, err := writeExecutableAtomically(loaderPath, raw); err != nil {
		return "", fmt.Errorf("ape: install binfmt loader to %s: %w", loaderPath, err)
	}
	// Remove any prior registration cleanly so the new entry is prepended to the
	// head of the kernel's LIFO binfmt_misc list (ahead of Wine/WSL MZ handlers).
	if _, err := os.Stat(binfmtEntryPath); err == nil {
		_ = os.WriteFile(binfmtEntryPath, []byte("-1\n"), 0o200)
	}
	// Format: :name:type:offset:magic:mask:interpreter:flags
	// Matches go-ape's exact 8-byte DOS/BIOS/sh polyglot magic "MZqHpF='".
	reg := fmt.Sprintf(":go-ape:M::MZqHpF='::%s:\n", loaderPath)
	if err := os.WriteFile(binfmtRegisterPath, []byte(reg), 0o200); err != nil {
		return loaderPath, fmt.Errorf("ape: register binfmt_misc (%s): %w (hint: run with sudo and ensure binfmt_misc is mounted)", binfmtRegisterPath, err)
	}
	// Persist for systemd-binfmt across reboots. Named zz-go-ape.conf so it loads
	// after wine.conf (kernel prepends each entry, so the last loaded rule wins).
	if st, err := os.Stat(binfmtPersistDir); err == nil && st.IsDir() {
		_ = os.WriteFile(binfmtPersistPath, []byte("# go-ape native APE loader (takes priority over Wine/WSL MZ handlers)\n"+reg), 0o644)
	}
	return loaderPath, nil
}

// UninstallBinfmt removes the go-ape binfmt_misc registration on Linux.
func UninstallBinfmt() error {
	_ = os.Remove(binfmtPersistPath)
	if _, err := os.Stat(binfmtEntryPath); os.IsNotExist(err) {
		return nil
	}
	if err := os.WriteFile(binfmtEntryPath, []byte("-1\n"), 0o200); err != nil {
		return fmt.Errorf("ape: unregister binfmt_misc (%s): %w", binfmtEntryPath, err)
	}
	return nil
}

// DetectLinuxBinfmtMZConflict checks whether Linux binfmt_misc has an active
// MZ handler (such as Wine or WSLInterop) that would intercept ./app.com before
// /bin/sh when go-ape's own binfmt_misc handler is not registered.
func DetectLinuxBinfmtMZConflict() (string, bool) {
	return detectBinfmtMZConflictInDir(binfmtDir)
}
