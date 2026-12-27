// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"os"
	"path/filepath"
	"strings"
)

// detectBinfmtMZConflictInDir scans a binfmt_misc directory (e.g. /proc/sys/fs/binfmt_misc)
// and reports if an enabled handler matches MZ (0x4d5a) at offset 0 while go-ape's own
// handler is not enabled.
func detectBinfmtMZConflictInDir(dir string) (string, bool) {
	if raw, err := os.ReadFile(filepath.Join(dir, "go-ape")); err == nil {
		if binfmtEntryEnabled(string(raw)) {
			return "", false
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == "register" || name == "status" || name == "go-ape" || ent.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if binfmtEntryMatchesMZ(string(raw)) {
			return name, true
		}
	}
	return "", false
}

func binfmtEntryEnabled(content string) bool {
	first, _, _ := strings.Cut(content, "\n")
	return strings.TrimSpace(first) == "enabled"
}

func binfmtEntryMatchesMZ(content string) bool {
	if !binfmtEntryEnabled(content) {
		return false
	}
	offsetZero := false
	magicMZ := false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "offset 0" {
			offsetZero = true
		} else if strings.HasPrefix(line, "magic ") {
			hexMagic := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "magic ")))
			// "4d5a" is ASCII "MZ" (exact 2-byte Wine/WSLInterop match, or a prefix of "MZqHpF='").
			if hexMagic == "4d5a" || strings.HasPrefix("4d5a714870463d27", hexMagic) {
				magicMZ = true
			}
		}
	}
	return offsetZero && magicMZ
}
