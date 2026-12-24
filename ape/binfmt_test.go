// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDetectBinfmtMZConflict(t *testing.T) {
	dir := t.TempDir()

	// 1. Empty dir -> no conflict.
	if name, ok := detectBinfmtMZConflictInDir(dir); ok || name != "" {
		t.Fatalf("empty dir: got (%q, %v), want none", name, ok)
	}

	// 2. Active Wine MZ handler -> detected.
	wineEntry := "enabled\ninterpreter /usr/bin/wine\nflags: \noffset 0\nmagic 4d5a\n"
	if err := os.WriteFile(filepath.Join(dir, "DOSWin"), []byte(wineEntry), 0o644); err != nil {
		t.Fatal(err)
	}
	if name, ok := detectBinfmtMZConflictInDir(dir); !ok || name != "DOSWin" {
		t.Fatalf("wine handler: got (%q, %v), want (DOSWin, true)", name, ok)
	}

	// 3. Registering go-ape resolves the conflict.
	goapeEntry := "enabled\ninterpreter /usr/local/bin/go-ape-ldr\nflags: \noffset 0\nmagic 4d5a714870463d27\n"
	if err := os.WriteFile(filepath.Join(dir, "go-ape"), []byte(goapeEntry), 0o644); err != nil {
		t.Fatal(err)
	}
	if name, ok := detectBinfmtMZConflictInDir(dir); ok || name != "" {
		t.Fatalf("with go-ape registered: got (%q, %v), want none", name, ok)
	}

	// 4. Disabled Wine handler -> no conflict.
	_ = os.Remove(filepath.Join(dir, "go-ape"))
	disabledWine := "disabled\ninterpreter /usr/bin/wine\nflags: \noffset 0\nmagic 4d5a\n"
	if err := os.WriteFile(filepath.Join(dir, "DOSWin"), []byte(disabledWine), 0o644); err != nil {
		t.Fatal(err)
	}
	if name, ok := detectBinfmtMZConflictInDir(dir); ok || name != "" {
		t.Fatalf("disabled wine handler: got (%q, %v), want none", name, ok)
	}
}

func TestWineEscapeStubMarker(t *testing.T) {
	base := stubConfig{
		heredocTag:   "goape_12345678",
		hasWindowsPE: true,
		windowsArch:  "amd64",
		entries:      []stubEntry{{os: "linux", arch: "amd64", compression: CompressionCape, hasLoader: true, hash16: "0123456789abcdef"}},
	}
	sOff, err := renderStub(base)
	if err != nil {
		t.Fatal(err)
	}
	if string(sOff) == "" || bytes.Contains(sOff, []byte("\n#w:1\n")) {
		t.Fatal("default stub must not contain #w:1 marker")
	}
	base.wineEscape = true
	sOn, err := renderStub(base)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(sOn, []byte("\n#w:1\n")) {
		t.Fatal("WineEscape stub missing #w:1 marker")
	}
}
