// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JairusSW/go-ape/ape"
)

// TestGeneratedDocsUpToDate ensures site/docs/cli.json, site/docs/platforms.json,
// and loader-version references in docs never drift from the Go definitions.
// Run `UPDATE_DOCS=1 go test ./cmd/go-ape -run TestGeneratedDocsUpToDate` to regenerate.
func TestGeneratedDocsUpToDate(t *testing.T) {
	update := os.Getenv("UPDATE_DOCS") == "1"

	check := func(relPath string, render func() ([]byte, error)) {
		t.Helper()
		want, err := render()
		if err != nil {
			t.Fatalf("render %s: %v", relPath, err)
		}
		p := filepath.Join("..", "..", relPath)
		if update {
			if err := os.WriteFile(p, want, 0o644); err != nil {
				t.Fatalf("write %s: %v", p, err)
			}
			return
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), want) {
			t.Fatalf("%s is out of date with Go definitions; run `UPDATE_DOCS=1 go test ./cmd/go-ape -run TestGeneratedDocsUpToDate`", relPath)
		}
	}

	check("site/docs/cli.json", renderCLIJSON)
	check("site/docs/platforms.json", renderPlatformsJSON)

	wantLdr := ".go-ape-ldr-" + ape.LoaderVersion
	for _, docPath := range []string{"README.md", "site/docs/compatibility.md"} {
		b, err := os.ReadFile(filepath.Join("..", "..", docPath))
		if err != nil {
			t.Fatalf("read %s: %v", docPath, err)
		}
		if !strings.Contains(string(b), wantLdr) {
			t.Fatalf("%s does not reference current loader %q (drift detected)", docPath, wantLdr)
		}
	}
}

func TestBuildFlagTypoSuggestion(t *testing.T) {
	cases := map[string]string{
		"--compres":     "--compress",
		"--reproducble": "--reproducible",
		"--targe":       "--targets",
		"--fast-window": "--fast-windows",
	}
	for bad, want := range cases {
		got, ok := suggestBuildFlag(bad)
		if !ok || got != want {
			t.Fatalf("suggestBuildFlag(%q) = (%q, %v), want (%q, true)", bad, got, ok, want)
		}
	}
	// Standard go build flags must NOT trigger typo suggestions.
	for _, goFlag := range []string{"-tags", "-ldflags", "-trimpath", "-race", "--unknown-very-different-flag"} {
		if got, ok := suggestBuildFlag(goFlag); ok {
			t.Fatalf("suggestBuildFlag(%q) unexpectedly suggested %q", goFlag, got)
		}
	}
}
