// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

// Package selfupdate provides single-URL atomic self-updates for go-ape APE executables.
// Because one .com file runs natively on every OS and CPU architecture, self-updating
// requires only a single download URL — with full APE integrity and optional Ed25519
// signature verification before atomically replacing the running executable.
package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/JairusSW/go-ape/ape"
)

// Options configures an atomic APE self-update.
type Options struct {
	// URL is the HTTP(S) URL of the new universal .com executable.
	URL string
	// CurrentPath overrides the destination executable path (defaults to os.Executable()).
	CurrentPath string
	// ExpectedSHA256 optionally verifies the downloaded file's hex-encoded SHA-256 digest.
	ExpectedSHA256 string
	// PublicKey optionally verifies the downloaded APE's embedded Ed25519 signature (.go-ape/signature.sig).
	PublicKey ed25519.PublicKey
	// HTTPClient optionally overrides http.DefaultClient.
	HTTPClient *http.Client
}

// Result summarizes a completed self-update.
type Result struct {
	Path     string
	Size     int64
	SHA256   string
	Manifest *ape.Manifest
}

// Update downloads a new APE from opts.URL, verifies its SHA-256, APE container integrity,
// and optional Ed25519 signature, then atomically replaces the running executable.
func Update(ctx context.Context, opts Options) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.URL == "" {
		return nil, errors.New("selfupdate: URL is required")
	}
	dest := opts.CurrentPath
	if dest == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("selfupdate: locate current executable: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			dest = resolved
		} else {
			dest = exe
		}
	}

	client := opts.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("selfupdate: download %s: %w", opts.URL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("selfupdate: unexpected HTTP status %s", resp.Status)
	}

	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".go-ape-update-*")
	if err != nil {
		return nil, fmt.Errorf("selfupdate: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), resp.Body)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, fmt.Errorf("selfupdate: write temp file: %w", err)
	}
	gotSum := hex.EncodeToString(h.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(opts.ExpectedSHA256), gotSum) {
		return nil, fmt.Errorf("selfupdate: sha256 mismatch (got %s, want %s)", gotSum, opts.ExpectedSHA256)
	}

	var manifest *ape.Manifest
	if len(opts.PublicKey) > 0 {
		manifest, err = ape.VerifySignature(tmpPath, opts.PublicKey)
	} else {
		manifest, err = ape.Verify(tmpPath)
	}
	if err != nil {
		return nil, fmt.Errorf("selfupdate: verify downloaded APE: %w", err)
	}

	if err := os.Chmod(tmpPath, 0o755); err != nil && runtime.GOOS != "windows" {
		return nil, fmt.Errorf("selfupdate: chmod temp file: %w", err)
	}
	if err := replaceFile(tmpPath, dest); err != nil {
		return nil, fmt.Errorf("selfupdate: replace %s: %w", dest, err)
	}
	cleanup = false
	return &Result{
		Path:     dest,
		Size:     n,
		SHA256:   gotSum,
		Manifest: manifest,
	}, nil
}

func replaceFile(tmpPath, dest string) error {
	if runtime.GOOS != "windows" {
		return os.Rename(tmpPath, dest)
	}
	oldPath := dest + ".old"
	_ = os.Remove(oldPath)
	if _, err := os.Stat(dest); err == nil {
		if err := os.Rename(dest, oldPath); err != nil {
			return err
		}
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		_ = os.Rename(oldPath, dest)
		return err
	}
	_ = os.Remove(oldPath)
	return nil
}
