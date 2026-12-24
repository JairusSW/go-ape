// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/JairusSW/go-ape/ape"
)

func TestUpdateSignedAPE(t *testing.T) {
	dir := t.TempDir()
	newAPE := filepath.Join(dir, "new.com")
	dest := filepath.Join(dir, "current.com")
	if err := os.WriteFile(dest, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ape.PackToFile(newAPE, []ape.Payload{
		{OS: "linux", Arch: "amd64", Data: []byte("new-linux-payload")},
	}, ape.Options{Compression: ape.CompressionNone}); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ape.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := ape.SignFile(newAPE, priv); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(newAPE)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	// Wrong public key must reject and leave dest untouched.
	otherPub, _, _ := ape.GenerateSigningKey()
	if _, err := Update(context.Background(), Options{
		URL:         srv.URL,
		CurrentPath: dest,
		PublicKey:   otherPub,
	}); err == nil {
		t.Fatalf("expected Update to fail with wrong public key")
	}

	// Correct public key + SHA-256 must succeed and replace dest atomically.
	res, err := Update(context.Background(), Options{
		URL:            srv.URL,
		CurrentPath:    dest,
		ExpectedSHA256: hex.EncodeToString(sum[:]),
		PublicKey:      pub,
	})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if res.Size != int64(len(raw)) || len(res.Manifest.Entries) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if _, err := ape.VerifySignature(dest, pub); err != nil {
		t.Fatalf("VerifySignature on updated file failed: %v", err)
	}
}
