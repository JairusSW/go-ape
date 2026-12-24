// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEd25519SignAndTamperDetection(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "signed.com")
	payloads := []Payload{
		{OS: "linux", Arch: "amd64", Data: []byte("fake-linux-payload-for-signing-test")},
		{OS: "darwin", Arch: "arm64", Data: []byte("fake-darwin-payload-for-signing-test")},
	}
	if _, err := PackToFile(out, payloads, Options{Compression: CompressionNone}); err != nil {
		t.Fatalf("PackToFile: %v", err)
	}
	pub, priv, err := GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	// Unsigned file must fail VerifySignature.
	if _, err := VerifySignature(out, pub); err == nil {
		t.Fatalf("expected VerifySignature to fail on unsigned APE")
	}
	if err := SignFile(out, priv); err != nil {
		t.Fatalf("SignFile: %v", err)
	}
	m, err := VerifySignature(out, pub)
	if err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	if len(m.Entries) != 2 {
		t.Fatalf("entries=%d, want 2", len(m.Entries))
	}
	otherPub, _, _ := GenerateSigningKey()
	if _, err := VerifySignature(out, otherPub); err == nil {
		t.Fatalf("expected VerifySignature to fail with wrong public key")
	}

	// Re-signing must replace signature cleanly without duplicating entries.
	if err := SignFile(out, priv); err != nil {
		t.Fatalf("re-SignFile: %v", err)
	}
	if _, err := VerifySignature(out, pub); err != nil {
		t.Fatalf("VerifySignature after re-sign: %v", err)
	}

	signedBytes, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Tamper with POSIX shell stub (simulating `echo PWNED;` injection) -> MUST FAIL VerifySignature!
	stubTamper := append([]byte(nil), signedBytes...)
	idx := bytes.Index(stubTamper, []byte("uname"))
	if idx < 0 {
		t.Fatalf("could not find shell stub bytes to tamper with")
	}
	copy(stubTamper[idx:idx+5], []byte("PWNED"))
	stubPath := filepath.Join(dir, "tampered_stub.com")
	if err := os.WriteFile(stubPath, stubTamper, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySignature(stubPath, pub); err == nil {
		t.Fatalf("SECURITY FAILURE: VerifySignature accepted a binary with a tampered POSIX shell stub!")
	}

	// 2. Tamper with an embedded native loader (.go-ape/ldr/*) -> MUST FAIL both Verify and VerifySignature!
	zr, err := zip.NewReader(bytes.NewReader(signedBytes), int64(len(signedBytes)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, ".go-ape/ldr/") {
			off, err := f.DataOffset()
			if err != nil {
				t.Fatal(err)
			}
			ldrTamper := append([]byte(nil), signedBytes...)
			ldrTamper[off+4] ^= 0xFF
			ldrPath := filepath.Join(dir, "tampered_loader.com")
			if err := os.WriteFile(ldrPath, ldrTamper, 0o755); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(ldrPath); err == nil {
				t.Fatalf("SECURITY FAILURE: Verify accepted a binary with a tampered native loader %q!", f.Name)
			}
			if _, err := VerifySignature(ldrPath, pub); err == nil {
				t.Fatalf("SECURITY FAILURE: VerifySignature accepted a binary with a tampered native loader %q!", f.Name)
			}
			break
		}
	}

	// 3. Tamper with Windows PE sections (even with recomputed PE checksum!) -> MUST FAIL Verify & VerifySignature!
	winPE, err := windowsLoaderPE("amd64", CompressionCape)
	if err != nil {
		t.Fatal(err)
	}
	winOut := filepath.Join(dir, "signed_win.com")
	if _, err := PackToFile(winOut, []Payload{
		{OS: "windows", Arch: "amd64", Data: winPE},
		{OS: "linux", Arch: "amd64", Data: []byte("fake-linux-payload")},
	}, Options{Compression: CompressionNone, FastWindows: true}); err != nil {
		t.Fatalf("PackToFile windows: %v", err)
	}
	if err := SignFile(winOut, priv); err != nil {
		t.Fatalf("SignFile windows: %v", err)
	}
	wm, err := VerifySignature(winOut, pub)
	if err != nil {
		t.Fatalf("VerifySignature windows: %v", err)
	}
	winBytes, err := os.ReadFile(winOut)
	if err != nil {
		t.Fatal(err)
	}
	peTamper := append([]byte(nil), winBytes...)
	// Flip a byte inside the Windows PE code/data section and recompute the PE checksum!
	peTamper[wm.PERawBase+16] ^= 0xFF
	updatePEChecksum(peTamper, wm.PEOffset)
	peTamperPath := filepath.Join(dir, "tampered_pe.com")
	if err := os.WriteFile(peTamperPath, peTamper, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(peTamperPath); err == nil {
		t.Fatalf("SECURITY FAILURE: Verify accepted a binary with a tampered Windows PE section!")
	}
	if _, err := VerifySignature(peTamperPath, pub); err == nil {
		t.Fatalf("SECURITY FAILURE: VerifySignature accepted a binary with a tampered Windows PE section!")
	}
}
