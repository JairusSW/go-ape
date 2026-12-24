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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"strings"
	"time"
)

// SignatureZipPath is the PKZIP entry path of the embedded Ed25519 signature.
const SignatureZipPath = ".go-ape/signature.sig"

const sigDomainPrefix = "go-ape-sig-v1\x00"

// Signature is the JSON envelope stored at .go-ape/signature.sig inside a signed APE.
// The Ed25519 signature covers a whole-file SHA-256 digest of every byte prior to the
// signature entry (DOS MZ, BIOS MBR, POSIX shell stub, #z: table, Windows PE image,
// native C loaders, payloads, user assets, and .go-ape/manifest.json) plus every
// non-signature PKZIP Central Directory record.
type Signature struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"public_key"`
	Digest    string `json:"digest"`
	Signature string `json:"signature"`
}

// GenerateSigningKey generates a fresh Ed25519 keypair for signing go-ape binaries.
func GenerateSigningKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// ParsePublicKey parses a hex-encoded 32-byte Ed25519 public key (whitespace trimmed).
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("ape: decode public key hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ape: invalid ed25519 public key length %d (want %d)", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// ParsePrivateKey parses a hex-encoded 64-byte Ed25519 private key (or 32-byte seed).
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("ape: decode private key hex: %w", err)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	default:
		return nil, fmt.Errorf("ape: invalid ed25519 private key length %d (want 32 or 64 bytes)", len(raw))
	}
}

type zipCDInfo struct {
	cdOff       int
	cdSize      int
	eocdOff     int
	filteredCD  []byte
	keptCount   int
	hasSig      bool
	sigLocalOff int
	sigLocalEnd int
}

func parseZipForSigning(data []byte) (*zipCDInfo, error) {
	eocdOff := -1
	minSearch := len(data) - 22 - 65535
	if minSearch < 0 {
		minSearch = 0
	}
	for i := len(data) - 22; i >= minSearch; i-- {
		if binary.LittleEndian.Uint32(data[i:i+4]) == 0x06054b50 {
			commentLen := int(binary.LittleEndian.Uint16(data[i+20 : i+22]))
			if i+22+commentLen == len(data) {
				eocdOff = i
				break
			}
		}
	}
	if eocdOff < 0 {
		return nil, errors.New("ape: PKZIP EOCD not found")
	}
	cdSize := int(binary.LittleEndian.Uint32(data[eocdOff+12 : eocdOff+16]))
	cdOff := int(binary.LittleEndian.Uint32(data[eocdOff+16 : eocdOff+20]))
	if cdOff < 0 || cdSize < 0 || cdOff+cdSize > eocdOff {
		return nil, errors.New("ape: invalid PKZIP central directory bounds")
	}

	info := &zipCDInfo{
		cdOff:   cdOff,
		cdSize:  cdSize,
		eocdOff: eocdOff,
	}
	var newCD bytes.Buffer
	pos := cdOff
	cdEnd := cdOff + cdSize
	for pos < cdEnd {
		if pos+46 > cdEnd || binary.LittleEndian.Uint32(data[pos:pos+4]) != 0x02014b50 {
			return nil, errors.New("ape: corrupt PKZIP central directory header")
		}
		nLen := int(binary.LittleEndian.Uint16(data[pos+28 : pos+30]))
		eLen := int(binary.LittleEndian.Uint16(data[pos+30 : pos+32]))
		cLen := int(binary.LittleEndian.Uint16(data[pos+32 : pos+34]))
		recEnd := pos + 46 + nLen + eLen + cLen
		if recEnd > cdEnd {
			return nil, errors.New("ape: truncated PKZIP central directory record")
		}
		recName := string(data[pos+46 : pos+46+nLen])
		if recName == SignatureZipPath {
			if info.hasSig {
				return nil, errors.New("ape: duplicate signature entry in PKZIP central directory")
			}
			localOff := int(binary.LittleEndian.Uint32(data[pos+42 : pos+46]))
			compSz := int(binary.LittleEndian.Uint32(data[pos+20 : pos+24]))
			if localOff < 0 || localOff+30 > cdOff || binary.LittleEndian.Uint32(data[localOff:localOff+4]) != 0x04034b50 {
				return nil, errors.New("ape: invalid signature local file header")
			}
			lnLen := int(binary.LittleEndian.Uint16(data[localOff+26 : localOff+28]))
			leLen := int(binary.LittleEndian.Uint16(data[localOff+28 : localOff+30]))
			localEnd := localOff + 30 + lnLen + leLen + compSz
			if localEnd > cdOff {
				return nil, errors.New("ape: signature local entry exceeds central directory")
			}
			info.hasSig = true
			info.sigLocalOff = localOff
			info.sigLocalEnd = localEnd
		} else {
			newCD.Write(data[pos:recEnd])
			info.keptCount++
		}
		pos = recEnd
	}
	info.filteredCD = newCD.Bytes()
	return info, nil
}

// computeWholeFileDigest hashes every byte of preSigData (zeroing the 4-byte PE checksum
// field when hasPE is true so PE checksum updates after appending the signature remain valid)
// followed by all non-signature PKZIP Central Directory records.
func computeWholeFileDigest(preSigData, filteredCD []byte, hasPE bool, peOffset uint32) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte(sigDomainPrefix))
	ckOff := int(peOffset) + 24 + 64
	if hasPE && peOffset > 0 && ckOff+4 <= len(preSigData) {
		_, _ = h.Write(preSigData[:ckOff])
		_, _ = h.Write([]byte{0, 0, 0, 0})
		_, _ = h.Write(preSigData[ckOff+4:])
	} else {
		_, _ = h.Write(preSigData)
	}
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(filteredCD)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(filteredCD)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// SignFile verifies the APE at path and attaches a whole-file Ed25519 signature at
// .go-ape/signature.sig without shifting any existing PE, stub, loader, or payload offsets.
func SignFile(path string, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("ape: invalid ed25519 private key length %d", len(priv))
	}
	if _, err := Verify(path); err != nil {
		return fmt.Errorf("ape: refuse to sign invalid APE: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	signed, err := SignBytes(data, priv)
	if err != nil {
		return err
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dirOf(path), ".go-ape-sign-*")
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
	if _, err := tmp.Write(signed); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(st.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			if i == 0 {
				return path[:1]
			}
			return path[:i]
		}
	}
	return "."
}

// SignBytes computes a whole-file Ed25519 signature over every byte prior to the
// signature entry + all non-signature Central Directory records, appends .go-ape/signature.sig,
// and updates the PE file checksum if present.
func SignBytes(data []byte, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("ape: invalid ed25519 private key length %d", len(priv))
	}
	m, err := InspectReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	zinfo, err := parseZipForSigning(data)
	if err != nil {
		return nil, err
	}
	preSigEnd := zinfo.cdOff
	if zinfo.hasSig {
		if zinfo.sigLocalEnd != zinfo.cdOff {
			return nil, errors.New("ape: existing signature entry is not at end of archive")
		}
		preSigEnd = zinfo.sigLocalOff
	}

	digest := computeWholeFileDigest(data[:preSigEnd], zinfo.filteredCD, m.HasWindowsPE, m.PEOffset)
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, digest[:])
	env := Signature{
		Algorithm: "ed25519",
		PublicKey: hex.EncodeToString(pub),
		Digest:    hex.EncodeToString(digest[:]),
		Signature: hex.EncodeToString(sig),
	}
	sigBytes, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	sigBytes = append(sigBytes, '\n')

	out := writeSignedZip(data[:preSigEnd], zinfo.filteredCD, zinfo.keptCount, SignatureZipPath, sigBytes)
	if m.HasWindowsPE && m.PEFileChecksum {
		updatePEChecksum(out, m.PEOffset)
	}
	return out, nil
}

// VerifySignature runs full APE integrity verification (Verify) and verifies the
// embedded .go-ape/signature.sig whole-file Ed25519 signature against pub.
func VerifySignature(path string, pub ed25519.PublicKey) (*Manifest, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("ape: invalid ed25519 public key length %d", len(pub))
	}
	m, err := Verify(path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	zinfo, err := parseZipForSigning(data)
	if err != nil {
		return nil, err
	}
	if !zinfo.hasSig {
		return nil, errors.New("ape: binary is not signed (missing .go-ape/signature.sig)")
	}
	if zinfo.sigLocalEnd != zinfo.cdOff {
		return nil, errors.New("ape: unexpected trailing bytes between signature entry and central directory")
	}

	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	var sigBytes []byte
	for _, f := range zr.File {
		if f.Name == SignatureZipPath {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			sigBytes, err = io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				return nil, err
			}
			break
		}
	}
	if len(sigBytes) == 0 {
		return nil, errors.New("ape: binary is not signed (missing .go-ape/signature.sig)")
	}
	var env Signature
	if err := json.Unmarshal(sigBytes, &env); err != nil {
		return nil, fmt.Errorf("ape: decode signature: %w", err)
	}
	if env.Algorithm != "ed25519" {
		return nil, fmt.Errorf("ape: unsupported signature algorithm %q", env.Algorithm)
	}
	rawSig, err := hex.DecodeString(env.Signature)
	if err != nil || len(rawSig) != ed25519.SignatureSize {
		return nil, errors.New("ape: malformed ed25519 signature")
	}

	digest := computeWholeFileDigest(data[:zinfo.sigLocalOff], zinfo.filteredCD, m.HasWindowsPE, m.PEOffset)
	if env.Digest != "" && env.Digest != hex.EncodeToString(digest[:]) {
		return nil, errors.New("ape: whole-file digest mismatch (binary was modified after signing)")
	}
	if !ed25519.Verify(pub, digest[:], rawSig) {
		return nil, errors.New("ape: ed25519 signature verification failed")
	}
	return m, nil
}

func writeSignedZip(preSig, filteredCD []byte, keptCount int, name string, payload []byte) []byte {
	localOff := uint32(len(preSig))
	crc := crc32.ChecksumIEEE(payload)
	sz := uint32(len(payload))
	dosTime, dosDate := msDosDateTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))

	var lfh [30]byte
	binary.LittleEndian.PutUint32(lfh[0:4], 0x04034b50)
	binary.LittleEndian.PutUint16(lfh[4:6], 20)
	binary.LittleEndian.PutUint16(lfh[8:10], zip.Store)
	binary.LittleEndian.PutUint16(lfh[10:12], dosTime)
	binary.LittleEndian.PutUint16(lfh[12:14], dosDate)
	binary.LittleEndian.PutUint32(lfh[14:18], crc)
	binary.LittleEndian.PutUint32(lfh[18:22], sz)
	binary.LittleEndian.PutUint32(lfh[22:26], sz)
	binary.LittleEndian.PutUint16(lfh[26:28], uint16(len(name)))

	var cdh [46]byte
	binary.LittleEndian.PutUint32(cdh[0:4], 0x02014b50)
	binary.LittleEndian.PutUint16(cdh[4:6], 3<<8|20)
	binary.LittleEndian.PutUint16(cdh[6:8], 20)
	binary.LittleEndian.PutUint16(cdh[10:12], zip.Store)
	binary.LittleEndian.PutUint16(cdh[12:14], dosTime)
	binary.LittleEndian.PutUint16(cdh[14:16], dosDate)
	binary.LittleEndian.PutUint32(cdh[16:20], crc)
	binary.LittleEndian.PutUint32(cdh[20:24], sz)
	binary.LittleEndian.PutUint32(cdh[24:28], sz)
	binary.LittleEndian.PutUint16(cdh[28:30], uint16(len(name)))
	binary.LittleEndian.PutUint32(cdh[38:42], uint32(0o100644)<<16)
	binary.LittleEndian.PutUint32(cdh[42:46], localOff)

	newCD := make([]byte, 0, len(filteredCD)+46+len(name))
	newCD = append(newCD, filteredCD...)
	newCD = append(newCD, cdh[:]...)
	newCD = append(newCD, name...)
	totalCount := keptCount + 1

	newCDOff := uint32(len(preSig) + 30 + len(name) + len(payload))
	var eocd [22]byte
	binary.LittleEndian.PutUint32(eocd[0:4], 0x06054b50)
	binary.LittleEndian.PutUint16(eocd[8:10], uint16(totalCount))
	binary.LittleEndian.PutUint16(eocd[10:12], uint16(totalCount))
	binary.LittleEndian.PutUint32(eocd[12:16], uint32(len(newCD)))
	binary.LittleEndian.PutUint32(eocd[16:20], newCDOff)

	out := make([]byte, 0, int(newCDOff)+len(newCD)+22)
	out = append(out, preSig...)
	out = append(out, lfh[:]...)
	out = append(out, name...)
	out = append(out, payload...)
	out = append(out, newCD...)
	out = append(out, eocd[:]...)
	return out
}

func msDosDateTime(t time.Time) (uint16, uint16) {
	dosTime := uint16(t.Second()/2 | t.Minute()<<5 | t.Hour()<<11)
	dosDate := uint16(t.Day() | int(t.Month())<<5 | (t.Year()-1980)<<9)
	return dosTime, dosDate
}
