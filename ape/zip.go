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
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"sort"
	"time"
)

const (
	zipLocalFileHeaderSig = 0x04034b50
	// zipPayloadAlign aligns uncompressed/gzip Unix payloads to a 4 KiB page/block boundary.
	zipPayloadAlign = 4096
	// zipLoaderAlign aligns tiny gzipped native fast-loaders to 512 bytes (cuts ~7 KiB padding).
	zipLoaderAlign = 512
)

// makeAlignExtra builds a standard PKZIP Extra field (ID 0xFBAD) whose length
// pads (base + 30 + nameLen + len(extra)) to an exact multiple of align.
func makeAlignExtra(base int64, nameLen int, align int64) []byte {
	rem := (base + 30 + int64(nameLen)) % align
	if rem == 0 {
		return nil
	}
	need := align - rem
	if need < 4 {
		need += align
	}
	extra := make([]byte, need)
	binary.LittleEndian.PutUint16(extra[0:2], 0xFBAD)
	binary.LittleEndian.PutUint16(extra[2:4], uint16(need-4))
	return extra
}

// appendZipOverlay appends a standard PKZIP archive to buf (which already
// contains the prefix of length baseOffset). Each Unix payload is written using
// zip.Store via CreateRaw (known CRC32 and sizes, no trailing data descriptors)
// so its bytes occupy a single contiguous range directly streamable by the POSIX
// APE bootstrapper, and its exact absolute file offset is recorded back into
// prepared[i].fileOffset and manifest.
func appendZipOverlay(buf *bytes.Buffer, baseOffset int64, prepared []preparedUnixPayload, loaders []preparedLoader, manifest *Manifest, extra []Asset, stub *stubConfig) error {
	est := 4096
	for i := range loaders {
		est += len(loaders[i].data) + zipPayloadAlign + 64
	}
	for i := range prepared {
		est += len(prepared[i].storedData) + zipPayloadAlign + 64
	}
	for i := range extra {
		est += len(extra[i].Data) + 128
	}
	buf.Grow(est)

	zw := zip.NewWriter(buf)
	zw.SetOffset(baseOffset)

	fixedTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// Write optional embedded native fast-loaders first (contiguous zip.Store).
	loaderOffsets := make(map[string]int64, len(loaders))
	for i := range loaders {
		ldr := &loaders[i]
		if err := zw.Flush(); err != nil {
			_ = zw.Close()
			return fmt.Errorf("flush before loader %q: %w", ldr.zipPath, err)
		}
		localHeaderStart := buf.Len()
		extraField := makeAlignExtra(int64(localHeaderStart), len(ldr.zipPath), zipLoaderAlign)
		fh := &zip.FileHeader{
			Name:               ldr.zipPath,
			Method:             zip.Store,
			Modified:           fixedTime,
			Extra:              extraField,
			CRC32:              crc32.ChecksumIEEE(ldr.data),
			CompressedSize64:   uint64(len(ldr.data)),
			UncompressedSize64: uint64(len(ldr.data)),
		}
		fh.SetMode(0o755)
		w, err := zw.CreateRaw(fh)
		if err != nil {
			_ = zw.Close()
			return fmt.Errorf("create loader entry %q: %w", ldr.zipPath, err)
		}
		if _, err := w.Write(ldr.data); err != nil {
			_ = zw.Close()
			return fmt.Errorf("write loader entry %q: %w", ldr.zipPath, err)
		}
		if err := zw.Flush(); err != nil {
			_ = zw.Close()
			return fmt.Errorf("flush loader entry %q: %w", ldr.zipPath, err)
		}
		raw := buf.Bytes()
		if localHeaderStart+30 > len(raw) || binary.LittleEndian.Uint32(raw[localHeaderStart:localHeaderStart+4]) != zipLocalFileHeaderSig {
			_ = zw.Close()
			return fmt.Errorf("invalid local file header for loader %q", ldr.zipPath)
		}
		nameLen := int(binary.LittleEndian.Uint16(raw[localHeaderStart+26 : localHeaderStart+28]))
		extraLen := int(binary.LittleEndian.Uint16(raw[localHeaderStart+28 : localHeaderStart+30]))
		dataStart := localHeaderStart + 30 + nameLen + extraLen
		ldr.fileOffset = int64(dataStart)
		loaderOffsets[ldr.zipPath] = ldr.fileOffset
	}
	for i := range prepared {
		if prepared[i].loaderZipPath != "" {
			prepared[i].loaderOffset = loaderOffsets[prepared[i].loaderZipPath]
		}
	}

	for i := range prepared {
		p := &prepared[i]
		if err := zw.Flush(); err != nil {
			_ = zw.Close()
			return fmt.Errorf("flush before zip entry %q: %w", p.zipPath, err)
		}
		localHeaderStart := buf.Len()
		var extraField []byte
		if !isNativeComp(p.compression) {
			align := int64(zipPayloadAlign)
			if p.compression == CompressionNone && p.os == "darwin" && p.arch == "arm64" {
				align = 16384
			}
			extraField = makeAlignExtra(int64(localHeaderStart), len(p.zipPath), align)
		}
		fh := &zip.FileHeader{
			Name:               p.zipPath,
			Method:             zip.Store,
			Modified:           fixedTime,
			Extra:              extraField,
			CRC32:              crc32.ChecksumIEEE(p.storedData),
			CompressedSize64:   uint64(len(p.storedData)),
			UncompressedSize64: uint64(len(p.storedData)),
		}
		fh.SetMode(0o755)
		w, err := zw.CreateRaw(fh)
		if err != nil {
			_ = zw.Close()
			return fmt.Errorf("create zip entry %q: %w", p.zipPath, err)
		}
		if _, err := w.Write(p.storedData); err != nil {
			_ = zw.Close()
			return fmt.Errorf("write zip entry %q: %w", p.zipPath, err)
		}
		if err := zw.Flush(); err != nil {
			_ = zw.Close()
			return fmt.Errorf("flush zip entry %q: %w", p.zipPath, err)
		}

		// Parse the exact local file header we just emitted to get the precise data start offset.
		raw := buf.Bytes()
		if localHeaderStart+30 > len(raw) {
			_ = zw.Close()
			return fmt.Errorf("truncated local file header for %q", p.zipPath)
		}
		if sig := binary.LittleEndian.Uint32(raw[localHeaderStart : localHeaderStart+4]); sig != zipLocalFileHeaderSig {
			_ = zw.Close()
			return fmt.Errorf("unexpected local file header signature %#x for %q", sig, p.zipPath)
		}
		nameLen := int(binary.LittleEndian.Uint16(raw[localHeaderStart+26 : localHeaderStart+28]))
		extraLen := int(binary.LittleEndian.Uint16(raw[localHeaderStart+28 : localHeaderStart+30]))
		dataStart := localHeaderStart + 30 + nameLen + extraLen
		if dataStart+len(p.storedData) > len(raw) || !bytes.Equal(raw[dataStart:dataStart+len(p.storedData)], p.storedData) {
			_ = zw.Close()
			return fmt.Errorf("zip data offset verification failed for %q", p.zipPath)
		}

		p.fileOffset = int64(dataStart)
	}

	// Resolve Zstd base dictionary offsets for payloads delta-compressed against a sibling payload,
	// then record all Unix manifest entries with finalized offsets.
	for i := range prepared {
		p := &prepared[i]
		if p.dictBaseIdx >= 0 && p.dictBaseIdx < len(prepared) {
			base := &prepared[p.dictBaseIdx]
			p.dictOffset = base.fileOffset
			p.dictSize = int64(len(base.storedData))
			p.dictRawSize = base.uncompressedSize
			p.dictCompressed = true
		}
		role := p.role
		if role == "" {
			role = "unix"
		}
		manifest.Entries = append(manifest.Entries, ManifestEntry{
			OS:                   p.os,
			Arch:                 p.arch,
			Role:                 role,
			ZipPath:              p.zipPath,
			Offset:               p.fileOffset,
			CompressedSize:       int64(len(p.storedData)),
			UncompressedSize:     p.uncompressedSize,
			Compression:          p.compression,
			Filter:               p.filter,
			DictOffset:           p.dictOffset,
			DictSize:             p.dictSize,
			DictUncompressedSize: p.dictRawSize,
			DictCompressed:       p.dictCompressed,
			SHA256:               p.rawSHA256,
		})
	}

	// Write optional extra assets (sorted for determinism).
	sorted := append([]Asset(nil), extra...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })
	if stub.preserveAssets {
		// The shell can append this independent archive to a native executable
		// without bringing along the other targets and the APE manifest.
		var archive bytes.Buffer
		assets := zip.NewWriter(&archive)
		if err := writeAssets(assets, sorted, fixedTime); err != nil {
			return err
		}
		if err := assets.Close(); err != nil {
			return err
		}
		if err := zw.Flush(); err != nil {
			return err
		}
		const name = ".go-ape/assets.zip"
		localHeaderStart := buf.Len()
		extra := makeAlignExtra(int64(localHeaderStart), len(name), zipPayloadAlign)
		stub.assetLength = int64(archive.Len())
		w, err := zw.CreateRaw(&zip.FileHeader{
			Name: name, Method: zip.Store, Modified: fixedTime, Extra: extra, CRC32: crc32.ChecksumIEEE(archive.Bytes()),
			CompressedSize64: uint64(archive.Len()), UncompressedSize64: uint64(archive.Len()),
		})
		if err != nil {
			return err
		}
		if _, err := archive.WriteTo(w); err != nil {
			return err
		}
		if err := zw.Flush(); err != nil {
			return err
		}
		raw := buf.Bytes()
		if localHeaderStart+30 > len(raw) || binary.LittleEndian.Uint32(raw[localHeaderStart:localHeaderStart+4]) != zipLocalFileHeaderSig {
			return fmt.Errorf("invalid local file header for %q", name)
		}
		nameLen := int(binary.LittleEndian.Uint16(raw[localHeaderStart+26 : localHeaderStart+28]))
		extraLen := int(binary.LittleEndian.Uint16(raw[localHeaderStart+28 : localHeaderStart+30]))
		stub.assetOffset = int64(localHeaderStart + 30 + nameLen + extraLen)
	}

	if stub.overflowMode {
		// All payload, loader, and asset offsets are now finalized; store the deferred
		// POSIX shell body in .go-ape/stub.sh (512-byte aligned) BEFORE writeAssets
		// (CreateHeader leaves a pending 16-byte data descriptor until the next Create*).
		stub.entries = makeStubEntries(prepared)
		body, err := renderStubOverflowBody(*stub)
		if err != nil {
			_ = zw.Close()
			return fmt.Errorf("render overflow stub body: %w", err)
		}
		if err := zw.Flush(); err != nil {
			_ = zw.Close()
			return err
		}
		const name = ".go-ape/stub.sh"
		localHeaderStart := buf.Len()
		extraField := makeAlignExtra(int64(localHeaderStart), len(name), zipLoaderAlign)
		fh := &zip.FileHeader{
			Name:               name,
			Method:             zip.Store,
			Modified:           fixedTime,
			Extra:              extraField,
			CRC32:              crc32.ChecksumIEEE(body),
			CompressedSize64:   uint64(len(body)),
			UncompressedSize64: uint64(len(body)),
		}
		fh.SetMode(0o644)
		w, err := zw.CreateRaw(fh)
		if err != nil {
			_ = zw.Close()
			return fmt.Errorf("create overflow stub entry: %w", err)
		}
		if _, err := w.Write(body); err != nil {
			_ = zw.Close()
			return fmt.Errorf("write overflow stub entry: %w", err)
		}
		if err := zw.Flush(); err != nil {
			_ = zw.Close()
			return err
		}
		raw := buf.Bytes()
		if localHeaderStart+30 > len(raw) || binary.LittleEndian.Uint32(raw[localHeaderStart:localHeaderStart+4]) != zipLocalFileHeaderSig {
			_ = zw.Close()
			return fmt.Errorf("invalid local file header for %q", name)
		}
		nameLen := int(binary.LittleEndian.Uint16(raw[localHeaderStart+26 : localHeaderStart+28]))
		extraLen := int(binary.LittleEndian.Uint16(raw[localHeaderStart+28 : localHeaderStart+30]))
		stub.overflowOffset = int64(localHeaderStart + 30 + nameLen + extraLen)
		stub.overflowBlocks = int64(len(body) / zipLoaderAlign)
	}

	if err := writeAssets(zw, sorted, fixedTime); err != nil {
		_ = zw.Close()
		return err
	}

	// Write manifest JSON last so it contains all finalized offsets.
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = zw.Close()
		return fmt.Errorf("marshal manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')
	mfh := &zip.FileHeader{
		Name:     ManifestZipPath,
		Method:   zip.Deflate,
		Modified: fixedTime,
	}
	mfh.SetMode(0o644)
	mw, err := zw.CreateHeader(mfh)
	if err != nil {
		_ = zw.Close()
		return fmt.Errorf("create manifest entry: %w", err)
	}
	if _, err := mw.Write(manifestBytes); err != nil {
		_ = zw.Close()
		return fmt.Errorf("write manifest entry: %w", err)
	}

	if err := zw.Close(); err != nil {
		return fmt.Errorf("close zip archive: %w", err)
	}
	return nil
}

func writeAssets(zw *zip.Writer, assets []Asset, fixedTime time.Time) error {
	for _, asset := range assets {
		fh := &zip.FileHeader{Name: asset.Path, Method: zip.Deflate, Modified: fixedTime}
		fh.SetMode(0o644)
		w, err := zw.CreateHeader(fh)
		if err != nil {
			return fmt.Errorf("create extra asset %q: %w", asset.Path, err)
		}
		if _, err := w.Write(asset.Data); err != nil {
			return fmt.Errorf("write extra asset %q: %w", asset.Path, err)
		}
	}
	return nil
}
