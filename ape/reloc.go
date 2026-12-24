// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"bytes"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"errors"
	"sort"
)

// GRLC ("Go ReLoCation") is a compact, self-describing CAPE v4 prefix placed before
// a CAPE EXDiff container to relocate BL (ARM64) or E8 CALL (x86-64) targets in the
// base binary to the target binary's Go function addresses before EXDiff patching.
//
// Wire format (24-byte header + CAPE-compressed varint payload):
//
//	[0..4]   magic      = 0x434C5247 ("GRLC")
//	[4..8]   flags      = 0 (ARM64 BL) | 1 (x86-64 E8 CALL)
//	[8..12]  textStart  = byte offset in base where scan starts
//	[12..16] textEnd    = byte offset in base where scan ends
//	[16..20] nEntries   = number of (baseAddr -> targetAddr) pairs
//	[20..24] payloadLen = byte length of the 1-frame CAPE-compressed reloc stream
//
// Uncompressed reloc stream:
//   - nEntries uvarints: baseAddr[0], baseAddr[1]-baseAddr[0], ... (strictly ascending)
//   - nEntries zigzag uvarints: shift[0], shift[1]-shift[0], ... where targetAddr[i] = baseAddr[i] + shift[i]
const (
	grlcMagic      = 0x434C5247 // "GRLC" little-endian
	grlcHeaderSize = 24
	grlcFlagARM64  = 0
	grlcFlagX86    = 1
)

func goBinaryTextRange(b []byte) (off, size uint64, ok bool) {
	if mf, err := macho.NewFile(bytes.NewReader(b)); err == nil {
		if s := mf.Section("__text"); s != nil && s.Size > 0 && uint64(s.Offset)+s.Size <= uint64(len(b)) {
			return uint64(s.Offset), s.Size, true
		}
	}
	if ef, err := elf.NewFile(bytes.NewReader(b)); err == nil {
		if s := ef.Section(".text"); s != nil && s.Size > 0 && s.Offset+s.Size <= uint64(len(b)) {
			return s.Offset, s.Size, true
		}
	}
	if pf, err := pe.NewFile(bytes.NewReader(b)); err == nil {
		if s := pf.Section(".text"); s != nil && s.Size > 0 && uint64(s.Offset)+uint64(s.Size) <= uint64(len(b)) {
			return uint64(s.Offset), uint64(s.Size), true
		}
	}
	return 0, 0, false
}

func goBinaryFuncMap(b []byte) (byName map[string]uint32, textOff, textSize uint64, ok bool) {
	textOff, textSize, ok = goBinaryTextRange(b)
	if !ok {
		return nil, 0, 0, false
	}
	magic := []byte{0xf1, 0xff, 0xff, 0xff, 0x00, 0x00}
	idx := bytes.Index(b, magic)
	if idx < 0 || idx+128 > len(b) {
		return nil, 0, 0, false
	}
	if b[idx+7] != 8 {
		return nil, 0, 0, false
	}
	nfunc := binary.LittleEndian.Uint64(b[idx+8:])
	fnOff := binary.LittleEndian.Uint64(b[idx+32:])
	pclnOff := binary.LittleEndian.Uint64(b[idx+64:])
	ftabStart := uint64(idx) + pclnOff
	fnStart := uint64(idx) + fnOff
	if nfunc < 100 || nfunc > 500000 || pclnOff > uint64(len(b)) || fnOff > uint64(len(b)) || ftabStart+(nfunc+1)*8 > uint64(len(b)) {
		return nil, 0, 0, false
	}
	byName = make(map[string]uint32, nfunc)
	for i := uint64(0); i < nfunc; i++ {
		e := binary.LittleEndian.Uint32(b[ftabStart+i*8:])
		f := binary.LittleEndian.Uint32(b[ftabStart+i*8+4:])
		fo := ftabStart + uint64(f)
		if fo+8 > uint64(len(b)) {
			continue
		}
		nameOff := binary.LittleEndian.Uint32(b[fo+4:])
		ns := fnStart + uint64(nameOff)
		if ns >= uint64(len(b)) {
			continue
		}
		ne := bytes.IndexByte(b[ns:], 0)
		if ne > 0 {
			byName[string(b[ns:ns+uint64(ne)])] = e
		}
	}
	return byName, textOff, textSize, len(byName) >= 100
}

type grlcPair struct {
	base, targ uint32
}

func grlcZigzagEnc(v int32) uint64 {
	return uint64((uint32(v) << 1) ^ uint32(v>>31))
}

func grlcZigzagDec(u uint64) int32 {
	x := uint32(u)
	return int32((x >> 1) ^ -(x & 1))
}

// buildGoReloc builds a GRLC prefix and a relocated copy of bcjBase for same-arch Go binaries.
func buildGoReloc(rawBase, rawTarget, bcjBase []byte, isARM64 bool) (prefix []byte, relocBase []byte, ok bool) {
	baseFns, baseTxt, baseTxtSz, okB := goBinaryFuncMap(rawBase)
	targFns, targTxt, _, okT := goBinaryFuncMap(rawTarget)
	if !okB || !okT {
		return nil, nil, false
	}

	seen := make(map[uint32]uint32, len(baseFns))
	for name, bE := range baseFns {
		tE, exists := targFns[name]
		if !exists {
			continue
		}
		var bAddr, tAddr uint32
		if isARM64 {
			bAddr = uint32((baseTxt + uint64(bE)) >> 2)
			tAddr = uint32((targTxt + uint64(tE)) >> 2)
		} else {
			bAddr = uint32(baseTxt + uint64(bE))
			tAddr = uint32(targTxt + uint64(tE))
		}
		if bAddr != tAddr {
			seen[bAddr] = tAddr
		}
	}
	if len(seen) < 100 {
		return nil, nil, false
	}

	pairs := make([]grlcPair, 0, len(seen))
	for b, t := range seen {
		pairs = append(pairs, grlcPair{base: b, targ: t})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].base < pairs[j].base })

	// Encode delta-coded baseAddrs + zigzag-delta-coded shifts
	rawStream := make([]byte, 0, len(pairs)*4)
	var prevBase uint32
	for _, p := range pairs {
		rawStream = capeWriteVarint(rawStream, uint64(p.base-prevBase))
		prevBase = p.base
	}
	var prevShift int32
	for _, p := range pairs {
		sh := int32(p.targ - p.base)
		rawStream = capeWriteVarint(rawStream, grlcZigzagEnc(sh-prevShift))
		prevShift = sh
	}

	comp, err := capeBytesLevel(rawStream, nil, false, 2)
	if err != nil || len(comp) == 0 {
		return nil, nil, false
	}

	var flags, scanStart, scanEnd uint32
	if isARM64 {
		flags = grlcFlagARM64
		scanStart = 0
		scanEnd = uint32(len(bcjBase) &^ 3)
	} else {
		flags = grlcFlagX86
		scanStart = uint32(baseTxt)
		scanEnd = uint32(baseTxt + baseTxtSz)
		if int(scanEnd) > len(bcjBase) {
			scanEnd = uint32(len(bcjBase))
		}
	}

	prefix = make([]byte, grlcHeaderSize+len(comp))
	binary.LittleEndian.PutUint32(prefix[0:4], grlcMagic)
	binary.LittleEndian.PutUint32(prefix[4:8], flags)
	binary.LittleEndian.PutUint32(prefix[8:12], scanStart)
	binary.LittleEndian.PutUint32(prefix[12:16], scanEnd)
	binary.LittleEndian.PutUint32(prefix[16:20], uint32(len(pairs)))
	binary.LittleEndian.PutUint32(prefix[20:24], uint32(len(comp)))
	copy(prefix[grlcHeaderSize:], comp)

	relocBase = append([]byte(nil), bcjBase...)
	grlcApplyPairs(relocBase, flags, scanStart, scanEnd, seen)
	return prefix, relocBase, true
}

func grlcApplyPairs(buf []byte, flags, scanStart, scanEnd uint32, lut map[uint32]uint32) {
	if int(scanEnd) > len(buf) {
		scanEnd = uint32(len(buf))
	}
	if scanStart >= scanEnd {
		return
	}
	if flags == grlcFlagARM64 {
		start := int(scanStart) &^ 3
		end := int(scanEnd) &^ 3
		for i := start; i+4 <= end; i += 4 {
			ins := binary.LittleEndian.Uint32(buf[i:])
			if (ins & 0xFC000000) == 0x94000000 { // BL imm26
				abs := ins & 0x03FFFFFF
				if nabs, ok := lut[abs]; ok {
					binary.LittleEndian.PutUint32(buf[i:], (ins&0xFC000000)|(nabs&0x03FFFFFF))
				}
			}
		}
	} else if flags == grlcFlagX86 {
		start := int(scanStart)
		end := int(scanEnd)
		for i := start; i+5 <= end; i++ {
			if (buf[i] & 0xFE) == 0xE8 {
				dst := binary.LittleEndian.Uint32(buf[i+1:])
				if ndst, ok := lut[dst]; ok {
					binary.LittleEndian.PutUint32(buf[i+1:], ndst)
					i += 4
				}
			}
		}
	}
}

// applyGoReloc strips and applies an optional GRLC prefix before a CAPE EXDiff stream.
// If src does not start with GRLC, it returns (src, dict, nil) untouched.
func applyGoReloc(src, dict []byte) ([]byte, []byte, error) {
	if len(src) < grlcHeaderSize || binary.LittleEndian.Uint32(src[0:4]) != grlcMagic {
		return src, dict, nil
	}
	flags := binary.LittleEndian.Uint32(src[4:8])
	scanStart := binary.LittleEndian.Uint32(src[8:12])
	scanEnd := binary.LittleEndian.Uint32(src[12:16])
	nEntries := binary.LittleEndian.Uint32(src[16:20])
	payloadLen := binary.LittleEndian.Uint32(src[20:24])
	if flags > 1 || nEntries == 0 || nEntries > 500000 || uint64(grlcHeaderSize)+uint64(payloadLen) > uint64(len(src)) {
		return nil, nil, errors.New("grlc: invalid header")
	}
	rawStream, err := capeDecompress(src[grlcHeaderSize:grlcHeaderSize+payloadLen], nil)
	if err != nil {
		return nil, nil, err
	}
	bases := make([]uint32, nEntries)
	pos := 0
	var prevBase uint32
	for i := uint32(0); i < nEntries; i++ {
		d, err := capeReadVarint(rawStream, &pos)
		if err != nil {
			return nil, nil, errors.New("grlc: truncated baseAddr")
		}
		prevBase += uint32(d)
		bases[i] = prevBase
	}
	lut := make(map[uint32]uint32, nEntries)
	var prevShift int32
	for i := uint32(0); i < nEntries; i++ {
		zz, err := capeReadVarint(rawStream, &pos)
		if err != nil {
			return nil, nil, errors.New("grlc: truncated shift")
		}
		prevShift += grlcZigzagDec(zz)
		lut[bases[i]] = bases[i] + uint32(prevShift)
	}
	relocDict := append([]byte(nil), dict...)
	grlcApplyPairs(relocDict, flags, scanStart, scanEnd, lut)
	return src[grlcHeaderSize+payloadLen:], relocDict, nil
}
