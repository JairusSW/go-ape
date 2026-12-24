// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"bytes"
	"encoding/binary"
	"strings"
)

const FilterGoPcln = "gopcln4"

func filterHasGoPcln(f string) bool {
	return strings.Contains(f, FilterGoPcln)
}

func filterAddGoPcln(f string) string {
	if f == "" {
		return FilterGoPcln
	}
	if filterHasGoPcln(f) {
		return f
	}
	return f + "+" + FilterGoPcln
}

// Zero-preserving 100% bijective delta on uint32 (mod 2^32-1 on {1..0xFFFFFFFF}, 0 -> 0).
func goPclnSubNZ(v, prev uint32) uint32 {
	if v == 0 {
		return 0
	}
	d := v - prev
	if v <= prev {
		d--
	}
	return d
}

func goPclnAddNZ(d, prev uint32) uint32 {
	if d == 0 {
		return 0
	}
	v := prev + d
	if v < prev || v == 0 {
		v++
	}
	return v
}

// goPclnBuildKindMap marks each pctab stream start offset with its lowest kind (1=pcsp, 2=pcfile, 3=pcln, 4=pcdata).
// Scanning kindAt[0..pcLen-1] linearly yields the exact sorted, deduplicated stream list in O(N) with no sorting.
func goPclnBuildKindMap(b []byte, ftabStart uint64, ftab []uint32, pcLen int) []byte {
	kindAt := make([]byte, pcLen)
	mark := func(off uint32, k byte) {
		if off > 0 && int(off) < pcLen {
			cur := kindAt[off]
			if cur == 0 || k < cur {
				kindAt[off] = k
			}
		}
	}
	for _, f := range ftab {
		fo := ftabStart + uint64(f)
		if fo+44 > uint64(len(b)) {
			continue
		}
		mark(binary.LittleEndian.Uint32(b[fo+16:]), 1) // pcsp
		mark(binary.LittleEndian.Uint32(b[fo+20:]), 2) // pcfile
		mark(binary.LittleEndian.Uint32(b[fo+24:]), 3) // pcln
		npc := binary.LittleEndian.Uint32(b[fo+28:])
		if npc <= 16 && fo+44+uint64(npc)*4 <= uint64(len(b)) {
			for k := uint32(0); k < npc; k++ {
				mark(binary.LittleEndian.Uint32(b[fo+44+uint64(k)*4:]), 4) // pcdata
			}
		}
	}
	return kindAt
}

// goPclnEncode applies a 100% bijective, length-preserving, self-describing CAPE v4
// structural transform to Go 1.20+ gopclntab tables (magic 0xFFFFFFF1):
//  1. Phase-accurate pctab kind-splitting (pcsp, pcfile, pcln, pcdata) with Go's !first
//     rule for uvdelta==0, laying out uv[1..4], pd[1..4], unref forward in-place.
//  2. Columnarizes _func's 11 fixed uint32 fields (with zero-preserving monotonic delta
//     on entryOff, nameOff, pcsp, pcfile, pcln, cuOffset) and delta-encodes pcdata[]/funcdata[].
//  3. Delta-encodes monotonic ftab (entryOff, funcOff) pairs.
//
// Returns (transformed, true) if a valid Go 1.20+ gopclntab was transformed, or (src, false) otherwise.
func goPclnEncode(src []byte) ([]byte, bool) {
	magic := []byte{0xf1, 0xff, 0xff, 0xff, 0x00, 0x00}
	idx := bytes.Index(src, magic)
	if idx < 0 || idx+128 > len(src) {
		return src, false
	}
	minLC := src[idx+6]
	ptrSize := src[idx+7]
	if ptrSize != 8 || (minLC != 1 && minLC != 2 && minLC != 4) {
		return src, false
	}
	nfunc := binary.LittleEndian.Uint64(src[idx+8:])
	pctabOff := binary.LittleEndian.Uint64(src[idx+56:])
	pclnOff := binary.LittleEndian.Uint64(src[idx+64:])
	ftabStart := uint64(idx) + pclnOff
	if nfunc == 0 || nfunc > 500000 || pclnOff > uint64(len(src)) || ftabStart+(nfunc+1)*8 > uint64(len(src)) {
		return src, false
	}
	eTab := make([]uint32, nfunc)
	fTab := make([]uint32, nfunc)
	for i := uint64(0); i < nfunc; i++ {
		e := binary.LittleEndian.Uint32(src[ftabStart+i*8:])
		f := binary.LittleEndian.Uint32(src[ftabStart+i*8+4:])
		if i > 0 && (e < eTab[i-1] || f < fTab[i-1]) {
			return src, false
		}
		eTab[i], fTab[i] = e, f
	}
	// Ensure _func structs are non-overlapping and in-bounds before columnarizing.
	for i := uint64(0); i+1 < nfunc; i++ {
		if fTab[i+1] < fTab[i]+44 {
			return src, false
		}
	}
	regStart := ftabStart + uint64(fTab[0])
	regEnd := ftabStart + uint64(fTab[nfunc-1]) + 44
	if regEnd > uint64(len(src)) {
		return src, false
	}

	b := append([]byte(nil), src...)

	// 1. Phase-accurate, self-describing pctab kind-split (must verify 100% clean disjoint streams).
	pcStart := uint64(idx) + pctabOff
	pcEnd := uint64(idx) + pclnOff
	if pctabOff < pclnOff && pcEnd <= uint64(len(b)) {
		pc := b[pcStart:pcEnd]
		n := len(pc)
		kindAt := goPclnBuildKindMap(b, ftabStart, fTab, n)
		var uv [5][]byte
		var pd [5][]byte
		clean := true
		for off := 0; off < n; off++ {
			k := kindAt[off] & 0x7F
			if k == 0 {
				continue
			}
			if (kindAt[off] & 0x80) != 0 {
				clean = false
				break
			}
			i := off
			first := true
			terminated := false
			for i < n {
				if (kindAt[i] & 0x80) != 0 {
					clean = false
					break
				}
				s := i
				var v uint64
				var sh uint
				for i < n {
					if (kindAt[i] & 0x80) != 0 {
						clean = false
						break
					}
					x := pc[i]
					kindAt[i] |= 0x80
					i++
					if sh < 64 {
						v |= uint64(x&0x7F) << sh
					}
					if (x & 0x80) == 0 {
						break
					}
					sh += 7
				}
				if !clean {
					break
				}
				uv[k] = append(uv[k], pc[s:i]...)
				if v == 0 && !first {
					terminated = true
					break
				}
				first = false
				s = i
				for i < n {
					if (kindAt[i] & 0x80) != 0 {
						clean = false
						break
					}
					x := pc[i]
					kindAt[i] |= 0x80
					i++
					if (x & 0x80) == 0 {
						break
					}
				}
				if !clean || i == s {
					clean = false
					break
				}
				pd[k] = append(pd[k], pc[s:i]...)
			}
			if !clean || !terminated {
				clean = false
				break
			}
		}
		if !clean {
			return src, false
		}
		for i := 0; i < n; i++ {
			if (kindAt[i] & 0x80) == 0 {
				uv[0] = append(uv[0], pc[i])
			}
		}
		outPC := make([]byte, 0, n)
		for k := 1; k <= 4; k++ {
			outPC = append(outPC, uv[k]...)
		}
		for k := 1; k <= 4; k++ {
			outPC = append(outPC, pd[k]...)
		}
		outPC = append(outPC, uv[0]...)
		if len(outPC) != n {
			return src, false
		}
		copy(pc, outPC)
	}

	// 2. Columnar _func fixed fields + delta on pcdata[] and funcdata[]
	var cols [11][]byte
	for k := 0; k < 11; k++ {
		cols[k] = make([]byte, nfunc*4)
	}
	rest := make([]byte, 0, regEnd-regStart-nfunc*44)
	var prevFields [6]uint32
	mono := [11]int{0, 1, -1, -1, 2, 3, 4, -1, 5, -1, -1}
	var prevPC [16]uint32
	var prevFD [16]uint32
	for i := uint64(0); i < nfunc; i++ {
		fo := ftabStart + uint64(fTab[i])
		npcdata := binary.LittleEndian.Uint32(b[fo+28:])
		nfuncdata := uint32(b[fo+43])
		for k := 0; k < 11; k++ {
			v := binary.LittleEndian.Uint32(b[fo+uint64(k)*4:])
			if m := mono[k]; m >= 0 && v != 0 {
				d := goPclnSubNZ(v, prevFields[m])
				prevFields[m] = v
				v = d
			}
			binary.LittleEndian.PutUint32(cols[k][i*4:], v)
		}
		var nextOff uint64
		if i+1 < nfunc {
			nextOff = ftabStart + uint64(fTab[i+1])
		} else {
			nextOff = fo + 44
		}
		if nextOff > fo+44 {
			tailStart := len(rest)
			rest = append(rest, b[fo+44:nextOff]...)
			tail := rest[tailStart:]
			if npcdata <= 16 && uint64(npcdata)*4 <= uint64(len(tail)) {
				for k := uint32(0); k < npcdata; k++ {
					p := uint64(k) * 4
					v := binary.LittleEndian.Uint32(tail[p:])
					if v != 0 {
						binary.LittleEndian.PutUint32(tail[p:], goPclnSubNZ(v, prevPC[k]))
						prevPC[k] = v
					}
				}
				fdBase := uint64(npcdata) * 4
				if nfuncdata <= 16 && fdBase+uint64(nfuncdata)*4 <= uint64(len(tail)) {
					for k := uint32(0); k < nfuncdata; k++ {
						p := fdBase + uint64(k)*4
						v := binary.LittleEndian.Uint32(tail[p:])
						if v != 0 {
							binary.LittleEndian.PutUint32(tail[p:], goPclnSubNZ(v, prevFD[k]))
							prevFD[k] = v
						}
					}
				}
			}
		}
	}
	wp := regStart
	for k := 0; k < 11; k++ {
		copy(b[wp:], cols[k])
		wp += uint64(len(cols[k]))
	}
	copy(b[wp:], rest)

	// 3. ftab delta in reverse
	for i := nfunc - 1; i > 0; i-- {
		binary.LittleEndian.PutUint32(b[ftabStart+i*8:], eTab[i]-eTab[i-1])
		binary.LittleEndian.PutUint32(b[ftabStart+i*8+4:], fTab[i]-fTab[i-1])
	}
	return b, true
}

// goPclnDecode reverses goPclnEncode in-place.
func goPclnDecode(b []byte) {
	magic := []byte{0xf1, 0xff, 0xff, 0xff, 0x00, 0x00}
	idx := bytes.Index(b, magic)
	if idx < 0 || idx+128 > len(b) {
		return
	}
	minLC := b[idx+6]
	ptrSize := b[idx+7]
	if ptrSize != 8 || (minLC != 1 && minLC != 2 && minLC != 4) {
		return
	}
	nfunc := binary.LittleEndian.Uint64(b[idx+8:])
	pctabOff := binary.LittleEndian.Uint64(b[idx+56:])
	pclnOff := binary.LittleEndian.Uint64(b[idx+64:])
	ftabStart := uint64(idx) + pclnOff
	if nfunc == 0 || nfunc > 500000 || pclnOff > uint64(len(b)) || ftabStart+(nfunc+1)*8 > uint64(len(b)) {
		return
	}

	// 3. Reverse ftab delta forward
	fTab := make([]uint32, nfunc)
	prevE := binary.LittleEndian.Uint32(b[ftabStart:])
	prevF := binary.LittleEndian.Uint32(b[ftabStart+4:])
	fTab[0] = prevF
	for i := uint64(1); i < nfunc; i++ {
		prevE += binary.LittleEndian.Uint32(b[ftabStart+i*8:])
		prevF += binary.LittleEndian.Uint32(b[ftabStart+i*8+4:])
		binary.LittleEndian.PutUint32(b[ftabStart+i*8:], prevE)
		binary.LittleEndian.PutUint32(b[ftabStart+i*8+4:], prevF)
		fTab[i] = prevF
	}

	// 2. Un-columnarize _func + reverse pcdata[]/funcdata[] delta
	regStart := ftabStart + uint64(fTab[0])
	regEnd := ftabStart + uint64(fTab[nfunc-1]) + 44
	if regEnd > uint64(len(b)) || regEnd < regStart+nfunc*44 {
		return
	}
	tmpF := append([]byte(nil), b[regStart:regEnd]...)
	var prevFields [6]uint32
	mono := [11]int{0, 1, -1, -1, 2, 3, 4, -1, 5, -1, -1}
	var prevPC [16]uint32
	var prevFD [16]uint32
	restPos := nfunc * 44
	for i := uint64(0); i < nfunc; i++ {
		fo := ftabStart + uint64(fTab[i])
		for k := uint64(0); k < 11; k++ {
			v := binary.LittleEndian.Uint32(tmpF[k*nfunc*4+i*4:])
			if m := mono[k]; m >= 0 && v != 0 {
				v = goPclnAddNZ(v, prevFields[m])
				prevFields[m] = v
			}
			binary.LittleEndian.PutUint32(b[fo+k*4:], v)
		}
		npcdata := binary.LittleEndian.Uint32(b[fo+28:])
		nfuncdata := uint32(b[fo+43])
		var nextOff uint64
		if i+1 < nfunc {
			nextOff = ftabStart + uint64(fTab[i+1])
		} else {
			nextOff = fo + 44
		}
		if nextOff > fo+44 {
			tlen := nextOff - (fo + 44)
			if restPos+tlen > uint64(len(tmpF)) {
				return
			}
			copy(b[fo+44:nextOff], tmpF[restPos:restPos+tlen])
			restPos += tlen
			if npcdata <= 16 && uint64(npcdata)*4 <= tlen {
				for k := uint32(0); k < npcdata; k++ {
					p := fo + 44 + uint64(k)*4
					d := binary.LittleEndian.Uint32(b[p:])
					if d != 0 {
						v := goPclnAddNZ(d, prevPC[k])
						binary.LittleEndian.PutUint32(b[p:], v)
						prevPC[k] = v
					}
				}
				fdBase := fo + 44 + uint64(npcdata)*4
				if nfuncdata <= 16 && fdBase+uint64(nfuncdata)*4 <= nextOff {
					for k := uint32(0); k < nfuncdata; k++ {
						p := fdBase + uint64(k)*4
						d := binary.LittleEndian.Uint32(b[p:])
						if d != 0 {
							v := goPclnAddNZ(d, prevFD[k])
							binary.LittleEndian.PutUint32(b[p:], v)
							prevFD[k] = v
						}
					}
				}
			}
		}
	}

	// 1. Re-interleave pctab self-describing!
	pcStart := uint64(idx) + pctabOff
	pcEnd := uint64(idx) + pclnOff
	if pctabOff < pclnOff && pcEnd <= uint64(len(b)) {
		pc := b[pcStart:pcEnd]
		n := len(pc)
		kindAt := goPclnBuildKindMap(b, ftabStart, fTab, n)
		var kindCnt [5]int
		for i := 0; i < n; i++ {
			if k := kindAt[i]; k != 0 {
				kindCnt[k]++
			}
		}
		tmpPC := append([]byte(nil), pc...)
		var uvPos, pdPos, pdCnt [5]int
		cur := 0
		for k := 1; k <= 4; k++ {
			uvPos[k] = cur
			for s := 0; s < kindCnt[k]; s++ {
				first := true
				for cur < n {
					var v uint64
					var sh uint
					for cur < n {
						x := tmpPC[cur]
						cur++
						if sh < 64 {
							v |= uint64(x&0x7F) << sh
						}
						if (x & 0x80) == 0 {
							break
						}
						sh += 7
					}
					if v == 0 && !first {
						break
					}
					first = false
					pdCnt[k]++
				}
			}
		}
		for k := 1; k <= 4; k++ {
			pdPos[k] = cur
			for p := 0; p < pdCnt[k]; p++ {
				for cur < n {
					x := tmpPC[cur]
					cur++
					if (x & 0x80) == 0 {
						break
					}
				}
			}
		}
		unrefPos := cur
		for off := 0; off < n; off++ {
			k := kindAt[off] & 0x7F
			if k == 0 {
				continue
			}
			oi := off
			first := true
			for oi < n {
				var v uint64
				var sh uint
				for uvPos[k] < n {
					x := tmpPC[uvPos[k]]
					uvPos[k]++
					pc[oi] = x
					kindAt[oi] |= 0x80
					oi++
					if sh < 64 {
						v |= uint64(x&0x7F) << sh
					}
					if (x & 0x80) == 0 {
						break
					}
					sh += 7
				}
				if v == 0 && !first {
					break
				}
				first = false
				for pdPos[k] < n {
					x := tmpPC[pdPos[k]]
					pdPos[k]++
					pc[oi] = x
					kindAt[oi] |= 0x80
					oi++
					if (x & 0x80) == 0 {
						break
					}
				}
			}
		}
		for i := 0; i < n; i++ {
			if (kindAt[i]&0x80) == 0 && unrefPos < n {
				pc[i] = tmpPC[unrefPos]
				unrefPos++
			}
		}
	}
}
