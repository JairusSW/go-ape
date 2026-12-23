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

const FilterGoPcln = "gopcln"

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

// goPclnEncode applies a 100% bijective, length-preserving structural transform to Go 1.20+
// gopclntab tables (magic 0xFFFFFFF1):
//  1. De-interleaves pctab (uvdelta, pcdelta) varint pairs in-place (uv forward, pd reversed).
//  2. Zero-preserving bijective delta-encodes monotonic uint32 offsets in cutab, _func, pcdata[], funcdata[].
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
	cuOff := binary.LittleEndian.Uint64(src[idx+40:])
	filetabOff := binary.LittleEndian.Uint64(src[idx+48:])
	pctabOff := binary.LittleEndian.Uint64(src[idx+56:])
	pclnOff := binary.LittleEndian.Uint64(src[idx+64:])
	ftabStart := uint64(idx) + pclnOff
	if nfunc == 0 || nfunc > 500000 || pclnOff > uint64(len(src)) || ftabStart+(nfunc+1)*8 > uint64(len(src)) {
		return src, false
	}
	type fe struct{ e, f uint32 }
	ftab := make([]fe, nfunc)
	var prevE, prevF uint32
	for i := uint64(0); i < nfunc; i++ {
		e := binary.LittleEndian.Uint32(src[ftabStart+i*8:])
		f := binary.LittleEndian.Uint32(src[ftabStart+i*8+4:])
		if i > 0 && (e < prevE || f < prevF) {
			return src, false
		}
		ftab[i] = fe{e, f}
		prevE, prevF = e, f
	}

	b := append([]byte(nil), src...)

	// 1. De-interleave pctab in-place: uv forward from [0..uvLen), pd reversed from [n-1..uvLen).
	pcStart := uint64(idx) + pctabOff
	pcEnd := uint64(idx) + pclnOff
	if pctabOff < pclnOff && pcEnd <= uint64(len(b)) {
		pc := b[pcStart:pcEnd]
		n := len(pc)
		tmp := make([]byte, n)
		ui := 0
		pi := n
		i := 0
		ok := true
		for i < n {
			s := i
			var v uint64
			var sh uint
			for i < n {
				x := pc[i]
				i++
				if sh < 64 {
					v |= uint64(x&0x7F) << sh
				}
				if (x & 0x80) == 0 {
					break
				}
				sh += 7
			}
			for k := s; k < i; k++ {
				tmp[ui] = pc[k]
				ui++
			}
			if v == 0 {
				continue
			}
			s = i
			for i < n {
				x := pc[i]
				i++
				if (x & 0x80) == 0 {
					break
				}
			}
			if i == s {
				ok = false
				break
			}
			for k := s; k < i; k++ {
				pi--
				tmp[pi] = pc[k]
			}
		}
		if ok && ui == pi {
			copy(pc, tmp)
		}
	}

	// 2. cutab zero-preserving delta
	cuStart := uint64(idx) + cuOff
	cuEnd := uint64(idx) + filetabOff
	if cuOff < filetabOff && cuEnd <= uint64(len(b)) && ((cuEnd-cuStart)&3) == 0 {
		var prevCU uint32
		for p := cuStart; p < cuEnd; p += 4 {
			v := binary.LittleEndian.Uint32(b[p:])
			if v != 0 {
				binary.LittleEndian.PutUint32(b[p:], goPclnSubNZ(v, prevCU))
				prevCU = v
			}
		}
	}

	// 3. _func + pcdata[] + funcdata[] zero-preserving delta
	var prevFields [6]uint32
	fOffs := [6]uint64{0, 4, 16, 20, 24, 32}
	var prevPC [16]uint32
	var prevFD [16]uint32
	for i := uint64(0); i < nfunc; i++ {
		fo := ftabStart + uint64(ftab[i].f)
		if fo+44 > uint64(len(b)) {
			continue
		}
		npcdata := binary.LittleEndian.Uint32(b[fo+28:])
		nfuncdata := uint32(b[fo+43])
		for k, rel := range fOffs {
			v := binary.LittleEndian.Uint32(b[fo+rel:])
			if v != 0 {
				binary.LittleEndian.PutUint32(b[fo+rel:], goPclnSubNZ(v, prevFields[k]))
				prevFields[k] = v
			}
		}
		if npcdata <= 16 && fo+44+uint64(npcdata)*4 <= uint64(len(b)) {
			for k := uint32(0); k < npcdata; k++ {
				p := fo + 44 + uint64(k)*4
				v := binary.LittleEndian.Uint32(b[p:])
				if v != 0 {
					binary.LittleEndian.PutUint32(b[p:], goPclnSubNZ(v, prevPC[k]))
					prevPC[k] = v
				}
			}
			fdBase := fo + 44 + uint64(npcdata)*4
			if nfuncdata <= 16 && fdBase+uint64(nfuncdata)*4 <= uint64(len(b)) {
				for k := uint32(0); k < nfuncdata; k++ {
					p := fdBase + uint64(k)*4
					v := binary.LittleEndian.Uint32(b[p:])
					if v != 0 {
						binary.LittleEndian.PutUint32(b[p:], goPclnSubNZ(v, prevFD[k]))
						prevFD[k] = v
					}
				}
			}
		}
	}

	// 4. ftab delta in reverse
	for i := nfunc - 1; i > 0; i-- {
		binary.LittleEndian.PutUint32(b[ftabStart+i*8:], ftab[i].e-ftab[i-1].e)
		binary.LittleEndian.PutUint32(b[ftabStart+i*8+4:], ftab[i].f-ftab[i-1].f)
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
	cuOff := binary.LittleEndian.Uint64(b[idx+40:])
	filetabOff := binary.LittleEndian.Uint64(b[idx+48:])
	pctabOff := binary.LittleEndian.Uint64(b[idx+56:])
	pclnOff := binary.LittleEndian.Uint64(b[idx+64:])
	ftabStart := uint64(idx) + pclnOff
	if nfunc == 0 || nfunc > 500000 || pclnOff > uint64(len(b)) || ftabStart+(nfunc+1)*8 > uint64(len(b)) {
		return
	}

	// 4. Reverse ftab delta forward
	prevE := binary.LittleEndian.Uint32(b[ftabStart:])
	prevF := binary.LittleEndian.Uint32(b[ftabStart+4:])
	for i := uint64(1); i < nfunc; i++ {
		prevE += binary.LittleEndian.Uint32(b[ftabStart+i*8:])
		prevF += binary.LittleEndian.Uint32(b[ftabStart+i*8+4:])
		binary.LittleEndian.PutUint32(b[ftabStart+i*8:], prevE)
		binary.LittleEndian.PutUint32(b[ftabStart+i*8+4:], prevF)
	}

	// 3. Reverse _func + pcdata[] + funcdata[] delta
	var prevFields [6]uint32
	fOffs := [6]uint64{0, 4, 16, 20, 24, 32}
	var prevPC [16]uint32
	var prevFD [16]uint32
	for i := uint64(0); i < nfunc; i++ {
		f := binary.LittleEndian.Uint32(b[ftabStart+i*8+4:])
		fo := ftabStart + uint64(f)
		if fo+44 > uint64(len(b)) {
			continue
		}
		npcdata := binary.LittleEndian.Uint32(b[fo+28:])
		nfuncdata := uint32(b[fo+43])
		for k, rel := range fOffs {
			d := binary.LittleEndian.Uint32(b[fo+rel:])
			if d != 0 {
				v := goPclnAddNZ(d, prevFields[k])
				binary.LittleEndian.PutUint32(b[fo+rel:], v)
				prevFields[k] = v
			}
		}
		if npcdata <= 16 && fo+44+uint64(npcdata)*4 <= uint64(len(b)) {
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
			if nfuncdata <= 16 && fdBase+uint64(nfuncdata)*4 <= uint64(len(b)) {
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

	// 2. Reverse cutab delta
	cuStart := uint64(idx) + cuOff
	cuEnd := uint64(idx) + filetabOff
	if cuOff < filetabOff && cuEnd <= uint64(len(b)) && ((cuEnd-cuStart)&3) == 0 {
		var prevCU uint32
		for p := cuStart; p < cuEnd; p += 4 {
			d := binary.LittleEndian.Uint32(b[p:])
			if d != 0 {
				v := goPclnAddNZ(d, prevCU)
				binary.LittleEndian.PutUint32(b[p:], v)
				prevCU = v
			}
		}
	}

	// 1. Re-interleave pctab
	pcStart := uint64(idx) + pctabOff
	pcEnd := uint64(idx) + pclnOff
	if pctabOff < pclnOff && pcEnd <= uint64(len(b)) {
		pc := b[pcStart:pcEnd]
		n := len(pc)
		tmp := make([]byte, n)
		ui := 0
		pi := n
		oi := 0
		for ui < pi {
			var v uint64
			var sh uint
			for ui < pi {
				x := pc[ui]
				ui++
				tmp[oi] = x
				oi++
				if sh < 64 {
					v |= uint64(x&0x7F) << sh
				}
				if (x & 0x80) == 0 {
					break
				}
				sh += 7
			}
			if v == 0 {
				continue
			}
			for pi > ui {
				pi--
				x := pc[pi]
				tmp[oi] = x
				oi++
				if (x & 0x80) == 0 {
					break
				}
			}
		}
		if oi == n {
			copy(pc, tmp)
		}
	}
}
