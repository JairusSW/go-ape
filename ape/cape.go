// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
)

// CAPE ("Compress Actually Portable Executables") is a custom executable-oriented
// compression codec built for go-ape. It combines:
//   - Multi-frame parallel container ("CAPE", 1/4/8 frames decoded across CPU cores)
//   - 4-stream branchless 11-bit LUT Huffman (0 multiplies, 16 symbols per refill)
//   - Adaptive 64 KiB blocks with Repeat_Mode LUT reuse, Raw, and RLE blocks
//   - 4 per-block literal modes: O0 Raw, O0 Sub (raw - dst[-rep0]), 4-lane (pos&3) Raw, 4-lane Sub
//   - Packed 1-byte (ll3, ml3, mode2) tokens with 1-byte rep0 ShortRep, 64-symbol offset slots,
//     and 16-symbol Huffman-coded low-4-bit alignment for ARM64/x86-64 code
//   - Optimal DP encoder with 2/3/4/6-byte hash chains & aligned-offset preference.

const (
	capeMagic        = 0x45504143 // "CAPE" little-endian
	capeHdrSize      = 8
	capeEntSize      = 12
	capeMaxFrames    = 16
	capeMaxBits      = 11
	capeAlBits       = 8
	capeMaxBlock     = 128 << 10
	capeEncBlock     = 128 << 10
	capeMaxMatch     = 32767
	capeFramePad     = 8          // 8 bytes zero tail padding for safe branchless rd64
	capeWaveDictFlag = 0x80000000 // bit 31 of ent[i].aux marks a Wave-2 internal dict end offset
)

// --- Canonical Length-Limited Huffman ---

type capeHuffCode struct {
	code uint16 // bit-reversed for LSB-first reading
	len  uint8
}

type capeHuffTable struct {
	nSym    int
	maxBits int
	single  bool
	sym     byte
	lens    [256]uint8
	codes   [256]capeHuffCode
	lut     []uint16 // (len << 8) | sym
}

func capeReverseBits(v uint16, n uint8) uint16 {
	var r uint16
	for i := uint8(0); i < n; i++ {
		r = (r << 1) | (v & 1)
		v >>= 1
	}
	return r
}

func capeBuildHuffTable(counts []uint32, nSym, maxBits int) capeHuffTable {
	t := capeHuffTable{nSym: nSym, maxBits: maxBits}
	type item struct {
		sym int
		cnt uint64
	}
	var active []item
	for i := 0; i < nSym; i++ {
		if counts[i] > 0 {
			active = append(active, item{i, uint64(counts[i])})
		}
	}
	if len(active) == 0 {
		t.single = true
		t.sym = 0
		return t
	}
	if len(active) == 1 {
		t.single = true
		t.sym = byte(active[0].sym)
		t.lens[active[0].sym] = 1
		return t
	}

	sort.Slice(active, func(i, j int) bool {
		if active[i].cnt != active[j].cnt {
			return active[i].cnt < active[j].cnt
		}
		return active[i].sym < active[j].sym
	})

	type node struct {
		cnt         uint64
		sym         int
		left, right int
	}
	nodes := make([]node, 0, 2*len(active))
	q1 := make([]int, len(active))
	for i, a := range active {
		nodes = append(nodes, node{cnt: a.cnt, sym: a.sym, left: -1, right: -1})
		q1[i] = i
	}
	var q2 []int
	popMin := func() int {
		if len(q1) == 0 {
			v := q2[0]
			q2 = q2[1:]
			return v
		}
		if len(q2) == 0 || nodes[q1[0]].cnt <= nodes[q2[0]].cnt {
			v := q1[0]
			q1 = q1[1:]
			return v
		}
		v := q2[0]
		q2 = q2[1:]
		return v
	}
	for len(q1)+len(q2) > 1 {
		a := popMin()
		b := popMin()
		id := len(nodes)
		nodes = append(nodes, node{cnt: nodes[a].cnt + nodes[b].cnt, sym: -1, left: a, right: b})
		q2 = append(q2, id)
	}
	root := popMin()
	var walk func(id, d int)
	walk = func(id, d int) {
		if nodes[id].sym >= 0 {
			if d > maxBits {
				d = maxBits
			}
			t.lens[nodes[id].sym] = uint8(d)
			return
		}
		walk(nodes[id].left, d+1)
		walk(nodes[id].right, d+1)
	}
	walk(root, 0)

	target := 1 << maxBits
	kraft := 0
	for i := 0; i < nSym; i++ {
		if l := t.lens[i]; l > 0 {
			kraft += 1 << (maxBits - int(l))
		}
	}
	for kraft > target {
		for i := 0; i < len(active) && kraft > target; i++ {
			s := active[i].sym
			if int(t.lens[s]) < maxBits {
				kraft -= 1 << (maxBits - int(t.lens[s]) - 1)
				t.lens[s]++
			}
		}
	}
	for kraft < target {
		changed := false
		for i := len(active) - 1; i >= 0 && kraft < target; i-- {
			s := active[i].sym
			if t.lens[s] > 1 {
				add := 1 << (maxBits - int(t.lens[s]))
				if kraft+add <= target {
					t.lens[s]--
					kraft += add
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
	t.buildCodes()
	return t
}

func (t *capeHuffTable) buildCodes() {
	if t.single {
		return
	}
	var blCount [16]uint16
	for i := 0; i < t.nSym; i++ {
		if l := t.lens[i]; l > 0 {
			blCount[l]++
		}
	}
	var nextCode [16]uint16
	var code uint16
	for b := 1; b <= t.maxBits; b++ {
		code = (code + blCount[b-1]) << 1
		nextCode[b] = code
	}
	for i := 0; i < t.nSym; i++ {
		if l := t.lens[i]; l > 0 {
			c := nextCode[l]
			nextCode[l]++
			t.codes[i] = capeHuffCode{code: capeReverseBits(c, l), len: l}
		}
	}
}

func (t *capeHuffTable) buildLUT() {
	if t.single {
		return
	}
	t.buildCodes()
	sz := 1 << t.maxBits
	if len(t.lut) != sz {
		t.lut = make([]uint16, sz)
	}
	for i := 0; i < t.nSym; i++ {
		l := t.lens[i]
		if l == 0 {
			continue
		}
		c := int(t.codes[i].code)
		entry := uint16(l)<<8 | uint16(i)
		step := 1 << l
		for j := c; j < sz; j += step {
			t.lut[j] = entry
		}
	}
}

func capeHuffCovers(t *capeHuffTable, syms []byte) bool {
	if len(syms) == 0 {
		return true
	}
	if t.single {
		for _, s := range syms {
			if s != t.sym {
				return false
			}
		}
		return true
	}
	for _, s := range syms {
		if int(s) >= t.nSym || t.lens[s] == 0 {
			return false
		}
	}
	return true
}

// Serialize Huffman code lengths:
// mode=0: single symbol [0, sym]
// mode=1: 4-bit nibbles (0..11 = code len; 12=2 zeros, 13=3 zeros, 14=6 zeros, 15=18 zeros)
func capeSerializeHuff(t *capeHuffTable) []byte {
	if t.single {
		return []byte{0, t.sym}
	}
	hi := t.nSym
	for hi > 0 && t.lens[hi-1] == 0 {
		hi--
	}
	if hi == 0 {
		return []byte{0, 0}
	}
	var nibs []uint8
	for i := 0; i < hi; {
		if t.lens[i] == 0 {
			run := 0
			for i+run < hi && t.lens[i+run] == 0 {
				run++
			}
			i += run
			for run >= 18 {
				nibs = append(nibs, 15)
				run -= 18
			}
			for run >= 6 {
				nibs = append(nibs, 14)
				run -= 6
			}
			for run >= 3 {
				nibs = append(nibs, 13)
				run -= 3
			}
			for run >= 2 {
				nibs = append(nibs, 12)
				run -= 2
			}
			for run > 0 {
				nibs = append(nibs, 0)
				run--
			}
		} else {
			nibs = append(nibs, t.lens[i])
			i++
		}
	}
	out := make([]byte, 2+(len(nibs)+1)/2)
	out[0] = 1
	out[1] = byte(hi - 1)
	for i, nb := range nibs {
		if i&1 == 0 {
			out[2+i/2] = nb
		} else {
			out[2+i/2] |= nb << 4
		}
	}
	return out
}

func capeDeserializeHuff(src []byte, pos *int, nSym, maxBits int) (capeHuffTable, error) {
	t := capeHuffTable{nSym: nSym, maxBits: maxBits}
	if *pos+2 > len(src) {
		return t, errors.New("cape: truncated huff table")
	}
	mode := src[*pos]
	*pos++
	if mode == 0 {
		s := src[*pos]
		*pos++
		if int(s) >= nSym {
			return t, errors.New("cape: invalid single huff symbol")
		}
		t.single = true
		t.sym = s
		return t, nil
	}
	if mode != 1 {
		return t, errors.New("cape: invalid huff table mode")
	}
	hi := int(src[*pos]) + 1
	*pos++
	if hi > nSym {
		return t, errors.New("cape: huff symbol range overflow")
	}
	sym := 0
	nibIdx := 0
	for sym < hi {
		bi := *pos + (nibIdx >> 1)
		if bi >= len(src) {
			return t, errors.New("cape: truncated huff lengths")
		}
		b := src[bi]
		nb := b & 15
		if nibIdx&1 != 0 {
			nb = b >> 4
		}
		nibIdx++
		switch {
		case int(nb) <= maxBits:
			t.lens[sym] = nb
			sym++
		case nb == 12:
			sym += 2
		case nb == 13:
			sym += 3
		case nb == 14:
			sym += 6
		case nb == 15:
			sym += 18
		default:
			return t, errors.New("cape: invalid huff length")
		}
		if sym > hi {
			return t, errors.New("cape: huff zero-run overflow")
		}
	}
	*pos += (nibIdx + 1) >> 1

	// Validate Kraft sum <= 1<<maxBits
	kraft := 0
	for i := 0; i < hi; i++ {
		if l := t.lens[i]; l > 0 {
			kraft += 1 << (maxBits - int(l))
		}
	}
	if kraft == 0 || kraft > (1<<maxBits) {
		return t, errors.New("cape: invalid huff kraft sum")
	}
	t.buildLUT()
	return t, nil
}

// Encode a byte slice into 4 interleaved LSB-first Huffman bitstreams:
// [len0:u16][len1:u16][len2:u16][len3:u16][s0][s1][s2][s3]
func capeEncodeHuff4Body(syms []byte, t *capeHuffTable) []byte {
	if len(syms) == 0 || t.single {
		return nil
	}
	var streams [4][]byte
	for l := 0; l < 4; l++ {
		var acc uint64
		var nb uint
		buf := make([]byte, 0, len(syms)/4+8)
		for i := l; i < len(syms); i += 4 {
			hc := t.codes[syms[i]]
			acc |= uint64(hc.code) << nb
			nb += uint(hc.len)
			for nb >= 8 {
				buf = append(buf, byte(acc))
				acc >>= 8
				nb -= 8
			}
		}
		if nb > 0 {
			buf = append(buf, byte(acc))
		}
		streams[l] = buf
	}
	tot := 8 + len(streams[0]) + len(streams[1]) + len(streams[2]) + len(streams[3])
	out := make([]byte, 0, tot)
	for l := 0; l < 4; l++ {
		out = binary.LittleEndian.AppendUint16(out, uint16(len(streams[l])))
	}
	for l := 0; l < 4; l++ {
		out = append(out, streams[l]...)
	}
	return out
}

// Encode 4 separate lane slices (each with its own Huffman table) into 4 streams:
// [len0:u16][len1:u16][len2:u16][len3:u16][s0][s1][s2][s3]
func capeEncodeHuffLanesBody(lanes *[4][]byte, tabs *[4]capeHuffTable) []byte {
	var streams [4][]byte
	for l := 0; l < 4; l++ {
		if len(lanes[l]) == 0 || tabs[l].single {
			continue
		}
		var acc uint64
		var nb uint
		buf := make([]byte, 0, len(lanes[l])+8)
		for _, v := range lanes[l] {
			hc := tabs[l].codes[v]
			acc |= uint64(hc.code) << nb
			nb += uint(hc.len)
			for nb >= 8 {
				buf = append(buf, byte(acc))
				acc >>= 8
				nb -= 8
			}
		}
		if nb > 0 {
			buf = append(buf, byte(acc))
		}
		streams[l] = buf
	}
	tot := 8 + len(streams[0]) + len(streams[1]) + len(streams[2]) + len(streams[3])
	out := make([]byte, 0, tot)
	for l := 0; l < 4; l++ {
		out = binary.LittleEndian.AppendUint16(out, uint16(len(streams[l])))
	}
	for l := 0; l < 4; l++ {
		out = append(out, streams[l]...)
	}
	return out
}

func capeDecodeHuffStream(src []byte, t *capeHuffTable, dst []byte) error {
	if len(dst) == 0 {
		return nil
	}
	if t.single {
		for i := range dst {
			dst[i] = t.sym
		}
		return nil
	}
	mask := uint64((1 << t.maxBits) - 1)
	var acc uint64
	var nb uint
	p := 0
	for i := range dst {
		for nb < uint(t.maxBits) && p < len(src) {
			acc |= uint64(src[p]) << nb
			nb += 8
			p++
		}
		e := t.lut[acc&mask]
		cl := uint(e >> 8)
		if cl == 0 || cl > nb {
			return errors.New("cape: huff stream underrun")
		}
		dst[i] = byte(e)
		acc >>= cl
		nb -= cl
	}
	return nil
}

func capeDecodeHuff4Body(src []byte, t *capeHuffTable, dst []byte) error {
	n := len(dst)
	if n == 0 {
		return nil
	}
	if t.single {
		for i := range dst {
			dst[i] = t.sym
		}
		return nil
	}
	if len(src) < 8 {
		return errors.New("cape: truncated huff4 header")
	}
	var lens [4]int
	off := 8
	for l := 0; l < 4; l++ {
		lens[l] = int(binary.LittleEndian.Uint16(src[l*2:]))
		if lens[l] > len(src)-off {
			return errors.New("cape: huff4 stream out of bounds")
		}
		off += lens[l]
	}
	var subs [4][]byte
	p := 8
	for l := 0; l < 4; l++ {
		subs[l] = src[p : p+lens[l]]
		p += lens[l]
	}
	mask := uint64((1 << t.maxBits) - 1)
	var acc [4]uint64
	var nb [4]uint
	var sp [4]int
	for i := 0; i < n; i++ {
		l := i & 3
		for nb[l] < uint(t.maxBits) && sp[l] < len(subs[l]) {
			acc[l] |= uint64(subs[l][sp[l]]) << nb[l]
			nb[l] += 8
			sp[l]++
		}
		e := t.lut[acc[l]&mask]
		cl := uint(e >> 8)
		if cl == 0 || cl > nb[l] {
			return errors.New("cape: huff4 symbol underrun")
		}
		dst[i] = byte(e)
		acc[l] >>= cl
		nb[l] -= cl
	}
	return nil
}

// --- Varint & Bitstream helpers ---

func capeWriteVarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func capeReadVarint(src []byte, pos *int) (uint64, error) {
	var v uint64
	var shift uint
	for *pos < len(src) {
		b := src[*pos]
		*pos++
		v |= uint64(b&0x7F) << shift
		if b&0x80 == 0 {
			return v, nil
		}
		shift += 7
		if shift > 56 {
			return 0, errors.New("cape: varint overflow")
		}
	}
	return 0, errors.New("cape: truncated varint")
}

// --- Token & Offset Coding ---
// Token byte: (ll3 << 5) | (ml3 << 2) | mode2
//   ll3   = 0..6 (exact ll), 7 (7 + varint)
//   mode2 = 0 (rep0), 1 (rep1), 2 (rep2), 3 (new offset)
//   ml3   = for mode2 == 0: 0 = 1-byte ShortRep, 1..6 = ml 2..7, 7 = 8 + varint
//           for mode2 != 0: 0..6 = ml 2..8, 7 = 9 + varint

func capeMakeToken(ll, ml, mode int) byte {
	ll3 := ll
	if ll3 > 7 {
		ll3 = 7
	}
	var ml3 int
	if mode == 0 {
		ml3 = ml - 1
	} else {
		ml3 = ml - 2
	}
	if ml3 > 7 {
		ml3 = 7
	}
	return byte((ll3 << 5) | (ml3 << 2) | mode)
}

// Offset coding for mode == 3:
//
//	off <= 16: slot = off - 1 (0..15), eb = 0, al = -1
//	off > 16:  d = off - 1; b = bits.Len(d)-1 (>=4); sub = (d>>(b-1))&1;
//	           slot = 16 + (b-4)*2 + sub; totalLow = b-1 (>=3);
//	           if totalLow >= 4: al = d & 15, eb = totalLow - 4, ev = (d >> 4) & ((1<<eb)-1)
//	           else (totalLow == 3): al = d & 7, eb = 0, ev = 0
func capeOffToSlot(off int) (slot byte, eb uint, ev uint32, al int) {
	d := off - 1
	if d < 16 {
		return byte(d), 0, 0, -1
	}
	b := uint(bits.Len(uint(d)) - 1)
	sub := (d >> (b - 1)) & 1
	slot = byte(16 + int(b-4)*2 + sub)
	totalLow := b - 1
	if totalLow >= 4 {
		eb = totalLow - 4
		ev = uint32((d >> 4) & ((1 << eb) - 1))
		return slot, eb, ev, d & 15
	}
	return slot, 0, 0, d & 7
}

func capeMLToOfCtx(ml int) int {
	c := ml - 2
	if c < 0 {
		return 0
	}
	if c > 3 {
		return 3
	}
	return c
}

// --- Match Finder (2/3/4/6-byte hash chains) ---

const (
	capeH3Bits = 17
	capeH3Size = 1 << capeH3Bits
	capeH4Bits = 20
	capeH4Size = 1 << capeH4Bits
)

const (
	capeMaxDist3 = 1 << 19
	capeMaxDist4 = 1 << 23
	capeMaxDist6 = 1 << 23
)

// capeDictIndex holds a shared, immutable hash-chain index for a dictionary so
// all frames in capeBytesLevel share one index instead of duplicating it N times.
type capeDictIndex struct {
	dict   []byte
	head3  []int32
	head4  []int32
	head6  []int32
	prev3  []int32
	p3Base int
	prev4  []int32
	prev6  []int32
}

func newCapeDictIndex(dict []byte) *capeDictIndex {
	if len(dict) == 0 {
		return nil
	}
	// Cap the indexed dictionary suffix to 4 MiB so prev4+prev6 stay <= 32 MiB
	// instead of 64 MiB while still capturing the shared rodata/gopclntab tail.
	const maxDictIndexBytes = 4 << 20
	if len(dict) > maxDictIndexBytes {
		dict = dict[len(dict)-maxDictIndexBytes:]
	}
	n := len(dict)
	di := &capeDictIndex{
		dict:  dict,
		head3: make([]int32, capeH3Size),
		head4: make([]int32, capeH4Size),
		head6: make([]int32, capeH4Size),
		prev4: make([]int32, n),
		prev6: make([]int32, n),
	}
	for i := range di.head3 {
		di.head3[i] = -1
	}
	for i := range di.head4 {
		di.head4[i], di.head6[i] = -1, -1
	}
	if n > capeMaxDist3 {
		di.p3Base = n - capeMaxDist3
	}
	di.prev3 = make([]int32, n-di.p3Base)
	for i := 0; i < n; i++ {
		if i >= di.p3Base {
			if i+3 <= n {
				h3 := ((uint32(dict[i])<<16 | uint32(dict[i+1])<<8 | uint32(dict[i+2])) * 2654435761) >> (32 - capeH3Bits)
				di.prev3[i-di.p3Base] = di.head3[h3]
				di.head3[h3] = int32(i)
			} else {
				di.prev3[i-di.p3Base] = -1
			}
		}
		if i+4 <= n {
			v := binary.LittleEndian.Uint32(dict[i:])
			h4 := (v * 2654435761) >> (32 - capeH4Bits)
			di.prev4[i] = di.head4[h4]
			di.head4[h4] = int32(i)
		} else {
			di.prev4[i] = -1
		}
		if i+6 <= n {
			v6 := uint64(binary.LittleEndian.Uint32(dict[i:])) | (uint64(binary.LittleEndian.Uint16(dict[i+4:])) << 32)
			h6 := (v6 * 11400714819323198485) >> (64 - capeH4Bits)
			di.prev6[i] = di.head6[h6]
			di.head6[h6] = int32(i)
		} else {
			di.prev6[i] = -1
		}
	}
	return di
}

type capeMatchFinder struct {
	di    *capeDictIndex
	dict  []byte
	chunk []byte
	dlen  int
	prev3 []int32
	prev4 []int32
	prev6 []int32
}

func newCapeMatchFinder(dict, data []byte) *capeMatchFinder {
	return newCapeMatchFinderWithDict(newCapeDictIndex(dict), data)
}

type capeRevStep struct {
	ml   uint16
	off  int32
	mode int8
}

type capeHeadScratch struct {
	head3 []int32
	head4 []int32
	head6 []int32
}

type capeWorkerScratch struct {
	prev3  []int32
	prev4  []int32
	prev6  []int32
	dpBuf  []capeDPState
	mc     *capeMatchCache
	rev    []capeRevStep
	lowMem bool
}

var (
	capeGlobalSemOnce sync.Once
	capeGlobalSem     chan struct{}
	capeLowMemSem     = make(chan struct{}, 2)
	capeLowMemCount   int32
	capeScratchPool   sync.Pool
	capeHeadSem       = make(chan struct{}, 1)
	capeHeadPool      sync.Pool
	// capeHeavyIdxMu serializes large transient index allocations (qsufsort ~70 MiB
	// and cross-arch CAPE extDI ~42 MiB) so at most one heavy index is live at once.
	capeHeavyIdxMu sync.Mutex
)

func capeAcquireHead() *capeHeadScratch {
	capeHeadSem <- struct{}{}
	if v := capeHeadPool.Get(); v != nil {
		return v.(*capeHeadScratch)
	}
	return &capeHeadScratch{
		head3: make([]int32, capeH3Size),
		head4: make([]int32, capeH4Size),
		head6: make([]int32, capeH4Size),
	}
}

func capeReleaseHead(hs *capeHeadScratch) {
	capeHeadPool.Put(hs)
	<-capeHeadSem
}

func capeAcquireWorker(level int) *capeWorkerScratch {
	capeGlobalSemOnce.Do(func() {
		n := runtime.NumCPU()
		if n > 8 {
			n = 8
		}
		if n < 1 {
			n = 1
		}
		capeGlobalSem = make(chan struct{}, n)
	})
	lowMem := atomic.LoadInt32(&capeLowMemCount) > 0
	if lowMem {
		capeLowMemSem <- struct{}{}
	} else {
		capeGlobalSem <- struct{}{}
	}
	var ws *capeWorkerScratch
	if v := capeScratchPool.Get(); v != nil {
		ws = v.(*capeWorkerScratch)
		if level != 1 && ws.mc == nil {
			ws.mc = newCapeMatchCache(capeEncBlock)
		}
	} else {
		ws = newCapeWorkerScratch(level)
	}
	ws.lowMem = lowMem
	return ws
}

func capeReleaseWorker(ws *capeWorkerScratch) {
	lowMem := ws.lowMem
	if lowMem && cap(ws.prev3) > 300<<10 {
		ws.prev3, ws.prev4, ws.prev6 = nil, nil, nil
	}
	capeScratchPool.Put(ws)
	if lowMem {
		<-capeLowMemSem
	} else {
		<-capeGlobalSem
	}
}

func newCapeWorkerScratch(level int) *capeWorkerScratch {
	ws := &capeWorkerScratch{
		dpBuf: make([]capeDPState, capeEncBlock+1),
	}
	if level != 1 {
		ws.mc = newCapeMatchCache(capeEncBlock)
	}
	return ws
}

func (ws *capeWorkerScratch) ensurePrev(m int) {
	if cap(ws.prev3) < m {
		ws.prev3 = make([]int32, m)
		ws.prev4 = make([]int32, m)
		ws.prev6 = make([]int32, m)
	} else {
		ws.prev3 = ws.prev3[:m]
		ws.prev4 = ws.prev4[:m]
		ws.prev6 = ws.prev6[:m]
	}
}

func newCapeMatchFinderWithScratch(di *capeDictIndex, data []byte, ws *capeWorkerScratch) *capeMatchFinder {
	var prev3, prev4, prev6 []int32
	m := len(data)
	if ws != nil {
		ws.ensurePrev(m)
		prev3, prev4, prev6 = ws.prev3, ws.prev4, ws.prev6
	} else {
		prev3 = make([]int32, m)
		prev4 = make([]int32, m)
		prev6 = make([]int32, m)
	}
	hs := capeAcquireHead()
	head3, head4, head6 := hs.head3, hs.head4, hs.head6
	var dict []byte
	dlen := 0
	if di != nil {
		dict = di.dict
		dlen = len(dict)
		copy(head3, di.head3)
		copy(head4, di.head4)
		copy(head6, di.head6)
	} else {
		for i := range head3 {
			head3[i] = -1
		}
		for i := range head4 {
			head4[i], head6[i] = -1, -1
		}
	}
	for i := 0; i < m; i++ {
		pos := int32(dlen + i)
		prev3[i], prev4[i], prev6[i] = -1, -1, -1
		if i+3 <= m {
			h3 := ((uint32(data[i])<<16 | uint32(data[i+1])<<8 | uint32(data[i+2])) * 2654435761) >> (32 - capeH3Bits)
			prev3[i] = head3[h3]
			head3[h3] = pos
		}
		if i+4 <= m {
			v := binary.LittleEndian.Uint32(data[i:])
			h4 := (v * 2654435761) >> (32 - capeH4Bits)
			prev4[i] = head4[h4]
			head4[h4] = pos
		}
		if i+6 <= m {
			v6 := uint64(binary.LittleEndian.Uint32(data[i:])) | (uint64(binary.LittleEndian.Uint16(data[i+4:])) << 32)
			h6 := (v6 * 11400714819323198485) >> (64 - capeH4Bits)
			prev6[i] = head6[h6]
			head6[h6] = pos
		}
	}
	capeReleaseHead(hs)
	return &capeMatchFinder{di: di, dict: dict, chunk: data, dlen: dlen, prev3: prev3, prev4: prev4, prev6: prev6}
}

func newCapeMatchFinderWithDict(di *capeDictIndex, data []byte) *capeMatchFinder {
	return newCapeMatchFinderWithScratch(di, data, nil)
}

func (mf *capeMatchFinder) byteAt(pos int) byte {
	if pos < mf.dlen {
		return mf.dict[pos]
	}
	return mf.chunk[pos-mf.dlen]
}

func (mf *capeMatchFinder) u32At(pos int) uint32 {
	if pos >= mf.dlen {
		return binary.LittleEndian.Uint32(mf.chunk[pos-mf.dlen:])
	}
	if pos+4 <= mf.dlen {
		return binary.LittleEndian.Uint32(mf.dict[pos:])
	}
	return uint32(mf.byteAt(pos)) | uint32(mf.byteAt(pos+1))<<8 | uint32(mf.byteAt(pos+2))<<16 | uint32(mf.byteAt(pos+3))<<24
}

func (mf *capeMatchFinder) u16At(pos int) uint16 {
	if pos >= mf.dlen {
		return binary.LittleEndian.Uint16(mf.chunk[pos-mf.dlen:])
	}
	if pos+2 <= mf.dlen {
		return binary.LittleEndian.Uint16(mf.dict[pos:])
	}
	return uint16(mf.byteAt(pos)) | uint16(mf.byteAt(pos+1))<<8
}

func (mf *capeMatchFinder) matchLen(p, pos, ml, lim int) int {
	ci := pos - mf.dlen
	chunk := mf.chunk
	if p >= mf.dlen {
		pi := p - mf.dlen
		for ml+8 <= lim && binary.LittleEndian.Uint64(chunk[pi+ml:]) == binary.LittleEndian.Uint64(chunk[ci+ml:]) {
			ml += 8
		}
		for ml < lim && chunk[pi+ml] == chunk[ci+ml] {
			ml++
		}
		return ml
	}
	dict := mf.dict
	dlen := mf.dlen
	for ml+8 <= lim && p+ml+8 <= dlen && binary.LittleEndian.Uint64(dict[p+ml:]) == binary.LittleEndian.Uint64(chunk[ci+ml:]) {
		ml += 8
	}
	for ml < lim && p+ml < dlen && dict[p+ml] == chunk[ci+ml] {
		ml++
	}
	for ml < lim && p+ml >= dlen && chunk[p+ml-dlen] == chunk[ci+ml] {
		ml++
	}
	return ml
}

func (mf *capeMatchFinder) prev3At(pos int) int32 {
	if pos >= mf.dlen {
		return mf.prev3[pos-mf.dlen]
	}
	if mf.di != nil && pos >= mf.di.p3Base {
		return mf.di.prev3[pos-mf.di.p3Base]
	}
	return -1
}

func (mf *capeMatchFinder) prev4At(pos int) int32 {
	if pos >= mf.dlen {
		return mf.prev4[pos-mf.dlen]
	}
	if mf.di != nil {
		return mf.di.prev4[pos]
	}
	return -1
}

func (mf *capeMatchFinder) prev6At(pos int) int32 {
	if pos >= mf.dlen {
		return mf.prev6[pos-mf.dlen]
	}
	if mf.di != nil {
		return mf.di.prev6[pos]
	}
	return -1
}

// --- Optimal DP Parser ---

type capeSeq struct{ ll, ml, off, mode int }

type capeCostModel struct {
	deltaFirst int // 0=raw, 1=sub, 2=xor
	deltaRest  int
	litFirst   [4][256]float32
	litRest    [4][256]float32
	tokCost    [4][256]float32
	offCost    [4][64]float32
	alCost     [16]float32
}

func capeApplyDelta(b, ref byte, mode int) byte {
	if mode == 1 {
		return byte(b - ref)
	}
	if mode == 2 {
		return b ^ ref
	}
	return b
}

func capeDefaultCosts(dFirst, dRest int) capeCostModel {
	var cm capeCostModel
	cm.deltaFirst = dFirst
	cm.deltaRest = dRest
	for l := 0; l < 4; l++ {
		for i := 0; i < 256; i++ {
			cm.litFirst[l][i] = 6.2
			cm.litRest[l][i] = 6.8
		}
		for i := 0; i < 64; i++ {
			cm.offCost[l][i] = 5.5
		}
	}
	for l := 0; l < 4; l++ {
		for i := 0; i < 256; i++ {
			cm.tokCost[l][i] = 6.5
		}
	}
	for i := 0; i < 16; i++ {
		cm.alCost[i] = 3.5
	}
	return cm
}

func capeVarintBits(v int) float32 {
	if v < 128 {
		return 8
	}
	if v < 16384 {
		return 16
	}
	return 24
}

func (cm *capeCostModel) matchCost(seqPos4, ll, ml, off, mode int) float32 {
	tok := capeMakeToken(ll, ml, mode)
	c := cm.tokCost[seqPos4][tok]
	if ll >= 7 {
		c += capeVarintBits(ll - 7)
	}
	if mode == 0 {
		if ml >= 8 {
			c += capeVarintBits(ml - 8)
		}
	} else {
		if ml >= 9 {
			c += capeVarintBits(ml - 9)
		}
	}
	if mode == 3 {
		if off < 0 {
			c += cm.offCost[capeMLToOfCtx(ml)][63]
		} else {
			slot, eb, _, al := capeOffToSlot(off)
			c += cm.offCost[capeMLToOfCtx(ml)][slot] + float32(eb)
			if al >= 0 {
				c += cm.alCost[al]
			}
		}
	}
	return c
}

type capeDPState struct {
	cost   float32
	prev   int32
	off    int32
	litRun uint32
	rep    [4]int32
	ml     uint16
	mode   int8
}

type capeMatchCand struct {
	length uint16
	off    int32
}

type capeMatchCache struct {
	ready []uint8
	start []int32
	count []uint8
	cands []capeMatchCand
}

func newCapeMatchCache(blen int) *capeMatchCache {
	return &capeMatchCache{
		ready: make([]uint8, blen),
		start: make([]int32, blen),
		count: make([]uint8, blen),
		cands: make([]capeMatchCand, 0, blen),
	}
}

func (mc *capeMatchCache) reset(blen int) {
	r := mc.ready[:blen]
	for i := range r {
		r[i] = 0
	}
	mc.cands = mc.cands[:0]
}

func capeLevelParams(level int) (steps3, steps4, steps6 int) {
	switch level {
	case 1:
		return 8, 20, 24
	case 2:
		return 32, 96, 128
	default:
		return 64, 192, 256
	}
}

func capeOptimalParse(mf *capeMatchFinder, mc *capeMatchCache, dpBuf []capeDPState, revBuf *[]capeRevStep, blockStart, blockEnd int, initRep [4]int32, cm *capeCostModel, level int) ([]capeSeq, [4]int32) {
	steps3Max, steps4Max, steps6Max := capeLevelParams(level)
	chunk := mf.chunk
	dlen := mf.dlen
	blen := blockEnd - blockStart
	dp := dpBuf[:blen+1]
	const inf = float32(1e30)
	for i := range dp {
		dp[i].cost = inf
	}
	dp[0].cost = 0
	dp[0].rep = initRep

	var cands [32]capeMatchCand
	for i := 0; i < blen; i++ {
		st := dp[i]
		if st.cost >= inf {
			continue
		}
		pos := blockStart + i
		ci := pos - dlen
		p4 := ci & 3

		// 1. Literal
		var lc float32
		if st.litRun == 0 {
			b := chunk[ci]
			if cm.deltaFirst != 0 && pos >= int(st.rep[0]) {
				b = capeApplyDelta(b, mf.byteAt(pos-int(st.rep[0])), cm.deltaFirst)
			}
			lc = st.cost + cm.litFirst[p4][b]
		} else {
			b := chunk[ci]
			if cm.deltaRest != 0 && pos >= int(st.rep[0]) {
				b = capeApplyDelta(b, mf.byteAt(pos-int(st.rep[0])), cm.deltaRest)
			}
			lc = st.cost + cm.litRest[p4][b]
		}
		if lc < dp[i+1].cost {
			dp[i+1] = capeDPState{cost: lc, prev: int32(i), mode: -1, litRun: st.litRun + 1, rep: st.rep}
		}

		seqPos4 := (ci - int(st.litRun)) & 3

		// 1b. 1-byte rep0 ShortRep
		if off0 := int(st.rep[0]); off0 > 0 && off0 <= pos && chunk[ci] == mf.byteAt(pos-off0) {
			sc := st.cost + cm.matchCost(seqPos4, int(st.litRun), 1, off0, 0)
			if sc < dp[i+1].cost {
				dp[i+1] = capeDPState{cost: sc, prev: int32(i), ml: 1, off: int32(off0), mode: 0, rep: st.rep}
			}
		}

		rem := blen - i
		if rem < 2 {
			continue
		}
		lim := rem
		if lim > capeMaxMatch {
			lim = capeMaxMatch
		}

		// Fast uniform run skip (e.g. EXDiff zero-runs)
		if rem >= 64 && pos >= 1 {
			v0 := chunk[ci]
			if mf.byteAt(pos-1) == v0 && chunk[ci+1] == v0 && chunk[ci+2] == v0 && chunk[ci+3] == v0 {
				ml := 4
				for ml < lim && chunk[ci+ml] == v0 {
					ml++
				}
				if ml >= 64 {
					mode := 3
					offArg := 1
					newRep := [4]int32{1, st.rep[0], st.rep[1], st.rep[2]}
					for r := 0; r < 4; r++ {
						if st.rep[r] == 1 {
							if r < 3 {
								mode = r
								newRep = st.rep
								if r == 1 {
									newRep[1], newRep[0] = newRep[0], 1
								} else if r == 2 {
									newRep[2], newRep[1], newRep[0] = newRep[1], newRep[0], 1
								}
							} else {
								mode = 3
								offArg = -1
								newRep = [4]int32{1, st.rep[0], st.rep[1], st.rep[2]}
							}
							break
						}
					}
					mcCost := st.cost + cm.matchCost(seqPos4, int(st.litRun), ml, offArg, mode)
					if mcCost < dp[i+ml].cost {
						dp[i+ml] = capeDPState{cost: mcCost, prev: int32(i), ml: uint16(ml), off: int32(offArg), mode: int8(mode), rep: newRep}
					}
					if dp[i+ml].cost < inf {
						i += ml - 1
					}
					continue
				}
			}
		}

		// 2. rep0..rep3 (len >= 2)
		maxRepLen := 0
		for r := 0; r < 4; r++ {
			off := int(st.rep[r])
			if off <= 0 || off > pos {
				continue
			}
			if chunk[ci] != mf.byteAt(pos-off) || chunk[ci+1] != mf.byteAt(pos+1-off) {
				continue
			}
			ml := mf.matchLen(pos-off, pos, 2, lim)
			if ml > maxRepLen {
				maxRepLen = ml
			}
			newRep := st.rep
			modeR := r
			offR := off
			if r == 1 {
				newRep[1], newRep[0] = newRep[0], int32(off)
			} else if r == 2 {
				newRep[2], newRep[1], newRep[0] = newRep[1], newRep[0], int32(off)
			} else if r == 3 {
				newRep = [4]int32{int32(off), st.rep[0], st.rep[1], st.rep[2]}
				modeR = 3
				offR = -1
			}
			tryR := func(l int) {
				mcCost := st.cost + cm.matchCost(seqPos4, int(st.litRun), l, offR, modeR)
				if mcCost < dp[i+l].cost {
					dp[i+l] = capeDPState{cost: mcCost, prev: int32(i), ml: uint16(l), off: int32(offR), mode: int8(modeR), rep: newRep}
				}
			}
			if ml <= 16 {
				for l := 2; l <= ml; l++ {
					tryR(l)
				}
			} else {
				tryR(ml)
				tryR(ml - 1)
				tryR(2)
				tryR(4)
				tryR(8)
			}
		}
		if maxRepLen >= 128 {
			if maxRepLen >= 256 && dp[i+maxRepLen].cost < inf {
				i += maxRepLen - 1
			}
			continue
		}

		// 2b. Close 2-byte match (direct 1-entry hash lookup in capeMaxDist2 window)
		// (omitted when prev2 is not populated; 3B/4B/6B chains + rep0..rep3 cover >=2B matches)

		// 3. 3B / 4B / 6B hash chains with aligned-offset preference (cached per block across DP passes)
		nc := 0
		var candsSlice []capeMatchCand
		if mc != nil && mc.ready[i] != 0 {
			stIdx := int(mc.start[i])
			nc = int(mc.count[i])
			candsSlice = mc.cands[stIdx : stIdx+nc]
		} else {
			bestLen := 2
			bestAligned := false
			if rem >= 3 {
				p := mf.prev3At(pos)
				for steps := 0; p >= 0 && steps < steps3Max; steps++ {
					off := pos - int(p)
					if off > capeMaxDist3 {
						break
					}
					if mf.byteAt(int(p)) == chunk[ci] && mf.byteAt(int(p)+1) == chunk[ci+1] && mf.byteAt(int(p)+2) == chunk[ci+2] {
						ml := mf.matchLen(int(p), pos, 3, lim)
						aligned := (off & 3) == 0
						if ml > bestLen || (ml == bestLen && nc > 0 && (off < int(cands[nc-1].off) || (aligned && !bestAligned && off <= int(cands[nc-1].off)*2))) {
							if ml > bestLen {
								bestLen = ml
								bestAligned = aligned
								if nc < len(cands) {
									cands[nc] = capeMatchCand{uint16(ml), int32(off)}
									nc++
								}
							} else {
								bestAligned = bestAligned || aligned
								cands[nc-1].off = int32(off)
							}
							if ml >= lim || ml >= 128 {
								break
							}
						}
					}
					p = mf.prev3At(int(p))
				}
			}
			if rem >= 4 && bestLen < 128 && bestLen < lim {
				p := mf.prev4At(pos)
				v0 := binary.LittleEndian.Uint32(chunk[ci:])
				for steps := 0; p >= 0 && steps < steps4Max; steps++ {
					off := pos - int(p)
					if off > capeMaxDist4 {
						break
					}
					if bestLen < lim && mf.byteAt(int(p)+bestLen-1) == chunk[ci+bestLen-1] && mf.u32At(int(p)) == v0 {
						ml := mf.matchLen(int(p), pos, 4, lim)
						aligned := (off & 3) == 0
						if ml > bestLen || (ml == bestLen && nc > 0 && (off < int(cands[nc-1].off) || (aligned && !bestAligned && off <= int(cands[nc-1].off)*2))) {
							if ml > bestLen {
								bestLen = ml
								bestAligned = aligned
								if nc < len(cands) {
									cands[nc] = capeMatchCand{uint16(ml), int32(off)}
									nc++
								}
							} else {
								bestAligned = bestAligned || aligned
								cands[nc-1].off = int32(off)
							}
							if ml >= lim || ml >= 256 {
								break
							}
						}
					}
					p = mf.prev4At(int(p))
				}
			}
			if rem >= 6 && bestLen < 256 && bestLen < lim {
				p := mf.prev6At(pos)
				v0 := binary.LittleEndian.Uint32(chunk[ci:])
				v1 := binary.LittleEndian.Uint16(chunk[ci+4:])
				for steps := 0; p >= 0 && steps < steps6Max; steps++ {
					off := pos - int(p)
					if off > capeMaxDist6 {
						break
					}
					if bestLen < lim && mf.byteAt(int(p)+bestLen-1) == chunk[ci+bestLen-1] &&
						mf.u32At(int(p)) == v0 &&
						mf.u16At(int(p)+4) == v1 {
						ml := mf.matchLen(int(p), pos, 6, lim)
						aligned := (off & 3) == 0
						if ml > bestLen || (ml == bestLen && nc > 0 && (off < int(cands[nc-1].off) || (aligned && !bestAligned && off <= int(cands[nc-1].off)*2))) {
							if ml > bestLen {
								bestLen = ml
								bestAligned = aligned
								if nc < len(cands) {
									cands[nc] = capeMatchCand{uint16(ml), int32(off)}
									nc++
								}
							} else {
								bestAligned = bestAligned || aligned
								cands[nc-1].off = int32(off)
							}
							if ml >= lim || ml >= 512 {
								break
							}
						}
					}
					p = mf.prev6At(int(p))
				}
			}
			candsSlice = cands[:nc]
			if mc != nil {
				mc.start[i] = int32(len(mc.cands))
				mc.count[i] = uint8(nc)
				mc.cands = append(mc.cands, candsSlice...)
				mc.ready[i] = 1
			}
		}
		for cIdx := 0; cIdx < nc; cIdx++ {
			off := int(candsSlice[cIdx].off)
			ml := int(candsSlice[cIdx].length)
			newRep := [4]int32{int32(off), st.rep[0], st.rep[1], st.rep[2]}
			minL := 3
			if cIdx > 0 {
				minL = int(candsSlice[cIdx-1].length) + 1
			}
			for l := minL; l <= ml; l++ {
				if ml > 16 && l < ml-1 && l != minL && l != 4 && l != 8 {
					continue
				}
				mcCost := st.cost + cm.matchCost(seqPos4, int(st.litRun), l, off, 3)
				if mcCost < dp[i+l].cost {
					dp[i+l] = capeDPState{cost: mcCost, prev: int32(i), ml: uint16(l), off: int32(off), mode: 3, rep: newRep}
				}
			}
		}
		if nc > 0 && candsSlice[nc-1].length >= 256 && dp[i+int(candsSlice[nc-1].length)].cost < inf {
			i += int(candsSlice[nc-1].length) - 1
		}
	}

	var rev []capeRevStep
	if revBuf != nil {
		rev = (*revBuf)[:0]
	}
	cur := blen
	for cur > 0 {
		s := dp[cur]
		if s.mode == -1 {
			rev = append(rev, capeRevStep{mode: -1})
			cur--
		} else {
			rev = append(rev, capeRevStep{ml: s.ml, off: s.off, mode: s.mode})
			cur = int(s.prev)
		}
	}
	if revBuf != nil {
		*revBuf = rev
	}
	var seqs []capeSeq
	litRun := 0
	for i := len(rev) - 1; i >= 0; i-- {
		s := rev[i]
		if s.mode == -1 {
			litRun++
		} else {
			seqs = append(seqs, capeSeq{ll: litRun, ml: int(s.ml), off: int(s.off), mode: int(s.mode)})
			litRun = 0
		}
	}
	if litRun > 0 {
		seqs = append(seqs, capeSeq{ll: litRun})
	}
	return seqs, dp[blen].rep
}

func capeUpdateCosts(mf *capeMatchFinder, blockStart int, initRep [4]int32, seqs []capeSeq, dFirst, dRest int) capeCostModel {
	chunk := mf.chunk
	dlen := mf.dlen
	var cm capeCostModel
	cm.deltaFirst = dFirst
	cm.deltaRest = dRest
	var litFC, litRC [4][256]uint32
	var tokC [4][256]uint32
	var offC [4][64]uint32
	var alC [16]uint32
	pos := blockStart
	rep := initRep
	for _, s := range seqs {
		seqPos4 := (pos - dlen) & 3
		for k := 0; k < s.ll; k++ {
			p4 := (pos - dlen) & 3
			b := chunk[pos-dlen]
			if k == 0 {
				if dFirst != 0 && pos >= int(rep[0]) {
					b = capeApplyDelta(b, mf.byteAt(pos-int(rep[0])), dFirst)
				}
				litFC[p4][b]++
			} else {
				if dRest != 0 && pos >= int(rep[0]) {
					b = capeApplyDelta(b, mf.byteAt(pos-int(rep[0])), dRest)
				}
				litRC[p4][b]++
			}
			pos++
		}
		if s.ml == 0 {
			continue
		}
		tokC[seqPos4][capeMakeToken(s.ll, s.ml, s.mode)]++
		if s.mode == 3 {
			if s.off < 0 {
				offC[capeMLToOfCtx(s.ml)][63]++
				rep = [4]int32{rep[3], rep[0], rep[1], rep[2]}
			} else {
				slot, _, _, al := capeOffToSlot(s.off)
				offC[capeMLToOfCtx(s.ml)][slot]++
				if al >= 0 {
					alC[al]++
				}
				rep = [4]int32{int32(s.off), rep[0], rep[1], rep[2]}
			}
		} else if s.mode == 1 {
			rep[1], rep[0] = rep[0], rep[1]
		} else if s.mode == 2 {
			rep[2], rep[1], rep[0] = rep[1], rep[0], rep[2]
		}
		pos += s.ml
	}
	toBits := func(c []uint32, out []float32) {
		var tot uint64
		for _, v := range c {
			tot += uint64(v)
		}
		if tot == 0 {
			for i := range out {
				out[i] = 5.0
			}
			return
		}
		logT := math.Log2(float64(tot + uint64(len(c))))
		for i, v := range c {
			out[i] = float32(logT - math.Log2(float64(v)+0.5))
		}
	}
	for l := 0; l < 4; l++ {
		toBits(litFC[l][:], cm.litFirst[l][:])
		toBits(litRC[l][:], cm.litRest[l][:])
		toBits(tokC[l][:], cm.tokCost[l][:])
		toBits(offC[l][:], cm.offCost[l][:])
	}
	toBits(alC[:], cm.alCost[:])
	return cm
}

type capeBlockState struct {
	hasPrev bool
	litMode byte
	tok4    bool
	litT    [4]capeHuffTable
	tokT    [4]capeHuffTable
	offT    [4]capeHuffTable
	alT     capeHuffTable
	extT    capeHuffTable
}

func capeEncodeBlock(mf *capeMatchFinder, blockStart, blockEnd int, initRep [4]int32, seqs []capeSeq, prev *capeBlockState, fastDecode bool) ([]byte, capeBlockState, bool) {
	chunk := mf.chunk
	dlen := mf.dlen
	blen := blockEnd - blockStart

	var rawLits, subLits, xorLits, firstSub, firstXor, restRaw []byte
	var laneRaw, laneSub, laneXor [4][]byte
	var toks, als []byte
	var tokLanes [4][]byte
	var offCtx [4][]byte
	var extLens, offBits []byte
	var obAcc uint64
	var obNb uint
	writeOffBits := func(v uint32, n uint) {
		if n == 0 {
			return
		}
		obAcc |= (uint64(v) & ((uint64(1) << n) - 1)) << obNb
		obNb += n
		for obNb >= 8 {
			offBits = append(offBits, byte(obAcc))
			obAcc >>= 8
			obNb -= 8
		}
	}

	pos := blockStart
	rep := initRep
	nSeqs := 0
	nOffs := 0
	for _, s := range seqs {
		seqPos4 := (pos - dlen) & 3
		if fastDecode {
			if s.ll > 0 {
				rawLits = append(rawLits, chunk[pos-dlen:pos-dlen+s.ll]...)
				pos += s.ll
			}
		} else {
			for k := 0; k < s.ll; k++ {
				rb := chunk[pos-dlen]
				sb, xb := rb, rb
				if pos >= int(rep[0]) {
					ref := mf.byteAt(pos - int(rep[0]))
					sb = byte(rb - ref)
					xb = rb ^ ref
				}
				p4 := (pos - dlen) & 3
				rawLits = append(rawLits, rb)
				subLits = append(subLits, sb)
				xorLits = append(xorLits, xb)
				laneRaw[p4] = append(laneRaw[p4], rb)
				laneSub[p4] = append(laneSub[p4], sb)
				laneXor[p4] = append(laneXor[p4], xb)
				if k == 0 {
					firstSub = append(firstSub, sb)
					firstXor = append(firstXor, xb)
				} else {
					restRaw = append(restRaw, rb)
				}
				pos++
			}
		}
		if s.ml == 0 {
			continue
		}
		nSeqs++
		tk := capeMakeToken(s.ll, s.ml, s.mode)
		toks = append(toks, tk)
		if !fastDecode {
			tokLanes[seqPos4] = append(tokLanes[seqPos4], tk)
		}
		if s.ll >= 7 {
			extLens = capeWriteVarint(extLens, uint64(s.ll-7))
		}
		if s.mode == 0 {
			if s.ml >= 8 {
				extLens = capeWriteVarint(extLens, uint64(s.ml-8))
			}
		} else {
			if s.ml >= 9 {
				extLens = capeWriteVarint(extLens, uint64(s.ml-9))
			}
		}
		if s.mode == 3 {
			oc := capeMLToOfCtx(s.ml)
			if s.off < 0 {
				offCtx[oc] = append(offCtx[oc], 63)
				nOffs++
				rep = [4]int32{rep[3], rep[0], rep[1], rep[2]}
			} else {
				slot, eb, ev, al := capeOffToSlot(s.off)
				offCtx[oc] = append(offCtx[oc], slot)
				nOffs++
				if al >= 0 {
					als = append(als, byte(al))
				}
				writeOffBits(ev, eb)
				rep = [4]int32{int32(s.off), rep[0], rep[1], rep[2]}
			}
		} else if s.mode == 1 {
			rep[1], rep[0] = rep[0], rep[1]
		} else if s.mode == 2 {
			rep[2], rep[1], rep[0] = rep[1], rep[0], rep[2]
		}
		pos += s.ml
	}
	if obNb > 0 {
		offBits = append(offBits, byte(obAcc))
	}

	encodeHuffStream := func(syms []byte, nSym, maxBits int, prevT *capeHuffTable) ([]byte, bool, capeHuffTable) {
		var counts [256]uint32
		for _, v := range syms {
			counts[v]++
		}
		ft := capeBuildHuffTable(counts[:], nSym, maxBits)
		fh := capeSerializeHuff(&ft)
		fb := capeEncodeHuff4Body(syms, &ft)
		fresh := make([]byte, 0, len(fh)+len(fb))
		fresh = append(fresh, fh...)
		fresh = append(fresh, fb...)
		if prevT != nil && prevT.nSym == nSym && prevT.maxBits == maxBits && capeHuffCovers(prevT, syms) {
			rb := capeEncodeHuff4Body(syms, prevT)
			if len(rb) < len(fresh) {
				return rb, true, *prevT
			}
		}
		return fresh, false, ft
	}

	var pTok, pAl, pExt *capeHuffTable
	if prev.hasPrev {
		if !prev.tok4 {
			pTok = &prev.tokT[0]
		}
		pAl = &prev.alT
		pExt = &prev.extT
	}
	bTok0, rTok0, tTok0 := encodeHuffStream(toks, 256, capeMaxBits, pTok)
	bTok, rTok, bestTok4 := bTok0, rTok0, false
	tTok := [4]capeHuffTable{tTok0}

	// Also try 4-lane (pos&3) token context (pb=2, btype=3) in best compression mode.
	if !fastDecode {
		var tokHdr []byte
		for l := 0; l < 4; l++ {
			tokHdr = capeWriteVarint(tokHdr, uint64(len(tokLanes[l])))
		}
		var tTok4F [4]capeHuffTable
		var bTok4F []byte
		bTok4F = append(bTok4F, tokHdr...)
		for l := 0; l < 4; l++ {
			var cnts [256]uint32
			for _, v := range tokLanes[l] {
				cnts[v]++
			}
			tTok4F[l] = capeBuildHuffTable(cnts[:], 256, capeMaxBits)
			bTok4F = append(bTok4F, capeSerializeHuff(&tTok4F[l])...)
		}
		bTok4F = append(bTok4F, capeEncodeHuffLanesBody(&tokLanes, &tTok4F)...)
		if len(bTok4F) < len(bTok) {
			bTok, rTok, bestTok4, tTok = bTok4F, false, true, tTok4F
		}
		if prev.hasPrev && prev.tok4 {
			ok := true
			for l := 0; l < 4; l++ {
				if !capeHuffCovers(&prev.tokT[l], tokLanes[l]) {
					ok = false
					break
				}
			}
			if ok {
				var bTok4R []byte
				bTok4R = append(bTok4R, tokHdr...)
				bTok4R = append(bTok4R, capeEncodeHuffLanesBody(&tokLanes, &prev.tokT)...)
				if len(bTok4R) < len(bTok) {
					bTok, rTok, bestTok4, tTok = bTok4R, true, true, prev.tokT
				}
			}
		}
	}

	bAl, rAl, tAl := encodeHuffStream(als, 16, capeAlBits, pAl)
	bExt, rExt, tExt := encodeHuffStream(extLens, 256, capeMaxBits, pExt)

	// 4-context offset stream (mlCtx = min(ml-2, 3)) with Repeat_Mode
	var offHdr []byte
	for c := 0; c < 4; c++ {
		offHdr = capeWriteVarint(offHdr, uint64(len(offCtx[c])))
	}
	var tOffF [4]capeHuffTable
	var bOffF []byte
	bOffF = append(bOffF, offHdr...)
	for c := 0; c < 4; c++ {
		var cnts [64]uint32
		for _, v := range offCtx[c] {
			cnts[v]++
		}
		tOffF[c] = capeBuildHuffTable(cnts[:], 64, capeMaxBits)
		bOffF = append(bOffF, capeSerializeHuff(&tOffF[c])...)
	}
	bOffF = append(bOffF, capeEncodeHuffLanesBody(&offCtx, &tOffF)...)
	bOff, rOff, tOff := bOffF, false, tOffF
	if prev.hasPrev {
		ok := true
		for c := 0; c < 4; c++ {
			if !capeHuffCovers(&prev.offT[c], offCtx[c]) {
				ok = false
				break
			}
		}
		if ok {
			var bOffR []byte
			bOffR = append(bOffR, offHdr...)
			bOffR = append(bOffR, capeEncodeHuffLanesBody(&offCtx, &prev.offT)...)
			if len(bOffR) < len(bOff) {
				bOff, rOff, tOff = bOffR, true, prev.offT
			}
		}
	}

	// Pick best literal mode:
	//   0..2 = O0 raw/sub/xor
	//   3..5 = 4-lane (pos&3) raw/sub/xor
	//   6..7 = Hybrid (k==0 sub/xor + k>0 raw, 2 independent 4-stream Huffman tables!)
	var bestLit []byte
	var bestLitMode byte
	var bestReuseLit bool
	var bestLitT [4]capeHuffTable
	tryLit := func(mode byte, reuse bool, b []byte, tabs [4]capeHuffTable) {
		if bestLit == nil || len(b) < len(bestLit) {
			bestLit, bestLitMode, bestReuseLit, bestLitT = b, mode, reuse, tabs
		}
	}

	for m, arr := range [3][]byte{rawLits, subLits, xorLits} {
		if fastDecode && m > 0 {
			break
		}
		var pT *capeHuffTable
		if prev.hasPrev && prev.litMode == byte(m) {
			pT = &prev.litT[0]
		}
		b, r, t := encodeHuffStream(arr, 256, capeMaxBits, pT)
		tryLit(byte(m), r, b, [4]capeHuffTable{t})
	}
	if !fastDecode {
		for m, lanes := range [3][4][]byte{laneRaw, laneSub, laneXor} {
			mode := byte(3 + m)
			var tabs [4]capeHuffTable
			var hdr []byte
			for l := 0; l < 4; l++ {
				hdr = capeWriteVarint(hdr, uint64(len(lanes[l])))
			}
			var bF []byte
			bF = append(bF, hdr...)
			for l := 0; l < 4; l++ {
				var c [256]uint32
				for _, v := range lanes[l] {
					c[v]++
				}
				tabs[l] = capeBuildHuffTable(c[:], 256, capeMaxBits)
				bF = append(bF, capeSerializeHuff(&tabs[l])...)
			}
			bF = append(bF, capeEncodeHuffLanesBody(&lanes, &tabs)...)
			tryLit(mode, false, bF, tabs)

			if prev.hasPrev && prev.litMode == mode {
				ok := true
				for l := 0; l < 4; l++ {
					if !capeHuffCovers(&prev.litT[l], lanes[l]) {
						ok = false
						break
					}
				}
				if ok {
					var bR []byte
					bR = append(bR, hdr...)
					bR = append(bR, capeEncodeHuffLanesBody(&lanes, &prev.litT)...)
					tryLit(mode, true, bR, prev.litT)
				}
			}
		}
		for m, fArr := range [2][]byte{firstSub, firstXor} {
			mode := byte(6 + m)
			var fC, rC [256]uint32
			for _, v := range fArr {
				fC[v]++
			}
			for _, v := range restRaw {
				rC[v]++
			}
			fT := capeBuildHuffTable(fC[:], 256, capeMaxBits)
			rT := capeBuildHuffTable(rC[:], 256, capeMaxBits)
			fb := capeEncodeHuff4Body(fArr, &fT)
			rb := capeEncodeHuff4Body(restRaw, &rT)
			var bF []byte
			bF = capeWriteVarint(bF, uint64(len(fArr)))
			bF = append(bF, capeSerializeHuff(&fT)...)
			bF = capeWriteVarint(bF, uint64(len(fb)))
			bF = append(bF, fb...)
			bF = append(bF, capeSerializeHuff(&rT)...)
			bF = append(bF, rb...)
			tryLit(mode, false, bF, [4]capeHuffTable{fT, rT})

			if prev.hasPrev && prev.litMode == mode && capeHuffCovers(&prev.litT[0], fArr) && capeHuffCovers(&prev.litT[1], restRaw) {
				fb2 := capeEncodeHuff4Body(fArr, &prev.litT[0])
				rb2 := capeEncodeHuff4Body(restRaw, &prev.litT[1])
				var bR []byte
				bR = capeWriteVarint(bR, uint64(len(fArr)))
				bR = capeWriteVarint(bR, uint64(len(fb2)))
				bR = append(bR, fb2...)
				bR = append(bR, rb2...)
				tryLit(mode, true, bR, prev.litT)
			}
		}
	}

	next := capeBlockState{
		hasPrev: true,
		litMode: bestLitMode,
		tok4:    bestTok4,
		litT:    bestLitT,
		tokT:    tTok,
		offT:    tOff,
		alT:     tAl,
		extT:    tExt,
	}

	flags := bestLitMode & 7
	if bestReuseLit {
		flags |= 8
	}
	if rTok {
		flags |= 16
	}
	if rOff {
		flags |= 32
	}
	if rAl {
		flags |= 64
	}
	if rExt {
		flags |= 128
	}

	var out []byte
	btype := byte(2)
	if bestTok4 {
		btype = 3
	}
	out = append(out, btype)
	out = capeWriteVarint(out, uint64(blen))
	out = capeWriteVarint(out, uint64(nSeqs))
	out = capeWriteVarint(out, uint64(len(rawLits)))
	out = capeWriteVarint(out, uint64(nOffs))
	out = capeWriteVarint(out, uint64(len(als)))
	out = capeWriteVarint(out, uint64(len(extLens)))
	out = append(out, flags)
	out = capeWriteVarint(out, uint64(len(bestLit)))
	out = append(out, bestLit...)
	out = capeWriteVarint(out, uint64(len(bTok)))
	out = append(out, bTok...)
	out = capeWriteVarint(out, uint64(len(bOff)))
	out = append(out, bOff...)
	out = capeWriteVarint(out, uint64(len(bAl)))
	out = append(out, bAl...)
	out = capeWriteVarint(out, uint64(len(bExt)))
	out = append(out, bExt...)
	out = capeWriteVarint(out, uint64(len(offBits)))
	out = append(out, offBits...)

	if len(out) >= blen+4 {
		var rawOut []byte
		rawOut = append(rawOut, 0)
		rawOut = capeWriteVarint(rawOut, uint64(blen))
		rawOut = append(rawOut, chunk[blockStart-dlen:blockEnd-dlen]...)
		return rawOut, *prev, false
	}
	return out, next, true
}

func capeEncodeFrame(dict, chunk []byte, isARM64 bool) []byte {
	return capeEncodeFrameLevel(dict, chunk, isARM64, 2)
}

func capeEncodeFrameLevel(dict, chunk []byte, isARM64 bool, level int) []byte {
	return capeEncodeFrameWithDict(newCapeDictIndex(dict), chunk, isARM64, level)
}

func capeEncodeFrameWithDict(di *capeDictIndex, chunk []byte, isARM64 bool, level int) []byte {
	return capeEncodeFrameWithScratch(di, chunk, isARM64, level, newCapeWorkerScratch(level))
}

func capeEncodeFrameWithScratch(di *capeDictIndex, chunk []byte, isARM64 bool, level int, ws *capeWorkerScratch) []byte {
	if level <= 0 {
		level = 3
	}
	mf := newCapeMatchFinderWithScratch(di, chunk, ws)
	dpBuf := ws.dpBuf
	mc := ws.mc
	var fbuf []byte
	rep := [4]int32{1, 4, 8, 16}
	var prev capeBlockState
	// Always use flat raw literals + flat tokens (litMode==0, btype==2) so the
	// decoder runs its ultra-fast flat LZ loop with only 2 lit/tok Huffman tables
	// and beats zstd on startup across all binary sizes.
	fastDecode := true
	dMode := 0
	for bs := 0; bs < len(chunk); bs += capeEncBlock {
		be := bs + capeEncBlock
		if be > len(chunk) {
			be = len(chunk)
		}
		allSame := true
		b0 := chunk[bs]
		for p := bs + 1; p < be; p++ {
			if chunk[p] != b0 {
				allSame = false
				break
			}
		}
		if allSame {
			fbuf = append(fbuf, 1)
			fbuf = capeWriteVarint(fbuf, uint64(be-bs))
			fbuf = append(fbuf, b0)
			continue
		}

		if level == 1 {
			// Fast mode: single DP pass with shallow chains, no match cache needed.
			cm0 := capeDefaultCosts(dMode, 0)
			seqs0, rep0 := capeOptimalParse(mf, nil, dpBuf, &ws.rev, mf.dlen+bs, mf.dlen+be, rep, &cm0, 1)
			bestBlk, bestSt, bestUpd := capeEncodeBlock(mf, mf.dlen+bs, mf.dlen+be, rep, seqs0, &prev, fastDecode)
			fbuf = append(fbuf, bestBlk...)
			if bestUpd {
				rep = rep0
			}
			prev = bestSt
			continue
		}

		mc.reset(be - bs)
		cm0 := capeDefaultCosts(dMode, 0)
		seqs0, _ := capeOptimalParse(mf, mc, dpBuf, &ws.rev, mf.dlen+bs, mf.dlen+be, rep, &cm0, level)

		cmA := capeUpdateCosts(mf, mf.dlen+bs, rep, seqs0, dMode, 0)
		seqsA, repA := capeOptimalParse(mf, mc, dpBuf, &ws.rev, mf.dlen+bs, mf.dlen+be, rep, &cmA, level)
		bestBlk, bestSt, bestUpd := capeEncodeBlock(mf, mf.dlen+bs, mf.dlen+be, rep, seqsA, &prev, fastDecode)
		bestRep := repA

		if level >= 3 {
			// Best mode: extra refinement DP pass using converged costs from pass 2.
			cmB := capeUpdateCosts(mf, mf.dlen+bs, rep, seqsA, dMode, 0)
			seqsB, repB := capeOptimalParse(mf, mc, dpBuf, &ws.rev, mf.dlen+bs, mf.dlen+be, rep, &cmB, level)
			bB, stB, updB := capeEncodeBlock(mf, mf.dlen+bs, mf.dlen+be, rep, seqsB, &prev, fastDecode)
			if len(bB) < len(bestBlk) {
				bestBlk, bestSt, bestUpd, bestRep = bB, stB, updB, repB
				seqsA = seqsB
			}
			// Cheap cached DP pass with raw literal costs (dFirst=0) when raw/4-lane raw won!
			if bestSt.litMode == 0 || bestSt.litMode == 3 {
				cmRaw := capeUpdateCosts(mf, mf.dlen+bs, rep, seqsA, 0, 0)
				seqsR, repR := capeOptimalParse(mf, mc, dpBuf, &ws.rev, mf.dlen+bs, mf.dlen+be, rep, &cmRaw, level)
				bR, stR, updR := capeEncodeBlock(mf, mf.dlen+bs, mf.dlen+be, rep, seqsR, &prev, fastDecode)
				if len(bR) < len(bestBlk) {
					bestBlk, bestSt, bestUpd, bestRep = bR, stR, updR, repR
				}
			}
		}

		fbuf = append(fbuf, bestBlk...)
		if bestUpd {
			rep = bestRep
		}
		prev = bestSt
	}
	// 8 bytes zero tail padding for branchless 64-bit loads in C decoder
	fbuf = append(fbuf, 0, 0, 0, 0, 0, 0, 0, 0)
	return fbuf
}

func capeFrameRanges(n int) [][2]int {
	if n <= 0 {
		return nil
	}
	if n < (512 << 10) {
		return [][2]int{{0, n}}
	}
	if n < (3072 << 10) {
		// Equal-sized parallel frames for 512 KiB .. 3 MiB:
		// 4 frames (512 KiB..1 MiB) or 8 frames (1..3 MiB) give balanced per-thread
		// work and beat zstd by 25-50% on raw decode+BCJ across all binary sizes.
		nf := 4
		if n >= (1024 << 10) {
			nf = 8
		}
		stride := ((n+nf-1)/nf + 4095) &^ 4095
		out := make([][2]int, 0, nf)
		for off := 0; off < n; off += stride {
			end := off + stride
			if end > n {
				end = n
			}
			out = append(out, [2]int{off, end})
		}
		return out
	}
	// Asymmetric parallel frame layout for >= 3 MiB:
	// Frame 0 is 128 KiB so macOS decodes Mach-O headers in ~0.11 ms and overlaps dlopen()
	// immediately while worker threads decode the remaining frames (11 frames for 3..16 MiB,
	// 14 frames for >= 16 MiB — 15 total frames fit in 1 wave across 16 workers with zero
	// extra Huffman table overhead).
	const f0 = 128 << 10
	nRest := 11
	if n >= (16 << 20) {
		nRest = 14
	}
	out := make([][2]int, 0, 1+nRest)
	out = append(out, [2]int{0, f0})
	rem := n - f0
	stride := ((rem+nRest-1)/nRest + 4095) &^ 4095
	for off := f0; off < n; off += stride {
		end := off + stride
		if end > n {
			end = n
		}
		out = append(out, [2]int{off, end})
	}
	return out
}

// capeBytes compresses src into a multi-frame CAPE container at the default level (3 = best).
func capeBytes(src, dict []byte, isARM64 bool) ([]byte, error) {
	return capeBytesLevel(src, dict, isARM64, 3)
}

// capeBytesLevel compresses src into a multi-frame CAPE container at the given level
// (1=fast, 2=balanced, 3/0=best/default).
func capeBytesLevel(src, dict []byte, isARM64 bool, level int) ([]byte, error) {
	if level <= 0 {
		level = 3
	}
	if len(src) == 0 {
		out := make([]byte, capeHdrSize+capeEntSize)
		binary.LittleEndian.PutUint32(out[0:4], capeMagic)
		binary.LittleEndian.PutUint32(out[4:8], 1)
		return out, nil
	}
	ranges := capeFrameRanges(len(src))
	slices := make([][]byte, len(ranges))
	for i, r := range ranges {
		slices[i] = src[r[0]:r[1]]
	}
	frames := make([][]byte, len(slices))
	waveDictEnds := make([]uint32, len(slices))
	// Keep 1-wave parallel decode across all levels so all frames decode in one
	// parallel wave with in-worker BCJ decode (no Wave-1->Wave-2 barrier or
	// single-threaded BCJ tail).
	use2Wave := false
	w1End := 0
	if use2Wave {
		w1End = ranges[3][1]
	}
	runPass := func(di *capeDictIndex, indices []int, fn func(idx int, f []byte)) {
		if len(indices) == 0 {
			return
		}
		var wg sync.WaitGroup
		for _, idx := range indices {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ws := capeAcquireWorker(level)
				f := capeEncodeFrameWithScratch(di, slices[i], isARM64, level, ws)
				capeReleaseWorker(ws)
				fn(i, f)
			}(idx)
		}
		wg.Wait()
	}

	if use2Wave && len(dict) > 0 {
		// Pass 1: encode all frames against extDI under capeHeavyIdxMu, then drop
		// extDI and release the lock before Pass 2 (w1DI) so EXDiff qsufsort can
		// overlap with Pass 2 without overlapping with extDI.
		capeHeavyIdxMu.Lock()
		extDI := newCapeDictIndex(dict)
		allIdx := make([]int, len(slices))
		for i := range slices {
			allIdx[i] = i
		}
		runPass(extDI, allIdx, func(idx int, f []byte) {
			frames[idx] = f
		})
		extDI = nil
		if len(dict) >= 2<<20 {
			runtime.GC()
		}
		capeHeavyIdxMu.Unlock()
		// Pass 2: try own Wave-1 prefix for frames 4..N-1.
		w1DI := newCapeDictIndex(src[:w1End])
		w2Idx := make([]int, 0, len(slices)-4)
		for i := 4; i < len(slices); i++ {
			w2Idx = append(w2Idx, i)
		}
		runPass(w1DI, w2Idx, func(idx int, fW1 []byte) {
			if len(fW1) < len(frames[idx]) {
				frames[idx] = fW1
				waveDictEnds[idx] = capeWaveDictFlag | uint32(w1End)
			}
		})
		w1DI = nil
	} else if use2Wave {
		// No external dict: Wave 1 (0..3) without dict, then Wave 2 (4..N-1) with w1DI.
		w1Idx := []int{0, 1, 2, 3}
		runPass(nil, w1Idx, func(idx int, f []byte) {
			frames[idx] = f
		})
		w1DI := newCapeDictIndex(src[:w1End])
		w2Idx := make([]int, 0, len(slices)-4)
		for i := 4; i < len(slices); i++ {
			w2Idx = append(w2Idx, i)
		}
		runPass(w1DI, w2Idx, func(idx int, f []byte) {
			frames[idx] = f
			waveDictEnds[idx] = capeWaveDictFlag | uint32(w1End)
		})
		w1DI = nil
	} else {
		if len(dict) > 0 {
			capeHeavyIdxMu.Lock()
		}
		extDI := newCapeDictIndex(dict)
		allIdx := make([]int, len(slices))
		for i := range slices {
			allIdx[i] = i
		}
		runPass(extDI, allIdx, func(idx int, f []byte) {
			frames[idx] = f
		})
		extDI = nil
		if len(dict) > 0 {
			capeHeavyIdxMu.Unlock()
		}
	}

	hdrLen := capeHdrSize + len(frames)*capeEntSize
	total := hdrLen
	for _, f := range frames {
		total += len(f)
	}
	out := make([]byte, total)
	binary.LittleEndian.PutUint32(out[0:4], capeMagic)
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(frames)))
	p := hdrLen
	for i, f := range frames {
		ent := capeHdrSize + i*capeEntSize
		binary.LittleEndian.PutUint32(out[ent+0:], uint32(len(f)))
		binary.LittleEndian.PutUint32(out[ent+4:], uint32(len(slices[i])))
		binary.LittleEndian.PutUint32(out[ent+8:], waveDictEnds[i])
		copy(out[p:], f)
		p += len(f)
	}
	return out, nil
}

// exdiffCompressCape encodes newData as parallel CAPE-compressed GXDF chunks against sidx
// at the default compression level (3 = best).
func exdiffCompressCape(sidx *suffixIndex, newData []byte, isARM64 bool) ([]byte, error) {
	return exdiffCompressCapeLevel(sidx, newData, isARM64, 3)
}

// exdiffEncodeCapeChunks runs parallel GXDF chunk encoding against sidx so the
// caller can immediately drop sidx (35+ MiB) before running CAPE frame compression.
func exdiffEncodeCapeChunks(sidx *suffixIndex, newData []byte) ([][]byte, [][2]int, error) {
	if len(newData) == 0 {
		return nil, nil, errors.New("exdiff: empty payload")
	}
	ranges := capeFrameRanges(len(newData))
	chunks := make([][]byte, len(ranges))
	var wg sync.WaitGroup
	for i, r := range ranges {
		wg.Add(1)
		go func(idx int, rng [2]int) {
			defer wg.Done()
			chunks[idx] = exdiffEncodeChunk(sidx, newData[rng[0]:rng[1]], uint32(rng[0]))
		}(i, r)
	}
	wg.Wait()
	return chunks, ranges, nil
}

// exdiffCompressCapeChunks compresses pre-encoded GXDF chunks into a CAPE container.
func exdiffCompressCapeChunks(chunks [][]byte, ranges [][2]int, isARM64 bool, level int) ([]byte, error) {
	frames := make([][]byte, len(chunks))
	chunkLens := make([]int, len(chunks))
	var wg sync.WaitGroup
	for i := range chunks {
		chunkLens[i] = len(chunks[i])
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ws := capeAcquireWorker(level)
			frames[idx] = capeEncodeFrameWithScratch(nil, chunks[idx], isARM64, level, ws)
			chunks[idx] = nil
			capeReleaseWorker(ws)
		}(i)
	}
	wg.Wait()

	hdrLen := capeHdrSize + len(frames)*capeEntSize
	total := hdrLen
	for _, f := range frames {
		total += len(f)
	}
	out := make([]byte, total)
	binary.LittleEndian.PutUint32(out[0:4], capeMagic)
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(frames)))
	p := hdrLen
	for i, f := range frames {
		ent := capeHdrSize + i*capeEntSize
		binary.LittleEndian.PutUint32(out[ent+0:], uint32(len(f)))
		binary.LittleEndian.PutUint32(out[ent+4:], uint32(chunkLens[i]))
		binary.LittleEndian.PutUint32(out[ent+8:], uint32(ranges[i][0]))
		copy(out[p:], f)
		p += len(f)
	}
	return out, nil
}

// exdiffCompressCapeLevel encodes newData as parallel CAPE-compressed GXDF chunks against sidx
// at the given CAPE compression level (1=fast, 2/0=default, 3=best).
func exdiffCompressCapeLevel(sidx *suffixIndex, newData []byte, isARM64 bool, level int) ([]byte, error) {
	chunks, ranges, err := exdiffEncodeCapeChunks(sidx, newData)
	if err != nil {
		return nil, err
	}
	return exdiffCompressCapeChunks(chunks, ranges, isARM64, level)
}

// --- Pure-Go CAPE v2 Decoder (for Verify / Extract / tests) ---

func capeDecodeFrame(dict, src []byte, rawLen int) ([]byte, error) {
	if rawLen == 0 {
		return nil, nil
	}
	if len(src) < capeFramePad {
		return nil, errors.New("cape: frame missing tail padding")
	}
	body := src[:len(src)-capeFramePad]
	dst := make([]byte, rawLen)
	pos := 0
	outPos := 0
	rep := [4]uint32{1, 4, 8, 16}
	hasPrev := false

	var litT [4]capeHuffTable
	var tokT [4]capeHuffTable
	var offT [4]capeHuffTable
	var alT, extT capeHuffTable
	litBuf := make([]byte, capeMaxBlock)
	lit0Buf := make([]byte, capeMaxBlock)
	tokBuf := make([]byte, capeMaxBlock)
	offBuf := make([]byte, capeMaxBlock)
	alBuf := make([]byte, capeMaxBlock)
	extBuf := make([]byte, capeMaxBlock)

	getRef := func(p int, r0 uint32) byte {
		if uint64(p) >= uint64(r0) {
			return dst[p-int(r0)]
		}
		if uint64(p)+uint64(len(dict)) >= uint64(r0) {
			return dict[len(dict)+p-int(r0)]
		}
		return 0
	}

	for outPos < rawLen {
		if pos >= len(body) {
			return nil, errors.New("cape: truncated frame")
		}
		btype := body[pos]
		pos++
		blen64, err := capeReadVarint(body, &pos)
		if err != nil || blen64 > uint64(rawLen-outPos) {
			return nil, errors.New("cape: invalid block length")
		}
		blen := int(blen64)
		if btype == 0 {
			if blen > len(body)-pos {
				return nil, errors.New("cape: truncated raw block")
			}
			copy(dst[outPos:outPos+blen], body[pos:pos+blen])
			pos += blen
			outPos += blen
			continue
		}
		if btype == 1 {
			if pos >= len(body) {
				return nil, errors.New("cape: truncated RLE block")
			}
			v := body[pos]
			pos++
			for i := 0; i < blen; i++ {
				dst[outPos+i] = v
			}
			outPos += blen
			continue
		}
		if (btype != 2 && btype != 3) || blen > capeMaxBlock {
			return nil, fmt.Errorf("cape: invalid block type %d or size %d", btype, blen)
		}

		nSeqs64, err := capeReadVarint(body, &pos)
		if err != nil || nSeqs64 > capeMaxBlock {
			return nil, errors.New("cape: invalid nSeqs")
		}
		nLits64, err := capeReadVarint(body, &pos)
		if err != nil || nLits64 > capeMaxBlock {
			return nil, errors.New("cape: invalid nLits")
		}
		nOffs64, err := capeReadVarint(body, &pos)
		if err != nil || nOffs64 > capeMaxBlock {
			return nil, errors.New("cape: invalid nOffs")
		}
		nAl64, err := capeReadVarint(body, &pos)
		if err != nil || nAl64 > capeMaxBlock {
			return nil, errors.New("cape: invalid nAl")
		}
		nExt64, err := capeReadVarint(body, &pos)
		if err != nil || nExt64 > capeMaxBlock {
			return nil, errors.New("cape: invalid nExt")
		}
		if pos >= len(body) {
			return nil, errors.New("cape: truncated block flags")
		}
		flags := body[pos]
		pos++
		litMode := flags & 7
		reuseLit := (flags & 8) != 0
		reuseTok := (flags & 16) != 0
		reuseOff := (flags & 32) != 0
		reuseAl := (flags & 64) != 0
		reuseExt := (flags & 128) != 0
		if !hasPrev && (reuseLit || reuseTok || reuseOff || reuseAl || reuseExt) {
			return nil, errors.New("cape: invalid block flags")
		}

		readSlice := func() ([]byte, error) {
			n, err := capeReadVarint(body, &pos)
			if err != nil || n > uint64(len(body)-pos) {
				return nil, errors.New("cape: truncated substream")
			}
			sl := body[pos : pos+int(n)]
			pos += int(n)
			return sl, nil
		}
		sLit, err := readSlice()
		if err != nil {
			return nil, err
		}
		sTok, err := readSlice()
		if err != nil {
			return nil, err
		}
		sOff, err := readSlice()
		if err != nil {
			return nil, err
		}
		sAl, err := readSlice()
		if err != nil {
			return nil, err
		}
		sExt, err := readSlice()
		if err != nil {
			return nil, err
		}
		sBits, err := readSlice()
		if err != nil {
			return nil, err
		}

		nSeqs, nLits, nOffs, nAl, nExt := int(nSeqs64), int(nLits64), int(nOffs64), int(nAl64), int(nExt64)
		var laneOff, laneLen, laneIdx [4]int
		var offCtxOff, offCtxLen, offCtxIdx [4]int
		nLit0 := 0

		if litMode <= 2 {
			lp := 0
			if !reuseLit {
				t, err := capeDeserializeHuff(sLit, &lp, 256, capeMaxBits)
				if err != nil {
					return nil, err
				}
				litT[0] = t
			}
			if err := capeDecodeHuff4Body(sLit[lp:], &litT[0], litBuf[:nLits]); err != nil {
				return nil, err
			}
		} else if litMode <= 5 {
			lp := 0
			cur := 0
			for l := 0; l < 4; l++ {
				cnt, err := capeReadVarint(sLit, &lp)
				if err != nil || cnt > uint64(capeMaxBlock-cur) {
					return nil, errors.New("cape: lane count overflow")
				}
				laneOff[l], laneLen[l] = cur, int(cnt)
				cur += int(cnt)
			}
			if !reuseLit {
				for l := 0; l < 4; l++ {
					t, err := capeDeserializeHuff(sLit, &lp, 256, capeMaxBits)
					if err != nil {
						return nil, err
					}
					litT[l] = t
				}
			}
			if lp+8 > len(sLit) {
				return nil, errors.New("cape: truncated lane streams")
			}
			var slens [4]int
			sp := lp + 8
			for l := 0; l < 4; l++ {
				slens[l] = int(binary.LittleEndian.Uint16(sLit[lp+l*2:]))
				if slens[l] > len(sLit)-sp {
					return nil, errors.New("cape: lane stream out of bounds")
				}
				sp += slens[l]
			}
			sp = lp + 8
			for l := 0; l < 4; l++ {
				if err := capeDecodeHuffStream(sLit[sp:sp+slens[l]], &litT[l], litBuf[laneOff[l]:laneOff[l]+laneLen[l]]); err != nil {
					return nil, err
				}
				sp += slens[l]
			}
		} else {
			lp := 0
			nl0, err := capeReadVarint(sLit, &lp)
			if err != nil || nl0 > uint64(nLits) {
				return nil, errors.New("cape: invalid nLit0")
			}
			nLit0 = int(nl0)
			if !reuseLit {
				t, err := capeDeserializeHuff(sLit, &lp, 256, capeMaxBits)
				if err != nil {
					return nil, err
				}
				litT[0] = t
			}
			cb0, err := capeReadVarint(sLit, &lp)
			if err != nil || cb0 > uint64(len(sLit)-lp) {
				return nil, errors.New("cape: truncated hybrid lit0")
			}
			if err := capeDecodeHuff4Body(sLit[lp:lp+int(cb0)], &litT[0], lit0Buf[:nLit0]); err != nil {
				return nil, err
			}
			lp += int(cb0)
			if !reuseLit {
				t, err := capeDeserializeHuff(sLit, &lp, 256, capeMaxBits)
				if err != nil {
					return nil, err
				}
				litT[1] = t
			}
			if err := capeDecodeHuff4Body(sLit[lp:], &litT[1], litBuf[:nLits-nLit0]); err != nil {
				return nil, err
			}
		}

		var tokLaneOff, tokLaneLen, tokLaneIdx [4]int
		if btype == 2 {
			tp := 0
			if !reuseTok {
				t, err := capeDeserializeHuff(sTok, &tp, 256, capeMaxBits)
				if err != nil {
					return nil, err
				}
				tokT[0] = t
			}
			if err := capeDecodeHuff4Body(sTok[tp:], &tokT[0], tokBuf[:nSeqs]); err != nil {
				return nil, err
			}
		} else {
			tp := 0
			tCur := 0
			for l := 0; l < 4; l++ {
				cnt, err := capeReadVarint(sTok, &tp)
				if err != nil || cnt > uint64(capeMaxBlock-tCur) {
					return nil, errors.New("cape: tok lane count overflow")
				}
				tokLaneOff[l], tokLaneLen[l] = tCur, int(cnt)
				tCur += int(cnt)
			}
			if tCur != nSeqs {
				return nil, errors.New("cape: tok lane count mismatch")
			}
			if !reuseTok {
				for l := 0; l < 4; l++ {
					t, err := capeDeserializeHuff(sTok, &tp, 256, capeMaxBits)
					if err != nil {
						return nil, err
					}
					tokT[l] = t
				}
			}
			if tp+8 > len(sTok) {
				return nil, errors.New("cape: truncated tok lane streams")
			}
			var tlens [4]int
			tsp := tp + 8
			for l := 0; l < 4; l++ {
				tlens[l] = int(binary.LittleEndian.Uint16(sTok[tp+l*2:]))
				if tlens[l] > len(sTok)-tsp {
					return nil, errors.New("cape: tok lane stream out of bounds")
				}
				tsp += tlens[l]
			}
			tsp = tp + 8
			for l := 0; l < 4; l++ {
				if err := capeDecodeHuffStream(sTok[tsp:tsp+tlens[l]], &tokT[l], tokBuf[tokLaneOff[l]:tokLaneOff[l]+tokLaneLen[l]]); err != nil {
					return nil, err
				}
				tsp += tlens[l]
			}
		}

		op := 0
		oCur := 0
		for c := 0; c < 4; c++ {
			cnt, err := capeReadVarint(sOff, &op)
			if err != nil || cnt > uint64(capeMaxBlock-oCur) {
				return nil, errors.New("cape: off ctx count overflow")
			}
			offCtxOff[c], offCtxLen[c] = oCur, int(cnt)
			oCur += int(cnt)
		}
		if oCur != nOffs {
			return nil, errors.New("cape: off ctx count mismatch")
		}
		if !reuseOff {
			for c := 0; c < 4; c++ {
				t, err := capeDeserializeHuff(sOff, &op, 64, capeMaxBits)
				if err != nil {
					return nil, err
				}
				offT[c] = t
			}
		}
		if op+8 > len(sOff) {
			return nil, errors.New("cape: truncated off ctx streams")
		}
		var olens [4]int
		osp := op + 8
		for c := 0; c < 4; c++ {
			olens[c] = int(binary.LittleEndian.Uint16(sOff[op+c*2:]))
			if olens[c] > len(sOff)-osp {
				return nil, errors.New("cape: off ctx stream out of bounds")
			}
			osp += olens[c]
		}
		osp = op + 8
		for c := 0; c < 4; c++ {
			if err := capeDecodeHuffStream(sOff[osp:osp+olens[c]], &offT[c], offBuf[offCtxOff[c]:offCtxOff[c]+offCtxLen[c]]); err != nil {
				return nil, err
			}
			osp += olens[c]
		}

		ap := 0
		if !reuseAl {
			t, err := capeDeserializeHuff(sAl, &ap, 16, capeAlBits)
			if err != nil {
				return nil, err
			}
			alT = t
		}
		if err := capeDecodeHuff4Body(sAl[ap:], &alT, alBuf[:nAl]); err != nil {
			return nil, err
		}

		ep := 0
		if !reuseExt {
			t, err := capeDeserializeHuff(sExt, &ep, 256, capeMaxBits)
			if err != nil {
				return nil, err
			}
			extT = t
		}
		if err := capeDecodeHuff4Body(sExt[ep:], &extT, extBuf[:nExt]); err != nil {
			return nil, err
		}
		extSlice := extBuf[:nExt]

		hasPrev = true

		blockEnd := outPos + blen
		litP, lit0P, alP, extP := 0, 0, 0, 0
		var obAcc uint64
		var obNb uint
		obP := 0
		readOffBits := func(n uint) (uint32, error) {
			if n == 0 {
				return 0, nil
			}
			for obNb < n {
				if obP >= len(sBits) {
					return 0, errors.New("cape: offBits underrun")
				}
				obAcc |= uint64(sBits[obP]) << obNb
				obNb += 8
				obP++
			}
			v := uint32(obAcc & ((uint64(1) << n) - 1))
			obAcc >>= n
			obNb -= n
			return v, nil
		}

		emitLits := func(cnt int) error {
			if cnt == 0 {
				return nil
			}
			if outPos+cnt > blockEnd {
				return errors.New("cape: literal overflow")
			}
			r0 := rep[0]
			switch litMode {
			case 0:
				if litP+cnt > nLits {
					return errors.New("cape: litBuf underrun")
				}
				copy(dst[outPos:outPos+cnt], litBuf[litP:litP+cnt])
				litP += cnt
				outPos += cnt
			case 1:
				if litP+cnt > nLits {
					return errors.New("cape: litBuf underrun")
				}
				for k := 0; k < cnt; k++ {
					dst[outPos] = litBuf[litP] + getRef(outPos, r0)
					litP++
					outPos++
				}
			case 2:
				if litP+cnt > nLits {
					return errors.New("cape: litBuf underrun")
				}
				for k := 0; k < cnt; k++ {
					dst[outPos] = litBuf[litP] ^ getRef(outPos, r0)
					litP++
					outPos++
				}
			case 3:
				for k := 0; k < cnt; k++ {
					l := outPos & 3
					if laneIdx[l] >= laneLen[l] {
						return errors.New("cape: lane underrun")
					}
					dst[outPos] = litBuf[laneOff[l]+laneIdx[l]]
					laneIdx[l]++
					outPos++
				}
			case 4:
				for k := 0; k < cnt; k++ {
					l := outPos & 3
					if laneIdx[l] >= laneLen[l] {
						return errors.New("cape: lane underrun")
					}
					dst[outPos] = litBuf[laneOff[l]+laneIdx[l]] + getRef(outPos, r0)
					laneIdx[l]++
					outPos++
				}
			case 5:
				for k := 0; k < cnt; k++ {
					l := outPos & 3
					if laneIdx[l] >= laneLen[l] {
						return errors.New("cape: lane underrun")
					}
					dst[outPos] = litBuf[laneOff[l]+laneIdx[l]] ^ getRef(outPos, r0)
					laneIdx[l]++
					outPos++
				}
			case 6:
				if lit0P >= nLit0 || litP+(cnt-1) > nLits-nLit0 {
					return errors.New("cape: hybrid lit underrun")
				}
				dst[outPos] = lit0Buf[lit0P] + getRef(outPos, r0)
				lit0P++
				outPos++
				if cnt > 1 {
					copy(dst[outPos:outPos+cnt-1], litBuf[litP:litP+cnt-1])
					litP += cnt - 1
					outPos += cnt - 1
				}
			case 7:
				if lit0P >= nLit0 || litP+(cnt-1) > nLits-nLit0 {
					return errors.New("cape: hybrid lit underrun")
				}
				dst[outPos] = lit0Buf[lit0P] ^ getRef(outPos, r0)
				lit0P++
				outPos++
				if cnt > 1 {
					copy(dst[outPos:outPos+cnt-1], litBuf[litP:litP+cnt-1])
					litP += cnt - 1
					outPos += cnt - 1
				}
			}
			return nil
		}

		for si := 0; si < nSeqs; si++ {
			var tok byte
			if btype == 3 {
				l := outPos & 3
				if tokLaneIdx[l] >= tokLaneLen[l] {
					return nil, errors.New("cape: tok lane underrun")
				}
				tok = tokBuf[tokLaneOff[l]+tokLaneIdx[l]]
				tokLaneIdx[l]++
			} else {
				tok = tokBuf[si]
			}
			ll := int(tok >> 5)
			if ll == 7 {
				ex, err := capeReadVarint(extSlice, &extP)
				if err != nil {
					return nil, err
				}
				ll = 7 + int(ex)
			}
			if err := emitLits(ll); err != nil {
				return nil, err
			}

			ml3 := int((tok >> 2) & 7)
			mode := int(tok & 3)
			var ml int
			if mode == 0 {
				if ml3 == 7 {
					ex, err := capeReadVarint(extSlice, &extP)
					if err != nil {
						return nil, err
					}
					ml = 8 + int(ex)
				} else {
					ml = ml3 + 1
				}
			} else {
				if ml3 == 7 {
					ex, err := capeReadVarint(extSlice, &extP)
					if err != nil {
						return nil, err
					}
					ml = 9 + int(ex)
				} else {
					ml = ml3 + 2
				}
			}

			var off uint32
			switch mode {
			case 0:
				off = rep[0]
			case 1:
				off = rep[1]
				rep[1], rep[0] = rep[0], off
			case 2:
				off = rep[2]
				rep[2], rep[1], rep[0] = rep[1], rep[0], off
			case 3:
				oc := capeMLToOfCtx(ml)
				if offCtxIdx[oc] >= offCtxLen[oc] {
					return nil, errors.New("cape: offBuf underrun")
				}
				slot := offBuf[offCtxOff[oc]+offCtxIdx[oc]]
				offCtxIdx[oc]++
				if slot == 63 {
					off = rep[3]
				} else if slot < 16 {
					off = uint32(slot) + 1
				} else {
					s := int(slot) - 16
					b := uint(s/2 + 4)
					sub := uint32(s & 1)
					base := (2 | sub) << (b - 1)
					totalLow := b - 1
					if alP >= nAl {
						return nil, errors.New("cape: alBuf underrun")
					}
					al := uint32(alBuf[alP])
					alP++
					if totalLow >= 4 {
						mid, err := readOffBits(totalLow - 4)
						if err != nil {
							return nil, err
						}
						off = base + (mid << 4) + al + 1
					} else {
						off = base + al + 1
					}
				}
				rep[3], rep[2], rep[1], rep[0] = rep[2], rep[1], rep[0], off
			}

			if off == 0 || uint64(off) > uint64(outPos)+uint64(len(dict)) || outPos+ml > blockEnd {
				return nil, errors.New("cape: match out of bounds")
			}
			for k := 0; k < ml; k++ {
				dst[outPos] = getRef(outPos, off)
				outPos++
			}
		}
		if err := emitLits(blockEnd - outPos); err != nil {
			return nil, err
		}
	}
	return dst, nil
}

// capeDecompress decodes a multi-frame CAPE container.
func capeDecompress(src, dict []byte) ([]byte, error) {
	if len(src) < capeHdrSize || binary.LittleEndian.Uint32(src[0:4]) != capeMagic {
		return nil, errors.New("cape: invalid CAPE magic")
	}
	nf := int(binary.LittleEndian.Uint32(src[4:8]))
	if nf < 1 || nf > capeMaxFrames {
		return nil, fmt.Errorf("cape: invalid frame count %d", nf)
	}
	dataOff := capeHdrSize + nf*capeEntSize
	if dataOff > len(src) {
		return nil, errors.New("cape: truncated frame table")
	}
	type fEntry struct {
		cl, rl      int
		sp, dp      int
		waveDictEnd int
	}
	ents := make([]fEntry, nf)
	sp := dataOff
	totalRaw := 0
	for i := 0; i < nf; i++ {
		eOff := capeHdrSize + i*capeEntSize
		cl := int(binary.LittleEndian.Uint32(src[eOff:]))
		rl := int(binary.LittleEndian.Uint32(src[eOff+4:]))
		aux := binary.LittleEndian.Uint32(src[eOff+8:])
		wde := 0
		if (aux & capeWaveDictFlag) != 0 {
			wde = int(aux &^ capeWaveDictFlag)
		}
		if cl < 0 || rl < 0 || cl > len(src)-sp || rl > int(maxEXDiffOutputBytes)-totalRaw {
			return nil, errors.New("cape: invalid frame entry bounds")
		}
		ents[i] = fEntry{cl: cl, rl: rl, sp: sp, dp: totalRaw, waveDictEnd: wde}
		sp += cl
		totalRaw += rl
	}
	if sp != len(src) {
		return nil, errors.New("cape: trailing bytes after frames")
	}
	out := make([]byte, totalRaw)
	// Pass 1 (Wave 1): frames using external dict (waveDictEnd == 0)
	for i := 0; i < nf; i++ {
		e := ents[i]
		if e.waveDictEnd != 0 || e.rl == 0 {
			continue
		}
		dec, err := capeDecodeFrame(dict, src[e.sp:e.sp+e.cl], e.rl)
		if err != nil {
			return nil, fmt.Errorf("cape: frame %d: %w", i, err)
		}
		copy(out[e.dp:], dec)
	}
	// Pass 2 (Wave 2): frames using decoded Wave-1 prefix out[:waveDictEnd] as read-only dict
	for i := 0; i < nf; i++ {
		e := ents[i]
		if e.waveDictEnd == 0 || e.rl == 0 {
			continue
		}
		if e.waveDictEnd > e.dp {
			return nil, fmt.Errorf("cape: frame %d: invalid waveDictEnd %d > %d", i, e.waveDictEnd, e.dp)
		}
		dec, err := capeDecodeFrame(out[:e.waveDictEnd], src[e.sp:e.sp+e.cl], e.rl)
		if err != nil {
			return nil, fmt.Errorf("cape: frame %d: %w", i, err)
		}
		copy(out[e.dp:], dec)
	}
	return out, nil
}
