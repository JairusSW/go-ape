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
	"errors"
	"fmt"
	"sync"

	"github.com/klauspost/compress/zstd"
)

const (
	// FilterEXDiff encodes a payload as 1..4 concatenated Zstd frames where each
	// frame decompresses to a GXDF executable-delta chunk applied against the base dictionary.
	FilterEXDiff = "exdiff"
	// FilterEXDiffBCJARM64 combines EXDiff with the bijective ARM64 BCJ pre-filter.
	FilterEXDiffBCJARM64 = "exdiff+bcj-arm64"

	gxdfMagic      = 0x46445847 // "GXDF" little-endian
	gxdfHeaderSize = 24
)

// suffixIndex holds a precomputed suffix array for a base executable dictionary
// so multiple target OSes sharing the same base only sort it once.
type suffixIndex struct {
	data []byte
	sa   []int32
}

func newSuffixIndex(old []byte) *suffixIndex {
	return &suffixIndex{
		data: old,
		sa:   qsufsort(old),
	}
}

// qsufsort computes the suffix array of old using Larsson-Sadakane's O(N log N) algorithm.
func qsufsort(old []byte) []int32 {
	n := len(old)
	I := make([]int32, n+1)
	V := make([]int32, n+1)

	var buckets [256]int32
	for _, b := range old {
		buckets[b]++
	}
	for i := 1; i < 256; i++ {
		buckets[i] += buckets[i-1]
	}
	for i := 255; i > 0; i-- {
		buckets[i] = buckets[i-1]
	}
	buckets[0] = 0

	for i, b := range old {
		buckets[b]++
		I[buckets[b]] = int32(i)
	}
	I[0] = int32(n)
	for i, b := range old {
		V[i] = buckets[b]
	}
	V[n] = 0

	for i := 1; i < 256; i++ {
		if buckets[i] == buckets[i-1]+1 {
			I[buckets[i]] = -1
		}
	}
	I[0] = -1

	for h := int32(1); I[0] != -int32(n+1); h += h {
		var l int32
		var i int32
		for i < int32(n+1) {
			if I[i] < 0 {
				l -= I[i]
				i -= I[i]
			} else {
				if l != 0 {
					I[i-l] = -l
				}
				l = V[I[i]] + 1 - i
				qsufSplit(I, V, i, l, h)
				i += l
				l = 0
			}
		}
		if l != 0 {
			I[i-l] = -l
		}
	}

	for i := 0; i < n+1; i++ {
		I[V[i]] = int32(i)
	}
	return I
}

func qsufSplit(I, V []int32, start, length, h int32) {
	if length < 16 {
		for k := start; k < start+length; {
			j := int32(1)
			x := V[I[k]+h]
			for i := int32(1); k+i < start+length; i++ {
				if V[I[k+i]+h] < x {
					x = V[I[k+i]+h]
					j = 0
				}
				if V[I[k+i]+h] == x {
					I[k+j], I[k+i] = I[k+i], I[k+j]
					j++
				}
			}
			for i := int32(0); i < j; i++ {
				V[I[k+i]] = k + j - 1
			}
			if j == 1 {
				I[k] = -1
			}
			k += j
		}
		return
	}

	x := V[I[start+length/2]+h]
	var jj, kk int32
	for i := start; i < start+length; i++ {
		if V[I[i]+h] < x {
			jj++
		}
		if V[I[i]+h] == x {
			kk++
		}
	}
	jj += start
	kk += jj

	i := start
	j := int32(0)
	k := int32(0)
	for i < jj {
		if V[I[i]+h] < x {
			i++
		} else if V[I[i]+h] == x {
			I[i], I[jj+j] = I[jj+j], I[i]
			j++
		} else {
			I[i], I[kk+k] = I[kk+k], I[i]
			k++
		}
	}
	for jj+j < kk {
		if V[I[jj+j]+h] == x {
			j++
		} else {
			I[jj+j], I[kk+k] = I[kk+k], I[jj+j]
			k++
		}
	}

	if jj > start {
		qsufSplit(I, V, start, jj-start, h)
	}
	for i = 0; i < kk-jj; i++ {
		V[I[jj+i]] = kk - 1
	}
	if jj == kk-1 {
		I[jj] = -1
	}
	if start+length > kk {
		qsufSplit(I, V, kk, start+length-kk, h)
	}
}

func matchLen(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	i := 0
	for i+8 <= n && binary.LittleEndian.Uint64(a[i:]) == binary.LittleEndian.Uint64(b[i:]) {
		i += 8
	}
	for i < n && a[i] == b[i] {
		i++
	}
	return i
}

func bsSearch(I []int32, old, target []byte) (pos, length int) {
	st := 0
	en := len(old)
	for en-st >= 2 {
		x := st + (en-st)/2
		p := int(I[x])
		cmpLen := len(old) - p
		if len(target) < cmpLen {
			cmpLen = len(target)
		}
		if bytes.Compare(old[p:p+cmpLen], target[:cmpLen]) < 0 {
			st = x
		} else {
			en = x
		}
	}
	x := matchLen(old[I[st]:], target)
	y := matchLen(old[I[en]:], target)
	if x > y {
		return int(I[st]), x
	}
	return int(I[en]), y
}

type exdiffCtrl struct {
	addLen    uint32
	extraLen  uint32
	seekDelta int32
}

// exdiffEncodeChunk produces one uncompressed GXDF chunk covering newChunk at output offset outOff.
func exdiffEncodeChunk(idx *suffixIndex, newChunk []byte, outOff uint32) []byte {
	old := idx.data
	I := idx.sa
	oldSize := len(old)
	newSize := len(newChunk)

	var ctrls []exdiffCtrl
	diffBuf := make([]byte, 0, newSize)
	extraBuf := make([]byte, 0, newSize/4)

	var scan, pos, length int
	var lastscan, lastpos, lastoffset int

	for scan < newSize {
		oldscore := 0
		scan += length
		for scsc := scan; scan < newSize; scan++ {
			pos, length = bsSearch(I, old, newChunk[scan:])
			for ; scsc < scan+length; scsc++ {
				if scsc+lastoffset < oldSize && old[scsc+lastoffset] == newChunk[scsc] {
					oldscore++
				}
			}
			if (length == oldscore && length != 0) || length > oldscore+8 {
				break
			}
			if scan+lastoffset < oldSize && old[scan+lastoffset] == newChunk[scan] {
				oldscore--
			}
		}

		if length != oldscore || scan == newSize {
			s := 0
			Sf := 0
			lenf := 0
			for i := 0; lastscan+i < scan && lastpos+i < oldSize; {
				if old[lastpos+i] == newChunk[lastscan+i] {
					s++
				}
				i++
				if s*2-i > Sf*2-lenf {
					Sf = s
					lenf = i
				}
			}

			lenb := 0
			if scan < newSize {
				s = 0
				Sb := 0
				for i := 1; scan >= lastscan+i && pos >= i; i++ {
					if old[pos-i] == newChunk[scan-i] {
						s++
					}
					if s*2-i > Sb*2-lenb {
						Sb = s
						lenb = i
					}
				}
			}

			if lastscan+lenf > scan-lenb {
				overlap := (lastscan + lenf) - (scan - lenb)
				s = 0
				Ss := 0
				lens := 0
				for i := 0; i < overlap; i++ {
					if newChunk[lastscan+lenf-overlap+i] == old[lastpos+lenf-overlap+i] {
						s++
					}
					if newChunk[scan-lenb+i] == old[pos-lenb+i] {
						s--
					}
					if s > Ss {
						Ss = s
						lens = i + 1
					}
				}
				lenf += lens - overlap
				lenb -= lens
			}

			for i := 0; i < lenf; i++ {
				diffBuf = append(diffBuf, newChunk[lastscan+i]-old[lastpos+i])
			}
			extraLen := (scan - lenb) - (lastscan + lenf)
			if extraLen > 0 {
				extraBuf = append(extraBuf, newChunk[lastscan+lenf:scan-lenb]...)
			}
			ctrls = append(ctrls, exdiffCtrl{
				addLen:    uint32(lenf),
				extraLen:  uint32(extraLen),
				seekDelta: int32((pos - lenb) - (lastpos + lenf)),
			})

			lastscan = scan - lenb
			lastpos = pos - lenb
			lastoffset = pos - scan
		}
	}

	totalLen := gxdfHeaderSize + len(ctrls)*12 + len(diffBuf) + len(extraBuf)
	out := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(out[0:4], gxdfMagic)
	binary.LittleEndian.PutUint32(out[4:8], outOff)
	binary.LittleEndian.PutUint32(out[8:12], uint32(newSize))
	binary.LittleEndian.PutUint32(out[12:16], uint32(len(ctrls)))
	binary.LittleEndian.PutUint32(out[16:20], uint32(len(diffBuf)))
	binary.LittleEndian.PutUint32(out[20:24], uint32(len(extraBuf)))

	p := gxdfHeaderSize
	for _, c := range ctrls {
		binary.LittleEndian.PutUint32(out[p:p+4], c.addLen)
		p += 4
	}
	for _, c := range ctrls {
		binary.LittleEndian.PutUint32(out[p:p+4], c.extraLen)
		p += 4
	}
	for _, c := range ctrls {
		binary.LittleEndian.PutUint32(out[p:p+4], uint32(c.seekDelta))
		p += 4
	}
	copy(out[p:], diffBuf)
	p += len(diffBuf)
	copy(out[p:], extraBuf)
	return out
}

// exdiffCompress encodes newData against idx as 1..4 independent Zstd-compressed GXDF frames.
func exdiffCompress(idx *suffixIndex, newData []byte) ([]byte, error) {
	if len(idx.data) == 0 || len(newData) == 0 {
		return nil, errors.New("exdiff: empty input")
	}

	type span struct{ off, end int }
	var spans []span
	if len(newData) >= (512 << 10) {
		chunk := zstdParallelChunkSize(len(newData))
		for off := 0; off < len(newData); off += chunk {
			end := off + chunk
			if end > len(newData) {
				end = len(newData)
			}
			spans = append(spans, span{off: off, end: end})
		}
	} else {
		spans = []span{{off: 0, end: len(newData)}}
	}

	frames := make([][]byte, len(spans))
	errs := make([]error, len(spans))
	var wg sync.WaitGroup
	for i, sp := range spans {
		wg.Add(1)
		go func(i int, sp span) {
			defer wg.Done()
			gxdf := exdiffEncodeChunk(idx, newData[sp.off:sp.end], uint32(sp.off))
			enc, err := zstd.NewWriter(nil,
				zstd.WithEncoderLevel(zstd.SpeedBestCompression),
				zstd.WithWindowSize(zstdWindowSize(len(gxdf))),
				zstd.WithEncoderConcurrency(1),
				zstd.WithEncoderCRC(false),
			)
			if err != nil {
				errs[i] = err
				return
			}
			frames[i] = enc.EncodeAll(gxdf, make([]byte, 0, len(gxdf)/4))
			_ = enc.Close()
		}(i, sp)
	}
	wg.Wait()

	var total int
	for i := range frames {
		if errs[i] != nil {
			return nil, errs[i]
		}
		total += len(frames[i])
	}
	out := make([]byte, 0, total)
	for _, f := range frames {
		out = append(out, f...)
	}
	return out, nil
}

// exdiffDecompress decodes concatenated Zstd-compressed GXDF chunks against old into a buffer of rawSize.
func exdiffDecompress(comp []byte, old []byte, rawSize int64) ([]byte, error) {
	if rawSize < 0 {
		return nil, errors.New("exdiff: negative output size")
	}
	stream, err := decompressZstd(comp, nil, rawSize)
	if err != nil {
		return nil, err
	}
	return applyEXDiffStream(stream, old, rawSize)
}

// exdiffDecompressCape decodes a multi-frame CAPE-compressed GXDF stream against old into rawSize bytes.
func exdiffDecompressCape(comp []byte, old []byte, rawSize int64) ([]byte, error) {
	if rawSize < 0 {
		return nil, errors.New("exdiff: negative output size")
	}
	remComp, relocOld, err := applyGoReloc(comp, old)
	if err != nil {
		return nil, err
	}
	stream, err := capeDecompress(remComp, nil)
	if err != nil {
		return nil, err
	}
	return applyEXDiffStream(stream, relocOld, rawSize)
}

const maxEXDiffOutputBytes int64 = 512 << 20

func applyEXDiffStream(stream []byte, old []byte, rawSize int64) ([]byte, error) {
	if rawSize < 0 || rawSize > maxEXDiffOutputBytes {
		return nil, fmt.Errorf("exdiff: invalid output size %d", rawSize)
	}
	out := make([]byte, rawSize)
	var written int64
	var p int64
	streamLen := int64(len(stream))
	for p < streamLen {
		if streamLen-p < gxdfHeaderSize {
			return nil, errors.New("exdiff: truncated chunk header")
		}
		magic := binary.LittleEndian.Uint32(stream[p : p+4])
		if magic != gxdfMagic {
			return nil, fmt.Errorf("exdiff: bad chunk magic %#x", magic)
		}
		outOff := int64(binary.LittleEndian.Uint32(stream[p+4 : p+8]))
		outLen := int64(binary.LittleEndian.Uint32(stream[p+8 : p+12]))
		ctrlCnt := int64(binary.LittleEndian.Uint32(stream[p+12 : p+16]))
		diffLen := int64(binary.LittleEndian.Uint32(stream[p+16 : p+20]))
		extraLen := int64(binary.LittleEndian.Uint32(stream[p+20 : p+24]))

		ctrlBytes := ctrlCnt * 12
		need := int64(gxdfHeaderSize) + ctrlBytes + diffLen + extraLen
		if need > streamLen-p || outOff != written || outLen > rawSize-outOff {
			return nil, errors.New("exdiff: chunk bounds invalid")
		}
		chunkEnd := p + need

		addOff := p + gxdfHeaderSize
		extOff := addOff + ctrlCnt*4
		seekOff := extOff + ctrlCnt*4
		diffOff := addOff + ctrlBytes
		extraOff := diffOff + diffLen

		addSlice := stream[addOff:extOff]
		extSlice := stream[extOff:seekOff]
		seekSlice := stream[seekOff:diffOff]
		diffSlice := stream[diffOff:extraOff]
		extraSlice := stream[extraOff:chunkEnd]

		dst := out[outOff : outOff+outLen]
		var dstPos, oldPos, dPos, ePos int64
		for i := int64(0); i < ctrlCnt; i++ {
			off := i * 4
			addL := int64(binary.LittleEndian.Uint32(addSlice[off : off+4]))
			extL := int64(binary.LittleEndian.Uint32(extSlice[off : off+4]))
			seekD := int64(int32(binary.LittleEndian.Uint32(seekSlice[off : off+4])))

			if addL > outLen-dstPos || addL > diffLen-dPos {
				return nil, errors.New("exdiff: add out of bounds")
			}
			for k := int64(0); k < addL; k++ {
				op := oldPos + k
				var ob byte
				if op >= 0 && op < int64(len(old)) {
					ob = old[op]
				}
				dst[dstPos+k] = ob + diffSlice[dPos+k]
			}
			dstPos += addL
			oldPos += addL
			dPos += addL

			if extL > outLen-dstPos || extL > extraLen-ePos {
				return nil, errors.New("exdiff: extra out of bounds")
			}
			copy(dst[dstPos:dstPos+extL], extraSlice[ePos:ePos+extL])
			dstPos += extL
			ePos += extL
			oldPos += seekD
		}
		if dstPos != outLen {
			return nil, fmt.Errorf("exdiff: chunk decoded %d bytes, want %d", dstPos, outLen)
		}
		written += outLen
		p = chunkEnd
	}
	if written != rawSize {
		return nil, fmt.Errorf("exdiff: total decoded %d bytes, want %d", written, rawSize)
	}
	return out, nil
}
