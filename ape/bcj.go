// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 go-ape authors and contributors

package ape

import "encoding/binary"

const (
	// FilterBCJARM64 identifies the bijective ARM64 BL/ADRP branch-call-jump pre-filter.
	FilterBCJARM64 = "bcj-arm64"
	// FilterBCJX86 identifies the bijective x86/x86-64 E8/E9 CALL/JMP pre-filter.
	FilterBCJX86 = "bcj-x86"
	// FilterEXDiffBCJX86 combines EXDiff with the bijective x86/x86-64 BCJ pre-filter.
	FilterEXDiffBCJX86 = "exdiff+bcj-x86"
)

// zstdParallelChunkSize returns the 4 KiB-aligned chunk stride used for 4-frame parallel
// Zstd, EXDiff, and chunked x86 BCJ filtering. Payloads < 512 KiB use a single frame.
func zstdParallelChunkSize(n int) int {
	const parallelFrames = 4
	if n < (512 << 10) {
		return n
	}
	return ((n+parallelFrames-1)/parallelFrames + 4095) &^ 4095
}

// parallelChunkSize returns the 4 KiB-aligned chunk stride for multi-frame parallel
// Zstd, LZMA, and CAPE decompression.
func parallelChunkSize(n int, comp Compression) int {
	if comp == CompressionCape {
		return capeFrameStride(n)
	}
	return zstdParallelChunkSize(n)
}

func x86TestMSByte(b byte) bool {
	return b == 0x00 || b == 0xFF
}

var (
	x86MaskToBit     = [8]uint32{0, 1, 2, 2, 3, 3, 3, 3}
	x86MaskToAllowed = [8]bool{true, true, true, false, true, false, false, false}
)

// bcjX86TransformAt applies the bijective XZ/LZMA2 x86 E8/E9 CALL/JMP filter in-place
// on buf[0:len(buf)] assuming it starts at offset baseOff.
func bcjX86TransformAt(buf []byte, baseOff int, encode bool) {
	if len(buf) < 5 {
		return
	}
	var prevMask uint32
	prevPos := -5
	limit := len(buf) - 5
	for i := 0; i <= limit; {
		if (buf[i] & 0xFE) != 0xE8 {
			i++
			continue
		}
		diff := i - prevPos
		if diff > 3 {
			prevMask = 0
		} else {
			prevMask = (prevMask << (diff - 1)) & 7
			if prevMask != 0 {
				if !x86MaskToAllowed[prevMask] || x86TestMSByte(buf[i+4-int(x86MaskToBit[prevMask])]) {
					prevPos = i
					prevMask = (prevMask << 1) | 1
					i++
					continue
				}
			}
		}
		prevPos = i
		if x86TestMSByte(buf[i+4]) {
			src := uint32(buf[i+4])<<24 | uint32(buf[i+3])<<16 | uint32(buf[i+2])<<8 | uint32(buf[i+1])
			var dest uint32
			for {
				if encode {
					dest = src + uint32(baseOff+i+5)
				} else {
					dest = src - uint32(baseOff+i+5)
				}
				if prevMask == 0 {
					break
				}
				idx := x86MaskToBit[prevMask] * 8
				b := byte(dest >> (24 - idx))
				if !x86TestMSByte(b) {
					break
				}
				src = dest ^ ((uint32(1) << (32 - idx)) - 1)
			}
			buf[i+4] = byte(^(((dest >> 24) & 1) - 1))
			buf[i+3] = byte(dest >> 16)
			buf[i+2] = byte(dest >> 8)
			buf[i+1] = byte(dest)
			i += 5
		} else {
			prevMask = (prevMask << 1) | 1
			i++
		}
	}
}

// bcjX86RIPTransformAt applies a 100% bijective in-place RIP-relative disp32 transform
// for common x86-64 instructions (LEA/MOV/CMP/TEST/SSE/MOVZX/CALL/JMP [RIP+disp32])
// so identical .rodata/global references across functions share identical bytes.
func bcjX86RIPTransformAt(buf []byte, baseOff int, encode bool) {
	n := len(buf)
	for i := 0; i < n; {
		b0 := buf[i]
		// 1. REX (48|4C|44|41) + opcode + ModRM(mod=0, rm=5) + disp32 (7 bytes)
		if i+7 <= n && (b0 == 0x48 || b0 == 0x4C || b0 == 0x44 || b0 == 0x41) &&
			(buf[i+1] == 0x8D || buf[i+1] == 0x8B || buf[i+1] == 0x89 ||
				buf[i+1] == 0x3B || buf[i+1] == 0x39 || buf[i+1] == 0x85 ||
				buf[i+1] == 0x03 || buf[i+1] == 0x2B) &&
			(buf[i+2]&0xC7) == 0x05 {
			v := binary.LittleEndian.Uint32(buf[i+3 : i+7])
			if encode {
				v += uint32(baseOff + i + 7)
			} else {
				v -= uint32(baseOff + i + 7)
			}
			binary.LittleEndian.PutUint32(buf[i+3:i+7], v)
			i += 7
			continue
		}
		// 2. Prefix (F2|F3|66|48|4C) + 0F + opcode + ModRM(mod=0, rm=5) + disp32 (8 bytes)
		if i+8 <= n && (b0 == 0xF2 || b0 == 0xF3 || b0 == 0x66 || b0 == 0x48 || b0 == 0x4C) &&
			buf[i+1] == 0x0F &&
			(buf[i+2] == 0x10 || buf[i+2] == 0x11 || buf[i+2] == 0x28 || buf[i+2] == 0x2E ||
				buf[i+2] == 0x6F || buf[i+2] == 0xB6 || buf[i+2] == 0xB7) &&
			(buf[i+3]&0xC7) == 0x05 {
			v := binary.LittleEndian.Uint32(buf[i+4 : i+8])
			if encode {
				v += uint32(baseOff + i + 8)
			} else {
				v -= uint32(baseOff + i + 8)
			}
			binary.LittleEndian.PutUint32(buf[i+4:i+8], v)
			i += 8
			continue
		}
		// 3. (83|80) 3D disp32 imm8 (CMP [RIP+disp32], imm8 — e.g. Go writeBarrier check) (7 bytes)
		if i+7 <= n && (b0 == 0x83 || b0 == 0x80) && buf[i+1] == 0x3D {
			v := binary.LittleEndian.Uint32(buf[i+2 : i+6])
			if encode {
				v += uint32(baseOff + i + 7)
			} else {
				v -= uint32(baseOff + i + 7)
			}
			binary.LittleEndian.PutUint32(buf[i+2:i+6], v)
			i += 7
			continue
		}
		// 4. 0F + (10|28|B6|B7) + ModRM(mod=0, rm=5) + disp32 (7 bytes)
		if i+7 <= n && b0 == 0x0F &&
			(buf[i+1] == 0x10 || buf[i+1] == 0x28 || buf[i+1] == 0xB6 || buf[i+1] == 0xB7) &&
			(buf[i+2]&0xC7) == 0x05 {
			v := binary.LittleEndian.Uint32(buf[i+3 : i+7])
			if encode {
				v += uint32(baseOff + i + 7)
			} else {
				v -= uint32(baseOff + i + 7)
			}
			binary.LittleEndian.PutUint32(buf[i+3:i+7], v)
			i += 7
			continue
		}
		// 5. (8B|89) + ModRM(mod=0, rm=5) + disp32 or FF (15|25) + disp32 (6 bytes)
		if i+6 <= n && (((b0 == 0x8B || b0 == 0x89) && (buf[i+1]&0xC7) == 0x05) ||
			(b0 == 0xFF && (buf[i+1] == 0x15 || buf[i+1] == 0x25))) {
			v := binary.LittleEndian.Uint32(buf[i+2 : i+6])
			if encode {
				v += uint32(baseOff + i + 6)
			} else {
				v -= uint32(baseOff + i + 6)
			}
			binary.LittleEndian.PutUint32(buf[i+2:i+6], v)
			i += 6
			continue
		}
		i++
	}
}

// bcjX86EncodeChunkedFor applies E8/E9 + RIP-relative BCJ independently to each frame chunk
// so multi-threaded native loaders can decode BCJ in parallel without cross-frame dependencies.
func bcjX86EncodeChunkedFor(src []byte, comp Compression) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	if len(out) == 0 {
		return out
	}
	chunk := parallelChunkSize(len(out), comp)
	for off := 0; off < len(out); off += chunk {
		end := off + chunk
		if end > len(out) {
			end = len(out)
		}
		bcjX86TransformAt(out[off:end], off, true)
		bcjX86RIPTransformAt(out[off:end], off, true)
	}
	return out
}

// bcjX86DecodeChunkedFor reverses bcjX86EncodeChunkedFor in-place.
func bcjX86DecodeChunkedFor(buf []byte, comp Compression) {
	if len(buf) == 0 {
		return
	}
	chunk := parallelChunkSize(len(buf), comp)
	for off := 0; off < len(buf); off += chunk {
		end := off + chunk
		if end > len(buf) {
			end = len(buf)
		}
		bcjX86RIPTransformAt(buf[off:end], off, false)
		bcjX86TransformAt(buf[off:end], off, false)
	}
}

// bcjX86EncodeChunked applies chunked x86-64 BCJ using Zstd chunk boundaries.
func bcjX86EncodeChunked(src []byte) []byte {
	return bcjX86EncodeChunkedFor(src, CompressionZstd)
}

// bcjX86DecodeChunked reverses bcjX86EncodeChunked in-place.
func bcjX86DecodeChunked(buf []byte) {
	bcjX86DecodeChunkedFor(buf, CompressionZstd)
}

func filterHasBCJ(f string) bool {
	return f == FilterBCJARM64 || f == FilterEXDiffBCJARM64 || f == FilterBCJX86 || f == FilterEXDiffBCJX86
}

func filterHasEXDiff(f string) bool {
	return f == FilterEXDiff || f == FilterEXDiffBCJARM64 || f == FilterEXDiffBCJX86
}

// bcjARM64Encode applies a 100% bijective in-place ARM64 BL + ADRP relative-to-absolute
// transform so identical call targets and PC-relative data references across .text
// share identical bytes before Zstd compression.
func bcjARM64Encode(src []byte) []byte {
	out := make([]byte, len(src))
	copy(out, src)
	n := len(out) &^ 3
	for i := 0; i < n; i += 4 {
		ins := binary.LittleEndian.Uint32(out[i : i+4])
		if (ins & 0xFC000000) == 0x94000000 { // BL imm26
			imm := ins & 0x03FFFFFF
			abs := (imm + uint32(i>>2)) & 0x03FFFFFF
			binary.LittleEndian.PutUint32(out[i:i+4], (ins&0xFC000000)|abs)
		} else if (ins & 0x9F000000) == 0x90000000 { // ADRP imm21
			immlo := (ins >> 29) & 3
			immhi := (ins >> 5) & 0x7FFFF
			imm := (immhi << 2) | immlo
			p := (imm + uint32(i>>12)) & 0x1FFFFF
			nins := (ins & 0x9F00001F) | ((p & 3) << 29) | (((p >> 2) & 0x7FFFF) << 5)
			binary.LittleEndian.PutUint32(out[i:i+4], nins)
		}
	}
	return out
}

// bcjARM64Decode reverses bcjARM64Encode in-place.
func bcjARM64Decode(buf []byte) {
	n := len(buf) &^ 3
	for i := 0; i < n; i += 4 {
		ins := binary.LittleEndian.Uint32(buf[i : i+4])
		if (ins & 0xFC000000) == 0x94000000 { // BL imm26
			abs := ins & 0x03FFFFFF
			imm := (abs - uint32(i>>2)) & 0x03FFFFFF
			binary.LittleEndian.PutUint32(buf[i:i+4], (ins&0xFC000000)|imm)
		} else if (ins & 0x9F000000) == 0x90000000 { // ADRP imm21
			immlo := (ins >> 29) & 3
			immhi := (ins >> 5) & 0x7FFFF
			p := (immhi << 2) | immlo
			imm := (p - uint32(i>>12)) & 0x1FFFFF
			nins := (ins & 0x9F00001F) | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5)
			binary.LittleEndian.PutUint32(buf[i:i+4], nins)
		}
	}
}
