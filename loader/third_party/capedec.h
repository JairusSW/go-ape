// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

/*
 * Freestanding C99 CAPE v2 ("CAPE") 4-stream branchless Huffman + SIMD LZ decoder.
 *
 * - Zero libc dependencies, zero heap allocations inside decode (caller supplies state)
 * - 4-stream unrolled 11-bit LUT Huffman (0 multiplies, 16 symbols per refill, ~5-7+ GB/s across 8 cores)
 * - Packed 1-byte (ll3, ml3, mode2) tokens + 16-symbol aligned-offset Huffman + 16-byte wild-copy LZ
 * - Hardened bounds checks on every varint, Huffman table, stream refill, and match copy
 */

#ifndef GOAPE_CAPEDEC_H
#define GOAPE_CAPEDEC_H

#include <stddef.h>
#include <stdint.h>

typedef uint64_t __attribute__((aligned(1))) goape_cape_u64_ua;
typedef uint32_t __attribute__((aligned(1))) goape_cape_u32_ua;
typedef uint16_t __attribute__((aligned(1))) goape_cape_u16_ua;

#ifndef GOAPE_NO_SIMD
#if !defined(GOAPE_SIMD_SSE2) && !defined(GOAPE_SIMD_NEON)
#if (defined(__x86_64__) || defined(_M_X64)) && defined(__SSE2__)
#include <emmintrin.h>
#define GOAPE_SIMD_SSE2 1
#elif (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON)
#include <arm_neon.h>
#define GOAPE_SIMD_NEON 1
#endif
#endif
#endif

#if !defined(GOAPE_FREESTANDING_MEM)
#if defined(GOAPE_SIMD_SSE2)
typedef __m128i goape_v128;
static inline goape_v128 goape_vload(const void *p) { return _mm_loadu_si128((const __m128i *)p); }
static inline void goape_vstore(void *p, goape_v128 v) { _mm_storeu_si128((__m128i *)p, v); }
#elif defined(GOAPE_SIMD_NEON)
typedef uint8x16_t goape_v128;
static inline goape_v128 goape_vload(const void *p) { return vld1q_u8((const uint8_t *)p); }
static inline void goape_vstore(void *p, goape_v128 v) { vst1q_u8((uint8_t *)p, v); }
#endif
#endif

#define GOAPE_CAPE_MAX_BITS  11u
#define GOAPE_CAPE_LUT_SIZE  (1u << GOAPE_CAPE_MAX_BITS)
#define GOAPE_CAPE_AL_BITS   8u
#define GOAPE_CAPE_AL_LUT    (1u << GOAPE_CAPE_AL_BITS)
#define GOAPE_CAPE_MAX_BLK   131072u
#define GOAPE_CAPE_MAX_OFF   65536u
#define GOAPE_CAPE_FRAME_PAD 8u

struct goape_cape_htab11 {
    uint8_t  single;
    uint8_t  sym;
    uint16_t lut[GOAPE_CAPE_LUT_SIZE];
};

struct goape_cape_htab8 {
    uint8_t  single;
    uint8_t  sym;
    uint16_t lut[GOAPE_CAPE_AL_LUT];
};

struct goape_cape_state {
    /* Hot fields for flat litMode==0 && btype==2 packed first so unused
     * multi-lane tables stay on untouched pages (fewer 16 KiB page faults). */
    struct goape_cape_htab11 offT[4];
    struct goape_cape_htab11 extT;
    struct goape_cape_htab8  alT;
    /* Contiguous scratch buffer: litBuf + tokBuf + offBuf + alBuf + extBuf packed back-to-back
     * so only the actual working set (~150 KiB) is page-faulted per thread! */
    uint8_t scratch[GOAPE_CAPE_MAX_BLK * 2 + GOAPE_CAPE_MAX_OFF * 3 + 256];
    struct goape_cape_htab11 litT[4];
    struct goape_cape_htab11 tokT[4];
};

static inline uint64_t goape_cape_rd64(const uint8_t *p) { return *(const goape_cape_u64_ua *)p; }
static inline uint16_t goape_cape_rd16(const uint8_t *p) { return *(const goape_cape_u16_ua *)p; }

static const uint32_t goape_cape_slot_base[64] = {
    1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u, 16u,
    17u, 25u, 33u, 49u, 65u, 97u, 129u, 193u, 257u, 385u, 513u, 769u, 1025u, 1537u, 2049u, 3073u,
    4097u, 6145u, 8193u, 12289u, 16385u, 24577u, 32769u, 49153u, 65537u, 98305u, 131073u, 196609u,
    262145u, 393217u, 524289u, 786433u, 1048577u, 1572865u, 2097153u, 3145729u, 4194305u, 6291457u,
    8388609u, 12582913u, 16777217u, 25165825u, 33554433u, 50331649u, 67108865u, 100663297u,
    134217729u, 201326593u
};

static const uint8_t goape_cape_slot_eb[64] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
    15, 15, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20, 21, 21, 22, 22
};

static inline int goape_cape_read_varint(const uint8_t **pp, const uint8_t *end, uint64_t *out) {
    uint64_t v = 0;
    unsigned s = 0;
    const uint8_t *p = *pp;
    while (p < end) {
        uint8_t b = *p++;
        v |= (uint64_t)(b & 0x7Fu) << s;
        if ((b & 0x80u) == 0) {
            *pp = p;
            *out = v;
            return 0;
        }
        s += 7;
        if (s > 56) return -1;
    }
    return -1;
}

static inline uint16_t goape_cape_rev_bits(uint16_t v, unsigned n) {
#if defined(__clang__)
#if __has_builtin(__builtin_bitreverse16)
    return (uint16_t)(__builtin_bitreverse16(v) >> (16u - n));
#else
    uint16_t r = 0;
    for (unsigned i = 0; i < n; i++) {
        r = (uint16_t)((r << 1) | (v & 1u));
        v >>= 1;
    }
    return r;
#endif
#else
    uint16_t r = 0;
    for (unsigned i = 0; i < n; i++) {
        r = (uint16_t)((r << 1) | (v & 1u));
        v >>= 1;
    }
    return r;
#endif
}

static __attribute__((noinline)) int goape_cape_read_huff(
    const uint8_t **pp, const uint8_t *end,
    unsigned nSym, unsigned maxBits,
    uint8_t *single_out, uint8_t *sym_out, uint16_t *lut
) {
    const uint8_t *p = *pp;
    if (p + 2 > end) return -1;
    uint8_t mode = *p++;
    if (mode == 0) {
        uint8_t s = *p++;
        if (s >= nSym) return -1;
        *single_out = 1;
        *sym_out = s;
        *pp = p;
        return 0;
    }
    if (mode != 1) return -1;
    *single_out = 0;
    unsigned hi = (unsigned)(*p++) + 1u;
    if (hi > nSym) return -1;

    uint8_t lens[256];
    for (unsigned i = 0; i < nSym; i++) lens[i] = 0;
    unsigned sym = 0;
    unsigned nibIdx = 0;
    while (sym < hi) {
        const uint8_t *bp = p + (nibIdx >> 1);
        if (bp >= end) return -1;
        uint8_t b = *bp;
        uint8_t nb = (nibIdx & 1u) ? (b >> 4) : (b & 15u);
        nibIdx++;
        if (nb <= maxBits) {
            lens[sym++] = nb;
        } else if (nb == 12) { sym += 2; }
        else if (nb == 13) { sym += 3; }
        else if (nb == 14) { sym += 6; }
        else if (nb == 15) { sym += 18; }
        else { return -1; }
        if (sym > hi) return -1;
    }
    p += (nibIdx + 1u) >> 1;
    *pp = p;

    uint16_t blCount[16];
    for (unsigned i = 0; i < 16; i++) blCount[i] = 0;
    unsigned kraft = 0;
    unsigned maxL = 0;
    for (unsigned i = 0; i < hi; i++) {
        unsigned l = lens[i];
        if (l) {
            blCount[l]++;
            kraft += 1u << (maxBits - l);
            if (l > maxL) maxL = l;
        }
    }
    unsigned lutSize = 1u << maxBits;
    if (kraft == 0 || kraft > lutSize) return -1;
    unsigned subSize = 1u << maxL;
    if (kraft < lutSize) {
        for (unsigned i = 0; i < subSize; i++) lut[i] = 0;
    }

    uint16_t nextCode[16];
    uint16_t code = 0;
    for (unsigned b = 1; b <= maxL; b++) {
        code = (uint16_t)((code + blCount[b - 1]) << 1);
        nextCode[b] = code;
    }
    for (unsigned i = 0; i < hi; i++) {
        unsigned l = lens[i];
        if (!l) continue;
        uint16_t c = goape_cape_rev_bits(nextCode[l]++, l);
        uint16_t entry = (uint16_t)((l << 8) | i);
        unsigned step = 1u << l;
        if (step == subSize) {
            lut[c] = entry;
        } else if (step * 4u <= subSize) {
            unsigned j = c;
            unsigned s2 = step * 2u, s3 = step * 3u, s4 = step * 4u;
            for (; j + s3 < subSize; j += s4) {
                lut[j] = entry;
                lut[j + step] = entry;
                lut[j + s2] = entry;
                lut[j + s3] = entry;
            }
            for (; j < subSize; j += step) lut[j] = entry;
        } else {
            for (unsigned j = c; j < subSize; j += step) lut[j] = entry;
        }
    }
    for (unsigned span = subSize; span < lutSize; span <<= 1) {
        __builtin_memcpy(lut + span, lut, (size_t)span * sizeof(uint16_t));
    }
    return 0;
}

static inline void goape_cape_fill_byte(uint8_t *dst, uint8_t v, size_t n) {
    uint64_t w = (uint64_t)v * 0x0101010101010101ULL;
    size_t i = 0;
    for (; i + 8 <= n; i += 8) *(goape_cape_u64_ua *)(dst + i) = w;
    for (; i < n; i++) dst[i] = v;
}

static inline void goape_cape_copy_raw(uint8_t *dst, const uint8_t *src, size_t n) {
    size_t i = 0;
    for (; i + 8 <= n; i += 8) *(goape_cape_u64_ua *)(dst + i) = *(const goape_cape_u64_ua *)(src + i);
    for (; i < n; i++) dst[i] = src[i];
}

/* Single-stream branchless Huffman decode (used by 4-lane pos&3 literal mode). */
static __attribute__((noinline)) int goape_cape_dec_huff1(
    const uint8_t *src, size_t src_len,
    uint8_t single, uint8_t ssym, const uint16_t *lut,
    uint8_t *dst, size_t n
) {
    if (n == 0) return 0;
    if (single) {
        goape_cape_fill_byte(dst, ssym, n);
        return 0;
    }
    const uint8_t *p = src;
    const uint8_t *end = src + src_len;
    const uint8_t *safe_end = (src_len >= 8) ? (end - 8) : src;
    size_t i = 0;
    unsigned nb = 0;
    if (p < safe_end) {
        uint64_t b = goape_cape_rd64(p);
        for (; i + 4 <= n && p < safe_end; i += 4) {
            uint16_t e; unsigned c;
            e = lut[b & 2047u]; dst[i+0] = (uint8_t)e; c = e >> 8; b >>= c; nb += c;
            e = lut[b & 2047u]; dst[i+1] = (uint8_t)e; c = e >> 8; b >>= c; nb += c;
            e = lut[b & 2047u]; dst[i+2] = (uint8_t)e; c = e >> 8; b >>= c; nb += c;
            e = lut[b & 2047u]; dst[i+3] = (uint8_t)e; c = e >> 8; b >>= c; nb += c;
            p += nb >> 3; nb &= 7u;
            if (p > end) return -1;
            b = goape_cape_rd64(p) >> nb;
        }
    }
    /* Exact tail with byte-by-byte bounds check */
    uint64_t acc = 0;
    unsigned avail = 0;
    if (p < end) {
        acc = (uint64_t)(*p++) >> nb;
        avail = 8u - nb;
    }
    for (; i < n; i++) {
        while (avail < 11u && p < end) {
            acc |= (uint64_t)(*p++) << avail;
            avail += 8u;
        }
        uint16_t e = lut[acc & 2047u];
        unsigned c = e >> 8;
        if (c == 0 || c > avail) return -1;
        dst[i] = (uint8_t)e;
        acc >>= c;
        avail -= c;
    }
    return 0;
}

/* 4-lane simultaneous ILP branchless Huffman decode (4 separate LUTs in parallel!). */
static __attribute__((noinline)) int goape_cape_dec_huff4_lanes(
    const uint8_t *src, const size_t sl[4],
    const struct goape_cape_htab11 tabs[4],
    uint8_t *dst, const size_t laneOff[4], const size_t laneLen[4]
) {
    const uint8_t *p[4];
    const uint8_t *e[4];
    p[0] = src; e[0] = p[0] + sl[0];
    p[1] = e[0]; e[1] = p[1] + sl[1];
    p[2] = e[1]; e[2] = p[2] + sl[2];
    p[3] = e[2]; e[3] = p[3] + sl[3];

    if (!tabs[0].single && !tabs[1].single && !tabs[2].single && !tabs[3].single) {
        size_t minLen = laneLen[0];
        if (laneLen[1] < minLen) minLen = laneLen[1];
        if (laneLen[2] < minLen) minLen = laneLen[2];
        if (laneLen[3] < minLen) minLen = laneLen[3];
        uint8_t *d0 = dst + laneOff[0], *d1 = dst + laneOff[1], *d2 = dst + laneOff[2], *d3 = dst + laneOff[3];
        const uint16_t *l0 = tabs[0].lut, *l1 = tabs[1].lut, *l2 = tabs[2].lut, *l3 = tabs[3].lut;
        const uint8_t *p0 = p[0], *p1 = p[1], *p2 = p[2], *p3 = p[3];
        uint64_t b0 = goape_cape_rd64(p0), b1 = goape_cape_rd64(p1), b2 = goape_cape_rd64(p2), b3 = goape_cape_rd64(p3);
        unsigned nb0 = 0, nb1 = 0, nb2 = 0, nb3 = 0;
        size_t i = 0;
        /* 5 symbols per lane = 20 symbols per refill (5 * 11 = 55 <= 57 valid bits!) */
        for (; i + 5 <= minLen; i += 5) {
            uint16_t v; unsigned c;
            uint32_t w0, w1, w2, w3;
            v = l0[b0 & 2047u]; w0  = (uint32_t)(uint8_t)v;        c = v >> 8; b0 >>= c; nb0 += c;
            v = l1[b1 & 2047u]; w1  = (uint32_t)(uint8_t)v;        c = v >> 8; b1 >>= c; nb1 += c;
            v = l2[b2 & 2047u]; w2  = (uint32_t)(uint8_t)v;        c = v >> 8; b2 >>= c; nb2 += c;
            v = l3[b3 & 2047u]; w3  = (uint32_t)(uint8_t)v;        c = v >> 8; b3 >>= c; nb3 += c;

            v = l0[b0 & 2047u]; w0 |= (uint32_t)(uint8_t)v << 8;   c = v >> 8; b0 >>= c; nb0 += c;
            v = l1[b1 & 2047u]; w1 |= (uint32_t)(uint8_t)v << 8;   c = v >> 8; b1 >>= c; nb1 += c;
            v = l2[b2 & 2047u]; w2 |= (uint32_t)(uint8_t)v << 8;   c = v >> 8; b2 >>= c; nb2 += c;
            v = l3[b3 & 2047u]; w3 |= (uint32_t)(uint8_t)v << 8;   c = v >> 8; b3 >>= c; nb3 += c;

            v = l0[b0 & 2047u]; w0 |= (uint32_t)(uint8_t)v << 16;  c = v >> 8; b0 >>= c; nb0 += c;
            v = l1[b1 & 2047u]; w1 |= (uint32_t)(uint8_t)v << 16;  c = v >> 8; b1 >>= c; nb1 += c;
            v = l2[b2 & 2047u]; w2 |= (uint32_t)(uint8_t)v << 16;  c = v >> 8; b2 >>= c; nb2 += c;
            v = l3[b3 & 2047u]; w3 |= (uint32_t)(uint8_t)v << 16;  c = v >> 8; b3 >>= c; nb3 += c;

            v = l0[b0 & 2047u]; w0 |= (uint32_t)(uint8_t)v << 24;  c = v >> 8; b0 >>= c; nb0 += c;
            v = l1[b1 & 2047u]; w1 |= (uint32_t)(uint8_t)v << 24;  c = v >> 8; b1 >>= c; nb1 += c;
            v = l2[b2 & 2047u]; w2 |= (uint32_t)(uint8_t)v << 24;  c = v >> 8; b2 >>= c; nb2 += c;
            v = l3[b3 & 2047u]; w3 |= (uint32_t)(uint8_t)v << 24;  c = v >> 8; b3 >>= c; nb3 += c;

            *(goape_cape_u32_ua *)(d0 + i) = w0;
            *(goape_cape_u32_ua *)(d1 + i) = w1;
            *(goape_cape_u32_ua *)(d2 + i) = w2;
            *(goape_cape_u32_ua *)(d3 + i) = w3;

            v = l0[b0 & 2047u]; d0[i + 4] = (uint8_t)v;            c = v >> 8; b0 >>= c; nb0 += c;
            v = l1[b1 & 2047u]; d1[i + 4] = (uint8_t)v;            c = v >> 8; b1 >>= c; nb1 += c;
            v = l2[b2 & 2047u]; d2[i + 4] = (uint8_t)v;            c = v >> 8; b2 >>= c; nb2 += c;
            v = l3[b3 & 2047u]; d3[i + 4] = (uint8_t)v;            c = v >> 8; b3 >>= c; nb3 += c;

            p0 += nb0 >> 3; nb0 &= 7u;
            p1 += nb1 >> 3; nb1 &= 7u;
            p2 += nb2 >> 3; nb2 &= 7u;
            p3 += nb3 >> 3; nb3 &= 7u;
            if ((p0 > e[0]) | (p1 > e[1]) | (p2 > e[2]) | (p3 > e[3])) return -1;
            b0 = goape_cape_rd64(p0) >> nb0;
            b1 = goape_cape_rd64(p1) >> nb1;
            b2 = goape_cape_rd64(p2) >> nb2;
            b3 = goape_cape_rd64(p3) >> nb3;
        }
        const uint8_t *ps[4] = { p0, p1, p2, p3 };
        uint64_t bs[4] = { b0, b1, b2, b3 };
        unsigned nbs[4] = { nb0, nb1, nb2, nb3 };
        for (int l = 0; l < 4; l++) {
            uint8_t *dl = dst + laneOff[l];
            const uint16_t *lt = tabs[l].lut;
            const uint8_t *pl = ps[l], *el = e[l];
            uint64_t bl = bs[l];
            unsigned nbl = nbs[l];
            size_t k = i, len = laneLen[l];
            for (; k + 4 <= len; k += 4) {
                uint16_t v; unsigned c; uint32_t w;
                v = lt[bl & 2047u]; w  = (uint32_t)(uint8_t)v;       c = v >> 8; bl >>= c; nbl += c;
                v = lt[bl & 2047u]; w |= (uint32_t)(uint8_t)v << 8;  c = v >> 8; bl >>= c; nbl += c;
                v = lt[bl & 2047u]; w |= (uint32_t)(uint8_t)v << 16; c = v >> 8; bl >>= c; nbl += c;
                v = lt[bl & 2047u]; w |= (uint32_t)(uint8_t)v << 24; c = v >> 8; bl >>= c; nbl += c;
                *(goape_cape_u32_ua *)(dl + k) = w;
                pl += nbl >> 3; nbl &= 7u;
                if (pl > el) return -1;
                bl = goape_cape_rd64(pl) >> nbl;
            }
            for (; k < len; k++) {
                uint16_t v = lt[bl & 2047u];
                unsigned c = v >> 8;
                if (c == 0) return -1;
                dl[k] = (uint8_t)v;
                bl >>= c; nbl += c;
                pl += nbl >> 3; nbl &= 7u;
                if (pl > el) return -1;
                bl = goape_cape_rd64(pl) >> nbl;
            }
        }
        return 0;
    }

    for (int l = 0; l < 4; l++) {
        if (goape_cape_dec_huff1(p[l], sl[l], tabs[l].single, tabs[l].sym,
                                 tabs[l].lut, dst + laneOff[l], laneLen[l]) != 0) return -1;
    }
    return 0;
}

/* 4-stream unrolled branchless Huffman decode (16 symbols per refill!).
 * Caller guarantees at least 8 readable padding bytes past (src + src_len). */
static __attribute__((noinline)) int goape_cape_dec_huff4(
    const uint8_t *src, size_t src_len,
    uint8_t single, uint8_t ssym, const uint16_t *lut, unsigned mask,
    uint8_t *dst, size_t n
) {
    if (n == 0) return 0;
    if (single) {
        goape_cape_fill_byte(dst, ssym, n);
        return 0;
    }
    if (src_len < 8) return -1;
    size_t l0 = goape_cape_rd16(src + 0);
    size_t l1 = goape_cape_rd16(src + 2);
    size_t l2 = goape_cape_rd16(src + 4);
    size_t l3 = goape_cape_rd16(src + 6);
    if (l0 + l1 + l2 + l3 > src_len - 8) return -1;

    const uint8_t *p0 = src + 8;
    const uint8_t *e0 = p0 + l0;
    const uint8_t *p1 = e0;
    const uint8_t *e1 = p1 + l1;
    const uint8_t *p2 = e1;
    const uint8_t *e2 = p2 + l2;
    const uint8_t *p3 = e2;
    const uint8_t *e3 = p3 + l3;

    uint64_t b0 = goape_cape_rd64(p0);
    uint64_t b1 = goape_cape_rd64(p1);
    uint64_t b2 = goape_cape_rd64(p2);
    uint64_t b3 = goape_cape_rd64(p3);
    unsigned nb0 = 0, nb1 = 0, nb2 = 0, nb3 = 0;

    size_t i = 0;
    /* 5 symbols per stream = 20 symbols per refill (5 * 11 = 55 <= 57 valid bits!) */
    for (; i + 20 <= n; i += 20) {
        uint16_t e; unsigned c;
        uint32_t w0, w1, w2, w3, w4;
        e = lut[b0 & mask]; w0  = (uint32_t)(uint8_t)e;        c = e >> 8; b0 >>= c; nb0 += c;
        e = lut[b1 & mask]; w0 |= (uint32_t)(uint8_t)e << 8;   c = e >> 8; b1 >>= c; nb1 += c;
        e = lut[b2 & mask]; w0 |= (uint32_t)(uint8_t)e << 16;  c = e >> 8; b2 >>= c; nb2 += c;
        e = lut[b3 & mask]; w0 |= (uint32_t)(uint8_t)e << 24;  c = e >> 8; b3 >>= c; nb3 += c;

        e = lut[b0 & mask]; w1  = (uint32_t)(uint8_t)e;        c = e >> 8; b0 >>= c; nb0 += c;
        e = lut[b1 & mask]; w1 |= (uint32_t)(uint8_t)e << 8;   c = e >> 8; b1 >>= c; nb1 += c;
        e = lut[b2 & mask]; w1 |= (uint32_t)(uint8_t)e << 16;  c = e >> 8; b2 >>= c; nb2 += c;
        e = lut[b3 & mask]; w1 |= (uint32_t)(uint8_t)e << 24;  c = e >> 8; b3 >>= c; nb3 += c;

        e = lut[b0 & mask]; w2  = (uint32_t)(uint8_t)e;        c = e >> 8; b0 >>= c; nb0 += c;
        e = lut[b1 & mask]; w2 |= (uint32_t)(uint8_t)e << 8;   c = e >> 8; b1 >>= c; nb1 += c;
        e = lut[b2 & mask]; w2 |= (uint32_t)(uint8_t)e << 16;  c = e >> 8; b2 >>= c; nb2 += c;
        e = lut[b3 & mask]; w2 |= (uint32_t)(uint8_t)e << 24;  c = e >> 8; b3 >>= c; nb3 += c;

        e = lut[b0 & mask]; w3  = (uint32_t)(uint8_t)e;        c = e >> 8; b0 >>= c; nb0 += c;
        e = lut[b1 & mask]; w3 |= (uint32_t)(uint8_t)e << 8;   c = e >> 8; b1 >>= c; nb1 += c;
        e = lut[b2 & mask]; w3 |= (uint32_t)(uint8_t)e << 16;  c = e >> 8; b2 >>= c; nb2 += c;
        e = lut[b3 & mask]; w3 |= (uint32_t)(uint8_t)e << 24;  c = e >> 8; b3 >>= c; nb3 += c;

        e = lut[b0 & mask]; w4  = (uint32_t)(uint8_t)e;        c = e >> 8; b0 >>= c; nb0 += c;
        e = lut[b1 & mask]; w4 |= (uint32_t)(uint8_t)e << 8;   c = e >> 8; b1 >>= c; nb1 += c;
        e = lut[b2 & mask]; w4 |= (uint32_t)(uint8_t)e << 16;  c = e >> 8; b2 >>= c; nb2 += c;
        e = lut[b3 & mask]; w4 |= (uint32_t)(uint8_t)e << 24;  c = e >> 8; b3 >>= c; nb3 += c;

        *(goape_cape_u64_ua *)(dst + i + 0)  = (uint64_t)w0 | ((uint64_t)w1 << 32);
        *(goape_cape_u64_ua *)(dst + i + 8)  = (uint64_t)w2 | ((uint64_t)w3 << 32);
        *(goape_cape_u32_ua *)(dst + i + 16) = w4;

        p0 += nb0 >> 3; nb0 &= 7u;
        p1 += nb1 >> 3; nb1 &= 7u;
        p2 += nb2 >> 3; nb2 &= 7u;
        p3 += nb3 >> 3; nb3 &= 7u;
        if ((p0 > e0) | (p1 > e1) | (p2 > e2) | (p3 > e3)) return -1;
        b0 = goape_cape_rd64(p0) >> nb0;
        b1 = goape_cape_rd64(p1) >> nb1;
        b2 = goape_cape_rd64(p2) >> nb2;
        b3 = goape_cape_rd64(p3) >> nb3;
    }
    const uint8_t *ps[4] = { p0, p1, p2, p3 };
    const uint8_t *es[4] = { e0, e1, e2, e3 };
    uint64_t bs[4] = { b0, b1, b2, b3 };
    unsigned nbs[4] = { nb0, nb1, nb2, nb3 };
    for (; i < n; i++) {
        unsigned l = (unsigned)(i & 3u);
        uint16_t e = lut[bs[l] & mask];
        unsigned c = e >> 8;
        if (c == 0) return -1;
        dst[i] = (uint8_t)e;
        bs[l] >>= c; nbs[l] += c;
        ps[l] += nbs[l] >> 3; nbs[l] &= 7u;
        if (ps[l] > es[l]) return -1;
        bs[l] = goape_cape_rd64(ps[l]) >> nbs[l];
    }
    return 0;
}

static inline int goape_cape_emit_lits(
    const uint8_t *litBuf, const uint8_t *dict, size_t dict_len,
    uint8_t *dst, size_t dst_len, size_t *out_pos_p, uint8_t litMode, uint32_t r0,
    size_t nLits, size_t nLit0, size_t *litP_p, size_t *lit0P_p,
    const size_t *laneOff, const size_t *laneLen, size_t *laneIdx,
    size_t cnt
) {
    size_t out_pos = *out_pos_p;
    size_t litP = *litP_p;
    size_t lit0P = *lit0P_p;
    if (litMode == 0) {
        if (cnt > nLits - litP) return -1;
        const uint8_t *lp = litBuf + litP;
        if (cnt <= 16 && out_pos + 16 <= dst_len) {
            *(goape_cape_u64_ua *)(dst + out_pos) = *(const goape_cape_u64_ua *)lp;
            *(goape_cape_u64_ua *)(dst + out_pos + 8) = *(const goape_cape_u64_ua *)(lp + 8);
        } else {
            goape_cape_copy_raw(dst + out_pos, lp, cnt);
        }
        litP += cnt;
        out_pos += cnt;
    } else if (litMode == 1 || litMode == 2) {
        if (cnt > nLits - litP) return -1;
        const uint8_t *lp = litBuf + litP;
        if (out_pos >= r0) {
            uint8_t *dp = dst + out_pos;
            const uint8_t *rp = dp - r0;
            size_t k = 0;
            if (r0 >= 16) {
                if (litMode == 1) {
#if defined(GOAPE_SIMD_NEON)
                    for (; k + 16 <= cnt; k += 16)
                        goape_vstore(dp + k, vaddq_u8(goape_vload(lp + k), goape_vload(rp + k)));
#elif defined(GOAPE_SIMD_SSE2)
                    for (; k + 16 <= cnt; k += 16)
                        goape_vstore(dp + k, _mm_add_epi8(goape_vload(lp + k), goape_vload(rp + k)));
#endif
                } else {
#if defined(GOAPE_SIMD_NEON)
                    for (; k + 16 <= cnt; k += 16)
                        goape_vstore(dp + k, veorq_u8(goape_vload(lp + k), goape_vload(rp + k)));
#elif defined(GOAPE_SIMD_SSE2)
                    for (; k + 16 <= cnt; k += 16)
                        goape_vstore(dp + k, _mm_xor_si128(goape_vload(lp + k), goape_vload(rp + k)));
#endif
                }
            }
            if (litMode == 1) {
                for (; k < cnt; k++) dp[k] = (uint8_t)(lp[k] + rp[k]);
            } else {
                for (; k < cnt; k++) dp[k] = (uint8_t)(lp[k] ^ rp[k]);
            }
            litP += cnt;
            out_pos += cnt;
        } else {
            for (size_t k = 0; k < cnt; k++) {
                uint8_t ref = (out_pos >= r0) ? dst[out_pos - r0] : ((out_pos + dict_len >= r0) ? dict[dict_len + out_pos - r0] : 0);
                uint8_t v = litBuf[litP++];
                dst[out_pos++] = (litMode == 1) ? (uint8_t)(v + ref) : (uint8_t)(v ^ ref);
            }
        }
    } else if (litMode <= 5) {
        size_t need = (cnt + 3u) >> 2;
        if (cnt >= 4 && (litMode == 3 || out_pos >= r0) &&
            laneIdx[0] + need <= laneLen[0] && laneIdx[1] + need <= laneLen[1] &&
            laneIdx[2] + need <= laneLen[2] && laneIdx[3] + need <= laneLen[3]) {
            size_t k = 0;
            while (k < cnt && (out_pos & 3u) != 0) {
                unsigned l = (unsigned)(out_pos & 3u);
                uint8_t v = litBuf[laneOff[l] + laneIdx[l]++];
                if (litMode == 4) v = (uint8_t)(v + dst[out_pos - r0]);
                else if (litMode == 5) v = (uint8_t)(v ^ dst[out_pos - r0]);
                dst[out_pos++] = v;
                k++;
            }
            const uint8_t *s0 = litBuf + laneOff[0] + laneIdx[0];
            const uint8_t *s1 = litBuf + laneOff[1] + laneIdx[1];
            const uint8_t *s2 = litBuf + laneOff[2] + laneIdx[2];
            const uint8_t *s3 = litBuf + laneOff[3] + laneIdx[3];
            size_t q = (cnt - k) >> 2;
            uint8_t *dp = dst + out_pos;
            if (litMode == 3) {
                for (size_t j = 0; j < q; j++) {
                    dp[j*4 + 0] = s0[j]; dp[j*4 + 1] = s1[j];
                    dp[j*4 + 2] = s2[j]; dp[j*4 + 3] = s3[j];
                }
            } else if (litMode == 4) {
                const uint8_t *rp = dp - r0;
                for (size_t j = 0; j < q; j++) {
                    dp[j*4 + 0] = (uint8_t)(s0[j] + rp[j*4 + 0]);
                    dp[j*4 + 1] = (uint8_t)(s1[j] + rp[j*4 + 1]);
                    dp[j*4 + 2] = (uint8_t)(s2[j] + rp[j*4 + 2]);
                    dp[j*4 + 3] = (uint8_t)(s3[j] + rp[j*4 + 3]);
                }
            } else {
                const uint8_t *rp = dp - r0;
                for (size_t j = 0; j < q; j++) {
                    dp[j*4 + 0] = (uint8_t)(s0[j] ^ rp[j*4 + 0]);
                    dp[j*4 + 1] = (uint8_t)(s1[j] ^ rp[j*4 + 1]);
                    dp[j*4 + 2] = (uint8_t)(s2[j] ^ rp[j*4 + 2]);
                    dp[j*4 + 3] = (uint8_t)(s3[j] ^ rp[j*4 + 3]);
                }
            }
            laneIdx[0] += q; laneIdx[1] += q; laneIdx[2] += q; laneIdx[3] += q;
            out_pos += q * 4;
            k += q * 4;
            for (; k < cnt; k++) {
                unsigned l = (unsigned)(out_pos & 3u);
                uint8_t v = litBuf[laneOff[l] + laneIdx[l]++];
                if (litMode == 4) v = (uint8_t)(v + dst[out_pos - r0]);
                else if (litMode == 5) v = (uint8_t)(v ^ dst[out_pos - r0]);
                dst[out_pos++] = v;
            }
        } else {
            for (size_t k = 0; k < cnt; k++) {
                unsigned l = (unsigned)(out_pos & 3u);
                if (laneIdx[l] >= laneLen[l]) return -1;
                uint8_t v = litBuf[laneOff[l] + laneIdx[l]++];
                if (litMode >= 4) {
                    uint8_t ref = (out_pos >= r0) ? dst[out_pos - r0] : ((out_pos + dict_len >= r0) ? dict[dict_len + out_pos - r0] : 0);
                    v = (litMode == 4) ? (uint8_t)(v + ref) : (uint8_t)(v ^ ref);
                }
                dst[out_pos++] = v;
            }
        }
    } else {
        if (lit0P >= nLit0 || cnt - 1 > (nLits - nLit0) - litP) return -1;
        uint8_t ref = (out_pos >= r0) ? dst[out_pos - r0] : ((out_pos + dict_len >= r0) ? dict[dict_len + out_pos - r0] : 0);
        uint8_t v0 = litBuf[lit0P++];
        dst[out_pos++] = (litMode == 6) ? (uint8_t)(v0 + ref) : (uint8_t)(v0 ^ ref);
        if (cnt > 1) {
            size_t rest = cnt - 1;
            const uint8_t *lp = litBuf + nLit0 + litP;
            if (rest <= 16 && out_pos + 16 <= dst_len) {
                *(goape_cape_u64_ua *)(dst + out_pos) = *(const goape_cape_u64_ua *)lp;
                *(goape_cape_u64_ua *)(dst + out_pos + 8) = *(const goape_cape_u64_ua *)(lp + 8);
            } else {
                goape_cape_copy_raw(dst + out_pos, lp, rest);
            }
            litP += rest;
            out_pos += rest;
        }
    }
    *out_pos_p = out_pos;
    *litP_p = litP;
    *lit0P_p = lit0P;
    return 0;
}

#if defined(GOAPE_SIMD_NEON) || defined(GOAPE_SIMD_SSE2)
#define GOAPE_CAPE_COPY16(dstp, srcp) goape_vstore((dstp), goape_vload((srcp)))
#else
#define GOAPE_CAPE_COPY16(dstp, srcp) do { \
    *(goape_cape_u64_ua *)(dstp) = *(const goape_cape_u64_ua *)(srcp); \
    *(goape_cape_u64_ua *)((dstp) + 8) = *(const goape_cape_u64_ua *)((srcp) + 8); \
} while (0)
#endif

/* Out-of-line hot LZ loop for litMode==3 && btype==3 (~50% of all Go binary blocks).
 * Keeping this in its own noinline function prevents register spills from the block header/Huffman setup. */
static __attribute__((noinline)) int goape_cape_lz_lit3_tok3(
    uint8_t * restrict dst, size_t dst_len, size_t *out_pos_p, size_t blockEnd,
    const uint8_t * restrict dict, size_t dict_len,
    size_t nSeqs,
    const uint8_t *tokLanePs[4], const uint8_t * const tokLaneEs[4],
    const uint8_t *lanePs[4], const uint8_t * const laneEs[4],
    const uint8_t *offPs[4], const uint8_t * const offEs[4],
    const uint8_t * restrict alBuf, size_t nAl,
    const uint8_t *pExt, const uint8_t *pExtEnd,
    const uint8_t *pBits, const uint8_t *pBitsEnd,
    uint32_t rep[4]
) {
    size_t out_pos = *out_pos_p;
    size_t alP = 0;
    uint64_t ob = goape_cape_rd64(pBits);
    unsigned onb = 0;
    uint32_t r0 = rep[0], r1 = rep[1], r2 = rep[2], r3 = rep[3];

    for (size_t si = 0; si < nSeqs; si++) {
        unsigned tl = (unsigned)(out_pos & 3u);
        const uint8_t *tp = tokLanePs[tl];
        if (__builtin_expect(tp >= tokLaneEs[tl], 0)) return -1;
        uint8_t tok = *tp++;
        tokLanePs[tl] = tp;

        size_t ll = tok >> 5;
        if (__builtin_expect(ll == 7, 0)) {
            uint64_t ex = 0;
            if (goape_cape_read_varint(&pExt, pExtEnd, &ex) != 0) return -1;
            ll = 7u + (size_t)ex;
        }
        if (__builtin_expect(ll > blockEnd - out_pos, 0)) return -1;
        if (ll > 0) {
            if (__builtin_expect(ll <= 4 && out_pos + 4 <= dst_len, 1)) {
                unsigned l0 = tl;
                unsigned l1 = (l0 + 1u) & 3u;
                unsigned l2 = (l0 + 2u) & 3u;
                unsigned l3 = (l0 + 3u) & 3u;
                dst[out_pos + 0] = *lanePs[l0]; lanePs[l0] += 1;
                dst[out_pos + 1] = *lanePs[l1]; lanePs[l1] += (ll > 1);
                dst[out_pos + 2] = *lanePs[l2]; lanePs[l2] += (ll > 2);
                dst[out_pos + 3] = *lanePs[l3]; lanePs[l3] += (ll > 3);
                if (__builtin_expect((lanePs[0] > laneEs[0]) | (lanePs[1] > laneEs[1]) |
                                     (lanePs[2] > laneEs[2]) | (lanePs[3] > laneEs[3]), 0)) return -1;
                out_pos += ll;
            } else {
                for (size_t k = 0; k < ll; k++) {
                    unsigned l = (unsigned)(out_pos & 3u);
                    if (__builtin_expect(lanePs[l] >= laneEs[l], 0)) return -1;
                    dst[out_pos++] = *lanePs[l]++;
                }
            }
        }

        unsigned ml3 = (tok >> 2) & 7u;
        unsigned mode = tok & 3u;
        size_t ml = ml3 + 1u + (mode != 0);
        if (__builtin_expect(ml3 == 7, 0)) {
            uint64_t ex = 0;
            if (goape_cape_read_varint(&pExt, pExtEnd, &ex) != 0) return -1;
            ml += (size_t)ex;
        }
        uint32_t off;
        if (mode == 3) {
            unsigned oc = (ml > 5u) ? 3u : (unsigned)(ml - 2u);
            const uint8_t *op_cur = offPs[oc];
            if (__builtin_expect(op_cur >= offEs[oc], 0)) return -1;
            uint8_t slot = *op_cur++;
            offPs[oc] = op_cur;
            if (__builtin_expect(slot == 63, 0)) {
                off = r3;
                r3 = r2; r2 = r1; r1 = r0; r0 = off;
            } else {
                uint32_t is_big = (slot >= 16);
                uint32_t al = is_big ? (uint32_t)alBuf[alP] : 0u;
                alP += is_big;
                if (__builtin_expect(alP > nAl, 0)) return -1;
                unsigned eb = goape_cape_slot_eb[slot];
                if (__builtin_expect(onb >= 32u, 0)) {
                    pBits += onb >> 3; onb &= 7u;
                    if (__builtin_expect(pBits > pBitsEnd, 0)) return -1;
                    ob = goape_cape_rd64(pBits) >> onb;
                }
                uint32_t mid = (uint32_t)(ob & (((uint64_t)1u << eb) - 1u));
                ob >>= eb; onb += eb;
                off = goape_cape_slot_base[slot] + (mid << 4) + al;
                r3 = r2; r2 = r1; r1 = r0; r0 = off;
            }
        } else {
            uint32_t old0 = r0, old1 = r1, old2 = r2;
            off = (mode == 0) ? old0 : ((mode == 1) ? old1 : old2);
            r0 = off;
            r1 = (mode == 0) ? old1 : old0;
            r2 = (mode == 2) ? old1 : old2;
        }
        if (__builtin_expect(off == 0 || (uint64_t)off > (uint64_t)out_pos + (uint64_t)dict_len || ml > blockEnd - out_pos, 0)) return -1;
        if (__builtin_expect(off <= out_pos, 1)) {
            uint8_t *dp = dst + out_pos;
            const uint8_t *mp = dp - off;
            if (__builtin_expect(off >= 16, 1)) {
                if (__builtin_expect(ml <= 16 && out_pos + 16 <= dst_len, 1)) {
                    GOAPE_CAPE_COPY16(dp, mp);
                } else if (__builtin_expect(out_pos + ml + 16 <= dst_len, 1)) {
                    size_t k = 0;
                    do { GOAPE_CAPE_COPY16(dp + k, mp + k); k += 16; } while (k < ml);
                } else {
                    size_t k = 0;
                    for (; k + 16 <= ml; k += 16) GOAPE_CAPE_COPY16(dp + k, mp + k);
                    for (; k + 8 <= ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = *(const goape_cape_u64_ua *)(mp + k);
                    for (; k < ml; k++) dp[k] = mp[k];
                }
            } else if (off >= 8 && out_pos + ml + 8 <= dst_len) {
                for (size_t k = 0; k < ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = *(const goape_cape_u64_ua *)(mp + k);
            } else if (off == 4 && out_pos + ml + 8 <= dst_len) {
                uint32_t w = *(const goape_cape_u32_ua *)mp;
                uint64_t ww = (uint64_t)w | ((uint64_t)w << 32);
                for (size_t k = 0; k < ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = ww;
            } else if (off == 1) {
                goape_cape_fill_byte(dp, mp[0], ml);
            } else {
                for (size_t k = 0; k < ml; k++) dp[k] = mp[k];
            }
        } else {
            size_t from_dict = (size_t)off - out_pos;
            size_t d_off = dict_len - from_dict;
            uint8_t *dp = dst + out_pos;
            const uint8_t *mp = dict + d_off;
            if (__builtin_expect(ml <= from_dict, 1)) {
                if (__builtin_expect(ml <= 16 && out_pos + 16 <= dst_len && d_off + 16 <= dict_len, 1)) {
                    GOAPE_CAPE_COPY16(dp, mp);
                } else {
                    size_t k = 0;
                    for (; k + 16 <= ml; k += 16) GOAPE_CAPE_COPY16(dp + k, mp + k);
                    for (; k + 8 <= ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = *(const goape_cape_u64_ua *)(mp + k);
                    for (; k < ml; k++) dp[k] = mp[k];
                }
            } else {
                goape_cape_copy_raw(dp, mp, from_dict);
                for (size_t k = from_dict; k < ml; k++) {
                    size_t cp = out_pos + k;
                    dst[cp] = dst[cp - off];
                }
            }
        }
        out_pos += ml;
    }
    if (pBits + (onb >> 3) > pBitsEnd) return -1;
    rep[0] = r0; rep[1] = r1; rep[2] = r2; rep[3] = r3;
    *out_pos_p = out_pos;
    return 0;
}

/* Out-of-line ultra-fast LZ loop for litMode==0 && btype==2 (flat raw literals + flat tokens).
 * Zero 4-lane scatter, zero token lane demux, 16-byte SIMD literal & match wild-copies! */
static __attribute__((noinline)) int goape_cape_lz_lit0_tok2(
    uint8_t * restrict dst, size_t dst_len, size_t *out_pos_p, size_t blockEnd,
    const uint8_t * restrict dict, size_t dict_len,
    size_t nSeqs,
    const uint8_t * restrict tokBuf,
    const uint8_t * restrict litBuf, size_t nLits, size_t *litP_p,
    const uint8_t *offPs[4], const uint8_t * const offEs[4],
    const uint8_t * restrict alBuf, size_t nAl,
    const uint8_t *pExt, const uint8_t *pExtEnd,
    const uint8_t *pBits, const uint8_t *pBitsEnd,
    uint32_t rep[4]
) {
    size_t out_pos = *out_pos_p;
    size_t litP = *litP_p;
    size_t alP = 0;
    uint64_t ob = goape_cape_rd64(pBits);
    unsigned onb = 0;
    uint32_t r0 = rep[0], r1 = rep[1], r2 = rep[2], r3 = rep[3];

    for (size_t si = 0; si < nSeqs; si++) {
        uint8_t tok = tokBuf[si];
        size_t ll = tok >> 5;
        if (__builtin_expect(ll == 7, 0)) {
            uint64_t ex = 0;
            if (goape_cape_read_varint(&pExt, pExtEnd, &ex) != 0) return -1;
            ll = 7u + (size_t)ex;
        }
        if (__builtin_expect(ll > blockEnd - out_pos || ll > nLits - litP, 0)) return -1;
        const uint8_t *lp = litBuf + litP;
        if (__builtin_expect(ll <= 16 && out_pos + 16 <= dst_len, 1)) {
            GOAPE_CAPE_COPY16(dst + out_pos, lp);
        } else if (__builtin_expect(out_pos + ll + 16 <= dst_len, 1)) {
            size_t k = 0;
            do { GOAPE_CAPE_COPY16(dst + out_pos + k, lp + k); k += 16; } while (k < ll);
        } else {
            goape_cape_copy_raw(dst + out_pos, lp, ll);
        }
        litP += ll;
        out_pos += ll;

        unsigned ml3 = (tok >> 2) & 7u;
        unsigned mode = tok & 3u;
        size_t ml = ml3 + 1u + (mode != 0);
        if (__builtin_expect(ml3 == 7, 0)) {
            uint64_t ex = 0;
            if (goape_cape_read_varint(&pExt, pExtEnd, &ex) != 0) return -1;
            ml += (size_t)ex;
        }
        uint32_t off;
        if (mode == 3) {
            unsigned oc = (ml > 5u) ? 3u : (unsigned)(ml - 2u);
            const uint8_t *op_cur = offPs[oc];
            if (__builtin_expect(op_cur >= offEs[oc], 0)) return -1;
            uint8_t slot = *op_cur++;
            offPs[oc] = op_cur;
            if (__builtin_expect(slot == 63, 0)) {
                off = r3;
                r3 = r2; r2 = r1; r1 = r0; r0 = off;
            } else {
                uint32_t is_big = (slot >= 16);
                uint32_t al = is_big ? (uint32_t)alBuf[alP] : 0u;
                alP += is_big;
                if (__builtin_expect(alP > nAl, 0)) return -1;
                unsigned eb = goape_cape_slot_eb[slot];
                if (__builtin_expect(onb >= 32u, 0)) {
                    pBits += onb >> 3; onb &= 7u;
                    if (__builtin_expect(pBits > pBitsEnd, 0)) return -1;
                    ob = goape_cape_rd64(pBits) >> onb;
                }
                uint32_t mid = (uint32_t)(ob & (((uint64_t)1u << eb) - 1u));
                ob >>= eb; onb += eb;
                off = goape_cape_slot_base[slot] + (mid << 4) + al;
                r3 = r2; r2 = r1; r1 = r0; r0 = off;
            }
        } else {
            uint32_t old0 = r0, old1 = r1, old2 = r2;
            off = (mode == 0) ? old0 : ((mode == 1) ? old1 : old2);
            r0 = off;
            r1 = (mode == 0) ? old1 : old0;
            r2 = (mode == 2) ? old1 : old2;
        }
        if (__builtin_expect(off == 0 || (uint64_t)off > (uint64_t)out_pos + (uint64_t)dict_len || ml > blockEnd - out_pos, 0)) return -1;
        if (__builtin_expect(off <= out_pos, 1)) {
            uint8_t *dp = dst + out_pos;
            const uint8_t *mp = dp - off;
            if (__builtin_expect(off >= 16, 1)) {
                if (__builtin_expect(ml <= 16 && out_pos + 16 <= dst_len, 1)) {
                    GOAPE_CAPE_COPY16(dp, mp);
                } else if (__builtin_expect(out_pos + ml + 16 <= dst_len, 1)) {
                    size_t k = 0;
                    do { GOAPE_CAPE_COPY16(dp + k, mp + k); k += 16; } while (k < ml);
                } else {
                    size_t k = 0;
                    for (; k + 16 <= ml; k += 16) GOAPE_CAPE_COPY16(dp + k, mp + k);
                    for (; k + 8 <= ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = *(const goape_cape_u64_ua *)(mp + k);
                    for (; k < ml; k++) dp[k] = mp[k];
                }
            } else if (off >= 8 && out_pos + ml + 8 <= dst_len) {
                for (size_t k = 0; k < ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = *(const goape_cape_u64_ua *)(mp + k);
            } else if (off == 4 && out_pos + ml + 8 <= dst_len) {
                uint32_t w = *(const goape_cape_u32_ua *)mp;
                uint64_t ww = (uint64_t)w | ((uint64_t)w << 32);
                for (size_t k = 0; k < ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = ww;
            } else if (off == 1) {
                goape_cape_fill_byte(dp, mp[0], ml);
            } else {
                for (size_t k = 0; k < ml; k++) dp[k] = mp[k];
            }
        } else {
            size_t from_dict = (size_t)off - out_pos;
            size_t d_off = dict_len - from_dict;
            uint8_t *dp = dst + out_pos;
            const uint8_t *mp = dict + d_off;
            if (__builtin_expect(ml <= from_dict, 1)) {
                if (__builtin_expect(ml <= 16 && out_pos + 16 <= dst_len && d_off + 16 <= dict_len, 1)) {
                    GOAPE_CAPE_COPY16(dp, mp);
                } else {
                    size_t k = 0;
                    for (; k + 16 <= ml; k += 16) GOAPE_CAPE_COPY16(dp + k, mp + k);
                    for (; k + 8 <= ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = *(const goape_cape_u64_ua *)(mp + k);
                    for (; k < ml; k++) dp[k] = mp[k];
                }
            } else {
                goape_cape_copy_raw(dp, mp, from_dict);
                for (size_t k = from_dict; k < ml; k++) {
                    size_t cp = out_pos + k;
                    dst[cp] = dst[cp - off];
                }
            }
        }
        out_pos += ml;
    }
    if (pBits + (onb >> 3) > pBitsEnd) return -1;
    rep[0] = r0; rep[1] = r1; rep[2] = r2; rep[3] = r3;
    *out_pos_p = out_pos;
    *litP_p = litP;
    return 0;
}

static int goape_cape_decode_frame(
    struct goape_cape_state *st,
    const uint8_t *dict, size_t dict_len,
    uint8_t *dst, size_t dst_len,
    const uint8_t *src, size_t src_len
) {
    if (dst_len == 0) return 0;
    if (src_len < GOAPE_CAPE_FRAME_PAD) return -1;
    const uint8_t *p = src;
    const uint8_t *end = src + src_len - GOAPE_CAPE_FRAME_PAD;
    size_t out_pos = 0;
    uint32_t rep[4] = { 1, 4, 8, 16 };
    int has_prev = 0;

    while (out_pos < dst_len) {
        if (p >= end) return -1;
        uint8_t btype = *p++;
        uint64_t blen = 0;
        if (goape_cape_read_varint(&p, end, &blen) != 0 || blen > dst_len - out_pos) return -1;
        if (btype == 0) {
            if (blen > (uint64_t)(end - p)) return -1;
            goape_cape_copy_raw(dst + out_pos, p, (size_t)blen);
            p += blen;
            out_pos += (size_t)blen;
            continue;
        }
        if (btype == 1) {
            if (p >= end) return -1;
            goape_cape_fill_byte(dst + out_pos, *p++, (size_t)blen);
            out_pos += (size_t)blen;
            continue;
        }
        if ((btype != 2 && btype != 3) || blen > GOAPE_CAPE_MAX_BLK) return -1;

        uint64_t nSeqs = 0, nLits = 0, nOffs = 0, nAl = 0, nExt = 0;
        if (goape_cape_read_varint(&p, end, &nSeqs) != 0 || nSeqs > GOAPE_CAPE_MAX_BLK) return -1;
        if (goape_cape_read_varint(&p, end, &nLits) != 0 || nLits > GOAPE_CAPE_MAX_BLK) return -1;
        if (goape_cape_read_varint(&p, end, &nOffs) != 0 || nOffs > GOAPE_CAPE_MAX_OFF) return -1;
        if (goape_cape_read_varint(&p, end, &nAl)   != 0 || nAl   > GOAPE_CAPE_MAX_OFF) return -1;
        if (goape_cape_read_varint(&p, end, &nExt)  != 0 || nExt  > GOAPE_CAPE_MAX_OFF) return -1;
        if (p >= end) return -1;
        uint8_t flags = *p++;
        uint8_t litMode = flags & 7u;
        int reuseLit = (flags & 8u) != 0;
        int reuseTok = (flags & 16u) != 0;
        int reuseOff = (flags & 32u) != 0;
        int reuseAl  = (flags & 64u) != 0;
        int reuseExt = (flags & 128u) != 0;
        if (!has_prev && (reuseLit || reuseTok || reuseOff || reuseAl || reuseExt)) return -1;

        uint64_t sLit = 0, sTok = 0, sOff = 0, sAl = 0, sExt = 0, sBits = 0;
        if (goape_cape_read_varint(&p, end, &sLit)  != 0 || sLit  > (uint64_t)(end - p)) return -1;
        const uint8_t *pLit = p; p += sLit;
        if (goape_cape_read_varint(&p, end, &sTok)  != 0 || sTok  > (uint64_t)(end - p)) return -1;
        const uint8_t *pTok = p; p += sTok;
        if (goape_cape_read_varint(&p, end, &sOff)  != 0 || sOff  > (uint64_t)(end - p)) return -1;
        const uint8_t *pOff = p; p += sOff;
        if (goape_cape_read_varint(&p, end, &sAl)   != 0 || sAl   > (uint64_t)(end - p)) return -1;
        const uint8_t *pAl = p; p += sAl;
        if (goape_cape_read_varint(&p, end, &sExt)  != 0 || sExt  > (uint64_t)(end - p)) return -1;
        const uint8_t *pExtSrc = p; p += sExt;
        if (goape_cape_read_varint(&p, end, &sBits) != 0 || sBits > (uint64_t)(end - p)) return -1;
        const uint8_t *pBits = p; const uint8_t *pBitsEnd = p + sBits; p += sBits;

        /* Pack all 5 decoded substreams contiguously inside st->scratch to minimize page faults! */
        uint8_t *litBuf = st->scratch;
        uint8_t *tokBuf = litBuf + (size_t)nLits + 32;
        uint8_t *offBuf = tokBuf + (size_t)nSeqs + 32;
        uint8_t *alBuf  = offBuf + (size_t)nOffs + 32;
        uint8_t *extBuf = alBuf  + (size_t)nAl   + 32;

        size_t laneOff[4] = {0}, laneLen[4] = {0}, laneIdx[4] = {0};
        size_t offCtxOff[4] = {0}, offCtxLen[4] = {0};
        size_t nLit0 = 0;
        if (litMode <= 2) {
            const uint8_t *lp = pLit;
            const uint8_t *lEnd = pLit + sLit;
            if (!reuseLit) {
                if (goape_cape_read_huff(&lp, lEnd, 256, GOAPE_CAPE_MAX_BITS,
                                         &st->litT[0].single, &st->litT[0].sym, st->litT[0].lut) != 0) return -1;
            }
            if (goape_cape_dec_huff4(lp, (size_t)(lEnd - lp), st->litT[0].single, st->litT[0].sym,
                                     st->litT[0].lut, 2047u, litBuf, (size_t)nLits) != 0) return -1;
        } else if (litMode <= 5) {
            const uint8_t *lp = pLit;
            const uint8_t *lEnd = pLit + sLit;
            size_t cur = 0;
            for (int l = 0; l < 4; l++) {
                uint64_t cnt = 0;
                if (goape_cape_read_varint(&lp, lEnd, &cnt) != 0 || cnt > (size_t)nLits - cur) return -1;
                laneOff[l] = cur; laneLen[l] = (size_t)cnt; cur += (size_t)cnt;
            }
            if (!reuseLit) {
                for (int l = 0; l < 4; l++) {
                    if (goape_cape_read_huff(&lp, lEnd, 256, GOAPE_CAPE_MAX_BITS,
                                             &st->litT[l].single, &st->litT[l].sym, st->litT[l].lut) != 0) return -1;
                }
            }
            if (lp + 8 > lEnd) return -1;
            size_t sl[4];
            size_t tot = 0;
            for (int l = 0; l < 4; l++) {
                sl[l] = goape_cape_rd16(lp + l * 2);
                tot += sl[l];
            }
            lp += 8;
            if (tot > (size_t)(lEnd - lp)) return -1;
            if (goape_cape_dec_huff4_lanes(lp, sl, st->litT, litBuf, laneOff, laneLen) != 0) return -1;
        } else {
            const uint8_t *lp = pLit;
            const uint8_t *lEnd = pLit + sLit;
            uint64_t nl0 = 0, cb0 = 0;
            if (goape_cape_read_varint(&lp, lEnd, &nl0) != 0 || nl0 > nLits) return -1;
            nLit0 = (size_t)nl0;
            if (!reuseLit) {
                if (goape_cape_read_huff(&lp, lEnd, 256, GOAPE_CAPE_MAX_BITS,
                                         &st->litT[0].single, &st->litT[0].sym, st->litT[0].lut) != 0) return -1;
            }
            if (goape_cape_read_varint(&lp, lEnd, &cb0) != 0 || cb0 > (uint64_t)(lEnd - lp)) return -1;
            if (goape_cape_dec_huff4(lp, (size_t)cb0, st->litT[0].single, st->litT[0].sym,
                                     st->litT[0].lut, 2047u, litBuf, nLit0) != 0) return -1;
            lp += cb0;
            if (!reuseLit) {
                if (goape_cape_read_huff(&lp, lEnd, 256, GOAPE_CAPE_MAX_BITS,
                                         &st->litT[1].single, &st->litT[1].sym, st->litT[1].lut) != 0) return -1;
            }
            if (goape_cape_dec_huff4(lp, (size_t)(lEnd - lp), st->litT[1].single, st->litT[1].sym,
                                     st->litT[1].lut, 2047u, litBuf + nLit0, (size_t)nLits - nLit0) != 0) return -1;
        }

        size_t tokLaneOff[4] = {0, 0, 0, 0}, tokLaneLen[4] = {0, 0, 0, 0};
        if (btype == 2) {
            const uint8_t *tp = pTok, *tEnd = pTok + sTok;
            if (!reuseTok) {
                if (goape_cape_read_huff(&tp, tEnd, 256, GOAPE_CAPE_MAX_BITS,
                                         &st->tokT[0].single, &st->tokT[0].sym, st->tokT[0].lut) != 0) return -1;
            }
            if (goape_cape_dec_huff4(tp, (size_t)(tEnd - tp), st->tokT[0].single, st->tokT[0].sym,
                                     st->tokT[0].lut, 2047u, tokBuf, (size_t)nSeqs) != 0) return -1;
        } else {
            const uint8_t *tp = pTok, *tEnd = pTok + sTok;
            size_t tCur = 0;
            for (int l = 0; l < 4; l++) {
                uint64_t cnt = 0;
                if (goape_cape_read_varint(&tp, tEnd, &cnt) != 0 || cnt > (size_t)nSeqs - tCur) return -1;
                tokLaneOff[l] = tCur; tokLaneLen[l] = (size_t)cnt; tCur += (size_t)cnt;
            }
            if (tCur != (size_t)nSeqs) return -1;
            if (!reuseTok) {
                for (int l = 0; l < 4; l++) {
                    if (goape_cape_read_huff(&tp, tEnd, 256, GOAPE_CAPE_MAX_BITS,
                                             &st->tokT[l].single, &st->tokT[l].sym, st->tokT[l].lut) != 0) return -1;
                }
            }
            if (tp + 8 > tEnd) return -1;
            size_t tl[4];
            size_t tot = 0;
            for (int l = 0; l < 4; l++) {
                tl[l] = goape_cape_rd16(tp + l * 2);
                tot += tl[l];
            }
            tp += 8;
            if (tot > (size_t)(tEnd - tp)) return -1;
            if (goape_cape_dec_huff4_lanes(tp, tl, st->tokT, tokBuf, tokLaneOff, tokLaneLen) != 0) return -1;
        }
        {
            const uint8_t *op = pOff, *oEnd = pOff + sOff;
            size_t oCur = 0;
            for (int c = 0; c < 4; c++) {
                uint64_t cnt = 0;
                if (goape_cape_read_varint(&op, oEnd, &cnt) != 0 || cnt > (size_t)nOffs - oCur) return -1;
                offCtxOff[c] = oCur; offCtxLen[c] = (size_t)cnt; oCur += (size_t)cnt;
            }
            if (oCur != (size_t)nOffs) return -1;
            if (!reuseOff) {
                for (int c = 0; c < 4; c++) {
                    if (goape_cape_read_huff(&op, oEnd, 64, GOAPE_CAPE_MAX_BITS,
                                             &st->offT[c].single, &st->offT[c].sym, st->offT[c].lut) != 0) return -1;
                }
            }
            if (op + 8 > oEnd) return -1;
            size_t ol[4];
            size_t tot = 0;
            for (int c = 0; c < 4; c++) {
                ol[c] = goape_cape_rd16(op + c * 2);
                tot += ol[c];
            }
            op += 8;
            if (tot > (size_t)(oEnd - op)) return -1;
            if (goape_cape_dec_huff4_lanes(op, ol, st->offT, offBuf, offCtxOff, offCtxLen) != 0) return -1;
        }
        {
            const uint8_t *ap = pAl, *aEnd = pAl + sAl;
            if (!reuseAl) {
                if (goape_cape_read_huff(&ap, aEnd, 16, GOAPE_CAPE_AL_BITS,
                                         &st->alT.single, &st->alT.sym, st->alT.lut) != 0) return -1;
            }
            if (goape_cape_dec_huff4(ap, (size_t)(aEnd - ap), st->alT.single, st->alT.sym,
                                     st->alT.lut, 255u, alBuf, (size_t)nAl) != 0) return -1;
        }
        {
            const uint8_t *ep = pExtSrc, *eEnd = pExtSrc + sExt;
            if (!reuseExt) {
                if (goape_cape_read_huff(&ep, eEnd, 256, GOAPE_CAPE_MAX_BITS,
                                         &st->extT.single, &st->extT.sym, st->extT.lut) != 0) return -1;
            }
            if (goape_cape_dec_huff4(ep, (size_t)(eEnd - ep), st->extT.single, st->extT.sym,
                                     st->extT.lut, 2047u, extBuf, (size_t)nExt) != 0) return -1;
        }
        const uint8_t *pExt = extBuf;
        const uint8_t *pExtEnd = extBuf + nExt;

        has_prev = 1;

        size_t blockEnd = out_pos + (size_t)blen;
        size_t litP = 0, lit0P = 0, alP = 0;
        uint64_t ob = goape_cape_rd64(pBits);
        unsigned onb = 0;
        uint32_t r0 = rep[0], r1 = rep[1], r2 = rep[2], r3 = rep[3];
        const uint8_t *tokLanePs[4] = {
            tokBuf + tokLaneOff[0], tokBuf + tokLaneOff[1],
            tokBuf + tokLaneOff[2], tokBuf + tokLaneOff[3]
        };
        const uint8_t *tokLaneEs[4] = {
            tokLanePs[0] + tokLaneLen[0], tokLanePs[1] + tokLaneLen[1],
            tokLanePs[2] + tokLaneLen[2], tokLanePs[3] + tokLaneLen[3]
        };
        const uint8_t *offPs[4] = {
            offBuf + offCtxOff[0], offBuf + offCtxOff[1],
            offBuf + offCtxOff[2], offBuf + offCtxOff[3]
        };
        const uint8_t *offEs[4] = {
            offPs[0] + offCtxLen[0], offPs[1] + offCtxLen[1],
            offPs[2] + offCtxLen[2], offPs[3] + offCtxLen[3]
        };
        const uint8_t *litRaw = litBuf + nLit0;
        size_t nLitRaw = (size_t)nLits - nLit0;
        const uint8_t *lanePs[4] = {
            litBuf + laneOff[0], litBuf + laneOff[1],
            litBuf + laneOff[2], litBuf + laneOff[3]
        };
        const uint8_t *laneEs[4] = {
            lanePs[0] + laneLen[0], lanePs[1] + laneLen[1],
            lanePs[2] + laneLen[2], lanePs[3] + laneLen[3]
        };

        /* Branchless offset + SIMD match copy tail */
#define GOAPE_CAPE_MATCH_TAIL() do { \
            unsigned ml3 = (tok >> 2) & 7u; \
            unsigned mode = tok & 3u; \
            size_t ml = ml3 + 1u + (mode != 0); \
            if (__builtin_expect(ml3 == 7, 0)) { \
                uint64_t ex = 0; \
                if (goape_cape_read_varint(&pExt, pExtEnd, &ex) != 0) return -1; \
                ml += (size_t)ex; \
            } \
            uint32_t off; \
            if (mode == 3) { \
                unsigned oc = (ml > 5u) ? 3u : (unsigned)(ml - 2u); \
                const uint8_t *op_cur = offPs[oc]; \
                if (__builtin_expect(op_cur >= offEs[oc], 0)) return -1; \
                uint8_t slot = *op_cur++; \
                offPs[oc] = op_cur; \
                if (__builtin_expect(slot == 63, 0)) { \
                    off = r3; \
                    r3 = r2; r2 = r1; r1 = r0; r0 = off; \
                } else { \
                    uint32_t is_big = (slot >= 16); \
                    uint32_t al = is_big ? (uint32_t)alBuf[alP] : 0u; \
                    alP += is_big; \
                    if (__builtin_expect(alP > (size_t)nAl, 0)) return -1; \
                    unsigned eb = goape_cape_slot_eb[slot]; \
                    uint32_t mid = (uint32_t)(ob & (((uint64_t)1u << eb) - 1u)); \
                    ob >>= eb; onb += eb; \
                    pBits += onb >> 3; onb &= 7u; \
                    if (__builtin_expect(pBits > pBitsEnd, 0)) return -1; \
                    ob = goape_cape_rd64(pBits) >> onb; \
                    off = goape_cape_slot_base[slot] + (mid << 4) + al; \
                    r3 = r2; r2 = r1; r1 = r0; r0 = off; \
                } \
            } else { \
                uint32_t old0 = r0, old1 = r1, old2 = r2; \
                off = (mode == 0) ? old0 : ((mode == 1) ? old1 : old2); \
                r0 = off; \
                r1 = (mode == 0) ? old1 : old0; \
                r2 = (mode == 2) ? old1 : old2; \
            } \
            if (__builtin_expect(off == 0 || (uint64_t)off > (uint64_t)out_pos + (uint64_t)dict_len || ml > blockEnd - out_pos, 0)) return -1; \
            if (__builtin_expect(off <= out_pos, 1)) { \
                uint8_t *dp = dst + out_pos; \
                const uint8_t *mp = dp - off; \
                if (__builtin_expect(off >= 16, 1)) { \
                    if (__builtin_expect(ml <= 16 && out_pos + 16 <= dst_len, 1)) { \
                        GOAPE_CAPE_COPY16(dp, mp); \
                    } else if (__builtin_expect(out_pos + ml + 16 <= dst_len, 1)) { \
                        size_t k = 0; \
                        do { GOAPE_CAPE_COPY16(dp + k, mp + k); k += 16; } while (k < ml); \
                    } else { \
                        size_t k = 0; \
                        for (; k + 16 <= ml; k += 16) GOAPE_CAPE_COPY16(dp + k, mp + k); \
                        for (; k + 8 <= ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = *(const goape_cape_u64_ua *)(mp + k); \
                        for (; k < ml; k++) dp[k] = mp[k]; \
                    } \
                } else if (off >= 8 && out_pos + ml + 8 <= dst_len) { \
                    for (size_t k = 0; k < ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = *(const goape_cape_u64_ua *)(mp + k); \
                } else if (off == 4 && out_pos + ml + 8 <= dst_len) { \
                    uint32_t w = *(const goape_cape_u32_ua *)mp; \
                    uint64_t ww = (uint64_t)w | ((uint64_t)w << 32); \
                    for (size_t k = 0; k < ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = ww; \
                } else if (off == 1) { \
                    goape_cape_fill_byte(dp, mp[0], ml); \
                } else { \
                    for (size_t k = 0; k < ml; k++) dp[k] = mp[k]; \
                } \
            } else { \
                size_t from_dict = (size_t)off - out_pos; \
                size_t d_off = dict_len - from_dict; \
                uint8_t *dp = dst + out_pos; \
                const uint8_t *mp = dict + d_off; \
                if (__builtin_expect(ml <= from_dict, 1)) { \
                    if (__builtin_expect(ml <= 16 && out_pos + 16 <= dst_len && d_off + 16 <= dict_len, 1)) { \
                        GOAPE_CAPE_COPY16(dp, mp); \
                    } else { \
                        size_t k = 0; \
                        for (; k + 16 <= ml; k += 16) GOAPE_CAPE_COPY16(dp + k, mp + k); \
                        for (; k + 8 <= ml; k += 8) *(goape_cape_u64_ua *)(dp + k) = *(const goape_cape_u64_ua *)(mp + k); \
                        for (; k < ml; k++) dp[k] = mp[k]; \
                    } \
                } else { \
                    goape_cape_copy_raw(dp, mp, from_dict); \
                    for (size_t k = from_dict; k < ml; k++) { \
                        size_t cp = out_pos + k; \
                        dst[cp] = dst[cp - off]; \
                    } \
                } \
            } \
            out_pos += ml; \
        } while (0)

        if (litMode == 0 && btype == 2) {
            if (goape_cape_lz_lit0_tok2(dst, dst_len, &out_pos, blockEnd,
                                        dict, dict_len, (size_t)nSeqs,
                                        tokBuf, litBuf, (size_t)nLits, &litP,
                                        offPs, offEs, alBuf, (size_t)nAl,
                                        pExt, pExtEnd, pBits, pBitsEnd, rep) != 0) {
                return -1;
            }
            r0 = rep[0]; r1 = rep[1]; r2 = rep[2]; r3 = rep[3];
        } else if (litMode == 3 && btype == 3) {
            if (goape_cape_lz_lit3_tok3(dst, dst_len, &out_pos, blockEnd,
                                        dict, dict_len, (size_t)nSeqs,
                                        tokLanePs, tokLaneEs, lanePs, laneEs, offPs, offEs,
                                        alBuf, (size_t)nAl, pExt, pExtEnd, pBits, pBitsEnd, rep) != 0) {
                return -1;
            }
            r0 = rep[0]; r1 = rep[1]; r2 = rep[2]; r3 = rep[3];
        } else {
            for (size_t si = 0; si < (size_t)nSeqs; si++) {
                uint8_t tok;
                if (btype == 3) {
                    unsigned tl = (unsigned)(out_pos & 3u);
                    if (__builtin_expect(tokLanePs[tl] >= tokLaneEs[tl], 0)) return -1;
                    tok = *tokLanePs[tl]++;
                } else {
                    tok = tokBuf[si];
                }
                size_t ll = tok >> 5;
                if (__builtin_expect(ll == 7, 0)) {
                    uint64_t ex = 0;
                    if (goape_cape_read_varint(&pExt, pExtEnd, &ex) != 0) return -1;
                    ll = 7u + (size_t)ex;
                }
                if (__builtin_expect(ll > blockEnd - out_pos, 0)) return -1;
                if (__builtin_expect(litMode == 3, 1)) {
                    if (__builtin_expect(ll <= 4 && out_pos + 4 <= dst_len, 1)) {
                        unsigned l0 = (unsigned)(out_pos & 3u);
                        unsigned l1 = (l0 + 1u) & 3u;
                        unsigned l2 = (l0 + 2u) & 3u;
                        unsigned l3 = (l0 + 3u) & 3u;
                        dst[out_pos + 0] = *lanePs[l0]; lanePs[l0] += (ll > 0);
                        dst[out_pos + 1] = *lanePs[l1]; lanePs[l1] += (ll > 1);
                        dst[out_pos + 2] = *lanePs[l2]; lanePs[l2] += (ll > 2);
                        dst[out_pos + 3] = *lanePs[l3]; lanePs[l3] += (ll > 3);
                        if (__builtin_expect((lanePs[0] > laneEs[0]) | (lanePs[1] > laneEs[1]) |
                                             (lanePs[2] > laneEs[2]) | (lanePs[3] > laneEs[3]), 0)) return -1;
                        out_pos += ll;
                    } else {
                        for (size_t k = 0; k < ll; k++) {
                            unsigned l = (unsigned)(out_pos & 3u);
                            if (__builtin_expect(lanePs[l] >= laneEs[l], 0)) return -1;
                            dst[out_pos++] = *lanePs[l]++;
                        }
                    }
                } else if (litMode == 4 || litMode == 5) {
                    if (__builtin_expect(ll <= 4 && out_pos >= r0 && r0 >= 4 && out_pos + 4 <= dst_len, 1)) {
                        unsigned l0 = (unsigned)(out_pos & 3u);
                        unsigned l1 = (l0 + 1u) & 3u;
                        unsigned l2 = (l0 + 2u) & 3u;
                        unsigned l3 = (l0 + 3u) & 3u;
                        const uint8_t *rp = dst + out_pos - r0;
                        uint8_t v0 = *lanePs[l0], v1 = *lanePs[l1], v2 = *lanePs[l2], v3 = *lanePs[l3];
                        lanePs[l0] += (ll > 0); lanePs[l1] += (ll > 1);
                        lanePs[l2] += (ll > 2); lanePs[l3] += (ll > 3);
                        if (__builtin_expect((lanePs[0] > laneEs[0]) | (lanePs[1] > laneEs[1]) |
                                             (lanePs[2] > laneEs[2]) | (lanePs[3] > laneEs[3]), 0)) return -1;
                        if (litMode == 4) {
                            dst[out_pos + 0] = (uint8_t)(v0 + rp[0]);
                            dst[out_pos + 1] = (uint8_t)(v1 + rp[1]);
                            dst[out_pos + 2] = (uint8_t)(v2 + rp[2]);
                            dst[out_pos + 3] = (uint8_t)(v3 + rp[3]);
                        } else {
                            dst[out_pos + 0] = (uint8_t)(v0 ^ rp[0]);
                            dst[out_pos + 1] = (uint8_t)(v1 ^ rp[1]);
                            dst[out_pos + 2] = (uint8_t)(v2 ^ rp[2]);
                            dst[out_pos + 3] = (uint8_t)(v3 ^ rp[3]);
                        }
                        out_pos += ll;
                    } else if (ll > 0) {
                        for (size_t k = 0; k < ll; k++) {
                            unsigned l = (unsigned)(out_pos & 3u);
                            if (__builtin_expect(lanePs[l] >= laneEs[l], 0)) return -1;
                            uint8_t v = *lanePs[l]++;
                            uint8_t ref = (out_pos >= r0) ? dst[out_pos - r0] : ((out_pos + dict_len >= r0) ? dict[dict_len + out_pos - r0] : 0);
                            dst[out_pos++] = (litMode == 4) ? (uint8_t)(v + ref) : (uint8_t)(v ^ ref);
                        }
                    }
                } else if (litMode >= 6) {
                    if (ll > 0) {
                        if (__builtin_expect(lit0P >= nLit0 || ll - 1 > nLitRaw - litP, 0)) return -1;
                        uint8_t ref = __builtin_expect(out_pos >= r0, 1) ? dst[out_pos - r0] : ((out_pos + dict_len >= r0) ? dict[dict_len + out_pos - r0] : 0);
                        uint8_t v0 = litBuf[lit0P++];
                        dst[out_pos++] = (litMode == 6) ? (uint8_t)(v0 + ref) : (uint8_t)(v0 ^ ref);
                        size_t rest = ll - 1;
                        const uint8_t *lp = litRaw + litP;
                        if (__builtin_expect(rest <= 16 && out_pos + 16 <= dst_len, 1)) {
                            GOAPE_CAPE_COPY16(dst + out_pos, lp);
                        } else {
                            goape_cape_copy_raw(dst + out_pos, lp, rest);
                        }
                        litP += rest;
                        out_pos += rest;
                    }
                } else if (litMode == 0) {
                    if (__builtin_expect(ll > (size_t)nLits - litP, 0)) return -1;
                    const uint8_t *lp = litBuf + litP;
                    if (__builtin_expect(ll <= 16 && out_pos + 16 <= dst_len, 1)) {
                        GOAPE_CAPE_COPY16(dst + out_pos, lp);
                    } else {
                        goape_cape_copy_raw(dst + out_pos, lp, ll);
                    }
                    litP += ll;
                    out_pos += ll;
                } else if (ll > 0) {
                    if (goape_cape_emit_lits(litBuf, dict, dict_len, dst, dst_len, &out_pos, litMode, r0,
                                             (size_t)nLits, nLit0, &litP, &lit0P, laneOff, laneLen, laneIdx, ll) != 0) return -1;
                }
                GOAPE_CAPE_MATCH_TAIL();
            }
        }
#undef GOAPE_CAPE_MATCH_TAIL
#undef GOAPE_CAPE_COPY16
        rep[0] = r0; rep[1] = r1; rep[2] = r2; rep[3] = r3;
        if (litMode >= 3 && litMode <= 5) {
            for (int l = 0; l < 4; l++) laneIdx[l] = (size_t)(lanePs[l] - (litBuf + laneOff[l]));
        }

        size_t remL = blockEnd - out_pos;
        if (remL > 0) {
            if (goape_cape_emit_lits(litBuf, dict, dict_len, dst, dst_len, &out_pos, litMode, rep[0],
                                     (size_t)nLits, nLit0, &litP, &lit0P, laneOff, laneLen, laneIdx, remL) != 0) return -1;
        }
    }
    return 0;
}

/* --- CAPE v4 GRLC (Go Symbol Relocation) prefix decoder --- */
static inline int goape_grlc_probe(const uint8_t *src, size_t src_len, size_t *out_scratch_need) {
    if (src_len < 24u || goape_rd32_le(src) != 0x434C5247u) return 0;
    uint32_t flags = goape_rd32_le(src + 4);
    uint32_t n_ent = goape_rd32_le(src + 16);
    uint32_t plen  = goape_rd32_le(src + 20);
    if (flags > 1u || n_ent == 0 || n_ent > 500000u || (uint64_t)24u + plen > (uint64_t)src_len) return -1;
    if (plen < 20u || goape_rd32_le(src + 24) != 0x45504143u) return -1;
    uint32_t nf = goape_rd32_le(src + 28);
    if (nf != 1u) return -1;
    uint32_t rl = goape_rd32_le(src + 36);
    if (rl > (16u << 20)) return -1;
    size_t ht_sz = 256u;
    while (ht_sz < (size_t)n_ent * 2u) ht_sz <<= 1;
    /* scratch layout: [rawStream (rl rounded to 8)] [bases (n_ent*4)] [ht_keys (ht_sz*4)] [ht_vals (ht_sz*4)] */
    size_t rl_al = ((size_t)rl + 7u) & ~(size_t)7u;
    if (out_scratch_need) *out_scratch_need = rl_al + (size_t)n_ent * 4u + ht_sz * 8u;
    return 1;
}

static inline int goape_grlc_apply(
    struct goape_cape_state *st,
    const uint8_t **src_p, size_t *src_len_p,
    uint8_t *dict, size_t dict_len,
    uint8_t *scratch, size_t scratch_cap
) {
    const uint8_t *src = *src_p;
    size_t src_len = *src_len_p;
    size_t need = 0;
    int pr = goape_grlc_probe(src, src_len, &need);
    if (pr <= 0) return pr;
    if (!scratch || scratch_cap < need || !dict) return -1;

    uint32_t flags      = goape_rd32_le(src + 4);
    uint32_t scan_start = goape_rd32_le(src + 8);
    uint32_t scan_end   = goape_rd32_le(src + 12);
    uint32_t n_ent      = goape_rd32_le(src + 16);
    uint32_t plen       = goape_rd32_le(src + 20);
    uint32_t cl         = goape_rd32_le(src + 32);
    uint32_t rl         = goape_rd32_le(src + 36);
    if ((uint64_t)20u + cl != (uint64_t)plen) return -1;

    size_t rl_al = ((size_t)rl + 7u) & ~(size_t)7u;
    uint8_t *raw = scratch;
    if (rl > 0 && goape_cape_decode_frame(st, 0, 0, raw, rl, src + 24 + 20, cl) != 0) return -1;

    size_t ht_sz = 256u;
    while (ht_sz < (size_t)n_ent * 2u) ht_sz <<= 1;
    uint32_t ht_mask = (uint32_t)(ht_sz - 1u);
    uint32_t *bases   = (uint32_t *)(void *)(scratch + rl_al);
    uint32_t *ht_keys = bases + n_ent;
    uint32_t *ht_vals = ht_keys + ht_sz;
    __builtin_memset(ht_keys, 0xFF, ht_sz * 4u);

    size_t pos = 0;
    uint32_t prev_base = 0;
    for (uint32_t i = 0; i < n_ent; i++) {
        uint64_t d = 0;
        unsigned sh = 0;
        while (pos < rl) {
            uint8_t x = raw[pos++];
            if (sh < 64) d |= (uint64_t)(x & 0x7Fu) << sh;
            if (x < 0x80u) break;
            sh += 7;
        }
        prev_base += (uint32_t)d;
        bases[i] = prev_base;
    }
    int32_t prev_shift = 0;
    for (uint32_t i = 0; i < n_ent; i++) {
        uint64_t zz = 0;
        unsigned sh = 0;
        while (pos < rl) {
            uint8_t x = raw[pos++];
            if (sh < 64) zz |= (uint64_t)(x & 0x7Fu) << sh;
            if (x < 0x80u) break;
            sh += 7;
        }
        uint32_t ux = (uint32_t)zz;
        int32_t ds = (int32_t)((ux >> 1) ^ (0u - (ux & 1u)));
        prev_shift += ds;
        uint32_t k = bases[i];
        uint32_t v = k + (uint32_t)prev_shift;
        if (k != 0xFFFFFFFFu) {
            uint32_t h = (k * 2654435761u) & ht_mask;
            while (ht_keys[h] != 0xFFFFFFFFu && ht_keys[h] != k) h = (h + 1u) & ht_mask;
            ht_keys[h] = k;
            ht_vals[h] = v;
        }
    }

    if (scan_end > dict_len) scan_end = (uint32_t)dict_len;
    if (scan_start < scan_end) {
        if (flags == 0u) {
            size_t i = (size_t)(scan_start & ~3u);
            size_t end = (size_t)(scan_end & ~3u);
            for (; i + 4u <= end; i += 4u) {
                uint32_t ins = goape_rd32_le(dict + i);
                if ((ins & 0xFC000000u) == 0x94000000u) {
                    uint32_t k = ins & 0x03FFFFFFu;
                    uint32_t h = (k * 2654435761u) & ht_mask;
                    while (ht_keys[h] != 0xFFFFFFFFu) {
                        if (ht_keys[h] == k) {
                            uint32_t out_ins = (ins & 0xFC000000u) | (ht_vals[h] & 0x03FFFFFFu);
                            __builtin_memcpy(dict + i, &out_ins, 4);
                            break;
                        }
                        h = (h + 1u) & ht_mask;
                    }
                }
            }
        } else {
            size_t i = (size_t)scan_start;
            size_t end = (size_t)scan_end;
            for (; i + 5u <= end; i++) {
                if ((dict[i] & 0xFEu) == 0xE8u) {
                    uint32_t k = goape_rd32_le(dict + i + 1);
                    if (k != 0xFFFFFFFFu) {
                        uint32_t h = (k * 2654435761u) & ht_mask;
                        while (ht_keys[h] != 0xFFFFFFFFu) {
                            if (ht_keys[h] == k) {
                                uint32_t v = ht_vals[h];
                                __builtin_memcpy(dict + i + 1, &v, 4);
                                i += 4u;
                                break;
                            }
                            h = (h + 1u) & ht_mask;
                        }
                    }
                }
            }
        }
    }

    *src_p = src + 24u + plen;
    *src_len_p = src_len - (24u + plen);
    return 1;
}

#endif /* GOAPE_CAPEDEC_H */
