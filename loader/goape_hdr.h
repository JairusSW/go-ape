// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

/*
 * Shared header parser and freestanding memory routines for go-ape native fast-loaders.
 *
 * Scans the first 4 KiB of a go-ape APE executable for the compact fixed-width metadata line:
 *   #z:<2char> <off:8x><len:8x><raw:8x><comp:1d><doff:8x><dlen:8x><draw:8x><df:1d><hash16:16s>
 *
 * Target codes:
 *   da = darwin/arm64, dx = darwin/amd64
 *   la = linux/arm64,  lx = linux/amd64
 *   fa = freebsd/arm64, fx = freebsd/amd64
 *
 * Compression codes (comp):
 *   0 = uncompressed raw executable
 *   1 = gzip compressed
 *   2 = zstd compressed (optionally delta-compressed against a raw or zstd base dictionary)
 *
 * Dictionary flags (df, valid when dlen > 0):
 *   0 = raw file slice at [doff, doff+dlen) (e.g. native Windows PE sections at offset 0)
 *   1 = zstd-compressed base payload at [doff, doff+dlen) decompressing to draw bytes
 */

#ifndef GOAPE_HDR_H
#define GOAPE_HDR_H

#include <stddef.h>
#include <stdint.h>
#ifndef GOAPE_NO_SIMD
#if (defined(__aarch64__) || defined(__arm64__)) && defined(__ARM_NEON)
#include <arm_neon.h>
#define GOAPE_SIMD_NEON 1
#elif (defined(__x86_64__) || defined(_M_X64)) && defined(__SSE2__)
#include <emmintrin.h>
#define GOAPE_SIMD_SSE2 1
#endif
#endif

#define GOAPE_COMP_NONE 0
#define GOAPE_COMP_GZIP 1
#define GOAPE_COMP_ZSTD 2
#define GOAPE_COMP_LZMA 3
#define GOAPE_COMP_CAPE 4

#define GOAPE_GLZM_MAGIC    0x4D5A4C47u
#define GOAPE_GLZM_HDR_SIZE 8
#define GOAPE_GLZM_ENT_SIZE 12

#define GOAPE_CAPE_MAGIC          0x45504143u
#define GOAPE_CAPE_HDR_SIZE       8
#define GOAPE_CAPE_ENT_SIZE       12
#define GOAPE_CAPE_WAVE_DICT_FLAG 0x80000000u

#define GOAPE_GRLC_MAGIC          0x434C5247u
#define GOAPE_GRLC_HDR_SIZE       24u

#define GOAPE_DICT_RAW          0
#define GOAPE_DICT_ZSTD         1
#define GOAPE_FILTER_BCJ        2
#define GOAPE_FILTER_BCJ_ARM64  2
#define GOAPE_FILTER_BCJ_X86    2
#define GOAPE_FILTER_EXDIFF     4
#define GOAPE_FILTER_GOPCLN     8

#define GOAPE_GXDF_MAGIC        0x46445847u
#define GOAPE_GXDF_HDR_SIZE     24

struct goape_entry {
    uint64_t off;
    uint64_t len;
    uint64_t raw;
    int      comp;
    uint64_t doff;
    uint64_t dlen;
    uint64_t draw;
    int      dflags;
    char     hash[17];
};

static inline int goape_is_hex_char(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static inline int goape_parse_hex_fixed(const char *p, size_t digits, uint64_t *out) {
    uint64_t v = 0;
    for (size_t i = 0; i < digits; i++) {
        char c = p[i];
        uint64_t d;
        if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint64_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint64_t)(c - 'A' + 10);
        else return -1;
        v = (v << 4) | d;
    }
    *out = v;
    return 0;
}

static inline int goape_streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static inline size_t goape_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static inline int goape_memeq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

static inline int goape_auto_assimilate(const char *hdr, size_t n) {
    const char marker[] = "\n#a:1\n";
    for (size_t i = 0; i + sizeof(marker) - 1 <= n; i++) {
        if (goape_memeq(hdr + i, marker, sizeof(marker) - 1)) return 1;
    }
    return 0;
}

static inline int goape_wine_escape(const char *hdr, size_t n) {
    const char marker[] = "\n#w:1\n";
    for (size_t i = 0; i + sizeof(marker) - 1 <= n; i++) {
        if (goape_memeq(hdr + i, marker, sizeof(marker) - 1)) return 1;
    }
    return 0;
}

/*
 * Parse a #z:<os>/<arch> metadata line for exact prefix key (e.g. "#z:linux/amd64 ").
 * Returns 0 on success, -1 if not found or malformed.
 */
static inline int goape_parse_entry_key(const char *hdr, size_t n, const char *key, struct goape_entry *e) {
    size_t klen = goape_strlen(key);
    const char *end = hdr + n;
    const char *p = 0;
    for (const char *cur = hdr; cur + klen <= end; cur++) {
        if ((cur == hdr || cur[-1] == '\n') && goape_memeq(cur, key, klen)) {
            p = cur + klen;
            break;
        }
    }
    if (!p) return -1;

    /* Compact 66-byte packed payload:
     * [0..8)=off, [8..16)=len, [16..24)=raw, [24]=comp,
     * [25..33)=doff, [33..41)=dlen, [41..49)=draw, [49]=df, [50..66)=hash16 */
    if (p + 66 > end) return -1;

    if (goape_parse_hex_fixed(p + 0,  8, &e->off)  != 0) return -1;
    if (goape_parse_hex_fixed(p + 8,  8, &e->len)  != 0) return -1;
    if (goape_parse_hex_fixed(p + 16, 8, &e->raw)  != 0) return -1;
    if (p[24] < '0' || p[24] > '9') return -1;
    e->comp = p[24] - '0';
    if (goape_parse_hex_fixed(p + 25, 8, &e->doff) != 0) return -1;
    if (goape_parse_hex_fixed(p + 33, 8, &e->dlen) != 0) return -1;
    if (goape_parse_hex_fixed(p + 41, 8, &e->draw) != 0) return -1;
    uint64_t df_val = 0;
    if (goape_parse_hex_fixed(p + 49, 1, &df_val) != 0) return -1;
    e->dflags = (int)df_val;
    for (int i = 0; i < 16; i++) {
        if (!goape_is_hex_char(p[50 + i])) return -1;
        e->hash[i] = p[50 + i];
    }
    e->hash[16] = '\0';
    return 0;
}

/*
 * Find the #z: entry whose payload starts at target_off.
 * Enables arbitrary multi-level dict chains (e.g. windows/amd64 -> darwin/arm64 -> linux/arm64,
 * or windows/amd64 -> linux/amd64 -> darwin/amd64) with zero extra header bytes.
 * Returns 1 if found, 0 otherwise.
 */
static inline int goape_find_entry_by_off(
    const char *hdr, size_t n, uint64_t target_off, struct goape_entry *out
) {
    const char *end = hdr + n;
    for (const char *cur = hdr; cur + 72 <= end; cur++) {
        if ((cur == hdr || cur[-1] == '\n') && cur[0] == '#' && cur[1] == 'z' && cur[2] == ':' && cur[5] == ' ') {
            const char *p = cur + 6;
            uint64_t off = 0;
            if (goape_parse_hex_fixed(p + 0, 8, &off) != 0 || off != target_off) continue;
            if (goape_parse_hex_fixed(p + 8,  8, &out->len)  != 0) continue;
            if (goape_parse_hex_fixed(p + 16, 8, &out->raw)  != 0) continue;
            if (p[24] < '0' || p[24] > '9') continue;
            out->off  = off;
            out->comp = p[24] - '0';
            if (goape_parse_hex_fixed(p + 25, 8, &out->doff) != 0) continue;
            if (goape_parse_hex_fixed(p + 33, 8, &out->dlen) != 0) continue;
            if (goape_parse_hex_fixed(p + 41, 8, &out->draw) != 0) continue;
            uint64_t df_val = 0;
            if (goape_parse_hex_fixed(p + 49, 1, &df_val) != 0) continue;
            out->dflags = (int)df_val;
            int ok = 1;
            for (int i = 0; i < 16; i++) {
                if (!goape_is_hex_char(p[50 + i])) { ok = 0; break; }
                out->hash[i] = p[50 + i];
            }
            if (!ok) continue;
            out->hash[16] = '\0';
            return 1;
        }
    }
    return 0;
}

static inline void goape_bcj_arm64_decode_at(uint8_t *buf, size_t len, size_t base_off) {
    size_t n = len & ~(size_t)3;
    size_t i = 0;
#ifdef GOAPE_SIMD_NEON
    static const uint32_t k_step_bl[4]   = { 0u, 1u, 2u, 3u };
    static const uint32_t k_step_byte[4] = { 0u, 4u, 8u, 12u };
    uint32x4_t m_bl      = vdupq_n_u32(0xFC000000u);
    uint32x4_t v_bl      = vdupq_n_u32(0x94000000u);
    uint32x4_t m_adrp    = vdupq_n_u32(0x9F000000u);
    uint32x4_t v_adrp    = vdupq_n_u32(0x90000000u);
    uint32x4_t m_adrp_k  = vdupq_n_u32(0x9F00001Fu);
    uint32x4_t m_3       = vdupq_n_u32(3u);
    uint32x4_t m_p_hi    = vdupq_n_u32(0x1FFFFCu);
    uint32x4_t m_immlo   = vdupq_n_u32(0x60000000u);
    uint32x4_t m_immhi   = vdupq_n_u32(0x00FFFFE0u);
    uint32x4_t step_bl   = vld1q_u32(k_step_bl);
    uint32x4_t step_byte = vld1q_u32(k_step_byte);
    for (; i + 16 <= n; i += 16) {
        uint32x4_t w = vld1q_u32((const uint32_t *)(buf + i));
        uint32x4_t is_bl   = vceqq_u32(vandq_u32(w, m_bl), v_bl);
        uint32x4_t is_adrp = vceqq_u32(vandq_u32(w, m_adrp), v_adrp);
        uint32x4_t pos_bl  = vaddq_u32(vdupq_n_u32((uint32_t)((base_off + i) >> 2)), step_bl);
        uint32x4_t bl_out  = vbslq_u32(m_bl, w, vsubq_u32(w, pos_bl));
        uint32x4_t p_lo    = vandq_u32(vshrq_n_u32(w, 29), m_3);
        uint32x4_t p_hi    = vandq_u32(vshrq_n_u32(w, 3), m_p_hi);
        uint32x4_t pos_pg  = vshrq_n_u32(vaddq_u32(vdupq_n_u32((uint32_t)(base_off + i)), step_byte), 12);
        uint32x4_t imm_a   = vsubq_u32(vorrq_u32(p_hi, p_lo), pos_pg);
        uint32x4_t a_out   = vorrq_u32(vandq_u32(w, m_adrp_k),
                                       vorrq_u32(vandq_u32(vshlq_n_u32(imm_a, 29), m_immlo),
                                                 vandq_u32(vshlq_n_u32(imm_a, 3), m_immhi)));
        uint32x4_t res = vbslq_u32(is_bl, bl_out, vbslq_u32(is_adrp, a_out, w));
        vst1q_u32((uint32_t *)(buf + i), res);
    }
#endif
    for (; i < n; i += 4) {
        size_t pos = base_off + i;
        uint32_t ins;
        __builtin_memcpy(&ins, buf + i, 4);
        if ((ins & 0xFC000000u) == 0x94000000u) {
            uint32_t abs = ins & 0x03FFFFFFu;
            uint32_t imm = (abs - (uint32_t)(pos >> 2)) & 0x03FFFFFFu;
            uint32_t out = (ins & 0xFC000000u) | imm;
            __builtin_memcpy(buf + i, &out, 4);
        } else if ((ins & 0x9F000000u) == 0x90000000u) {
            uint32_t immlo = (ins >> 29) & 3u;
            uint32_t immhi = (ins >> 5) & 0x7FFFFu;
            uint32_t p = (immhi << 2) | immlo;
            uint32_t imm = (p - (uint32_t)(pos >> 12)) & 0x1FFFFFu;
            uint32_t out = (ins & 0x9F00001Fu) | ((imm & 3u) << 29) | (((imm >> 2) & 0x7FFFFu) << 5);
            __builtin_memcpy(buf + i, &out, 4);
        }
    }
}

static inline int goape_x86_test_msbyte(uint8_t b) {
    return b == 0x00 || b == 0xFF;
}

static inline void goape_bcj_x86_rip_decode_at(uint8_t *buf, size_t len, size_t base_off) {
    size_t i = 0;
#ifdef GOAPE_SIMD_SSE2
    const __m128i m_c7 = _mm_set1_epi8((char)0xC7);
    const __m128i v_05 = _mm_set1_epi8((char)0x05);
#endif
    while (i < len) {
#ifdef GOAPE_SIMD_SSE2
        if (i + 17 <= len) {
            __m128i v = _mm_loadu_si128((const __m128i *)(const void *)(buf + i + 1));
            int mask = _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(v, m_c7), v_05));
            if (mask == 0) {
                i += 14;
                continue;
            }
            unsigned c = (unsigned)__builtin_ctz((unsigned)mask);
            if (c >= 3u) {
                i += (size_t)(c - 2u);
            }
        }
#endif
        uint8_t b0 = buf[i];
        if (i + 7 <= len &&
            (b0 == 0x48 || b0 == 0x4C || b0 == 0x44 || b0 == 0x41) &&
            (buf[i + 1] == 0x8D || buf[i + 1] == 0x8B || buf[i + 1] == 0x89 ||
             buf[i + 1] == 0x3B || buf[i + 1] == 0x39 || buf[i + 1] == 0x85 ||
             buf[i + 1] == 0x03 || buf[i + 1] == 0x2B) &&
            (buf[i + 2] & 0xC7) == 0x05) {
            uint32_t v;
            __builtin_memcpy(&v, buf + i + 3, 4);
            v -= (uint32_t)(base_off + i + 7);
            __builtin_memcpy(buf + i + 3, &v, 4);
            i += 7;
            continue;
        }
        if (i + 8 <= len &&
            (b0 == 0xF2 || b0 == 0xF3 || b0 == 0x66 || b0 == 0x48 || b0 == 0x4C) &&
            buf[i + 1] == 0x0F &&
            (buf[i + 2] == 0x10 || buf[i + 2] == 0x11 || buf[i + 2] == 0x28 ||
             buf[i + 2] == 0x2E || buf[i + 2] == 0x6F || buf[i + 2] == 0xB6 ||
             buf[i + 2] == 0xB7) &&
            (buf[i + 3] & 0xC7) == 0x05) {
            uint32_t v;
            __builtin_memcpy(&v, buf + i + 4, 4);
            v -= (uint32_t)(base_off + i + 8);
            __builtin_memcpy(buf + i + 4, &v, 4);
            i += 8;
            continue;
        }
        if (i + 7 <= len && (b0 == 0x83 || b0 == 0x80) && buf[i + 1] == 0x3D) {
            uint32_t v;
            __builtin_memcpy(&v, buf + i + 2, 4);
            v -= (uint32_t)(base_off + i + 7);
            __builtin_memcpy(buf + i + 2, &v, 4);
            i += 7;
            continue;
        }
        if (i + 7 <= len && b0 == 0x0F &&
            (buf[i + 1] == 0x10 || buf[i + 1] == 0x28 || buf[i + 1] == 0xB6 || buf[i + 1] == 0xB7) &&
            (buf[i + 2] & 0xC7) == 0x05) {
            uint32_t v;
            __builtin_memcpy(&v, buf + i + 3, 4);
            v -= (uint32_t)(base_off + i + 7);
            __builtin_memcpy(buf + i + 3, &v, 4);
            i += 7;
            continue;
        }
        if (i + 6 <= len &&
            (((b0 == 0x8B || b0 == 0x89) && (buf[i + 1] & 0xC7) == 0x05) ||
             (b0 == 0xFF && (buf[i + 1] == 0x15 || buf[i + 1] == 0x25)))) {
            uint32_t v;
            __builtin_memcpy(&v, buf + i + 2, 4);
            v -= (uint32_t)(base_off + i + 6);
            __builtin_memcpy(buf + i + 2, &v, 4);
            i += 6;
            continue;
        }
        i++;
    }
}

static inline void goape_bcj_x86_decode_at(uint8_t *buf, size_t len, size_t base_off) {
    if (len < 5) return;
    goape_bcj_x86_rip_decode_at(buf, len, base_off);
    static const uint8_t mask_to_bit[8] = {0, 1, 2, 2, 3, 3, 3, 3};
    static const uint8_t mask_to_allowed[8] = {1, 1, 1, 0, 1, 0, 0, 0};
    uint32_t prev_mask = 0;
    size_t prev_pos = (size_t)-5;
    size_t limit = len - 5;
    size_t i = 0;
#ifdef GOAPE_SIMD_SSE2
    const __m128i m_fe = _mm_set1_epi8((char)0xFE);
    const __m128i v_e8 = _mm_set1_epi8((char)0xE8);
#endif
    while (i <= limit) {
#ifdef GOAPE_SIMD_SSE2
        if (i + 16 <= limit) {
            __m128i v = _mm_loadu_si128((const __m128i *)(const void *)(buf + i));
            int mask = _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(v, m_fe), v_e8));
            if (mask == 0) {
                i += 16;
                continue;
            }
            i += (size_t)__builtin_ctz((unsigned)mask);
        } else
#endif
        if ((buf[i] & 0xFE) != 0xE8) {
            i++;
            continue;
        }
        size_t diff = i - prev_pos;
        if (diff > 3) {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << (diff - 1)) & 7;
            if (prev_mask != 0) {
                if (!mask_to_allowed[prev_mask] ||
                    goape_x86_test_msbyte(buf[i + 4 - mask_to_bit[prev_mask]])) {
                    prev_pos = i;
                    prev_mask = (prev_mask << 1) | 1;
                    i++;
                    continue;
                }
            }
        }
        prev_pos = i;
        if (goape_x86_test_msbyte(buf[i + 4])) {
            uint32_t src = ((uint32_t)buf[i + 4] << 24) |
                           ((uint32_t)buf[i + 3] << 16) |
                           ((uint32_t)buf[i + 2] << 8)  |
                           (uint32_t)buf[i + 1];
            uint32_t dest;
            for (;;) {
                dest = src - (uint32_t)(base_off + i + 5);
                if (prev_mask == 0) break;
                uint32_t idx = mask_to_bit[prev_mask] * 8;
                uint8_t b = (uint8_t)(dest >> (24 - idx));
                if (!goape_x86_test_msbyte(b)) break;
                src = dest ^ (((uint32_t)1 << (32 - idx)) - 1);
            }
            buf[i + 4] = (uint8_t)(~(((dest >> 24) & 1) - 1));
            buf[i + 3] = (uint8_t)(dest >> 16);
            buf[i + 2] = (uint8_t)(dest >> 8);
            buf[i + 1] = (uint8_t)dest;
            i += 5;
        } else {
            prev_mask = (prev_mask << 1) | 1;
            i++;
        }
    }
}

#define GOAPE_BCJ_NONE  0
#define GOAPE_BCJ_HOST  1
#define GOAPE_BCJ_X86   2
#define GOAPE_BCJ_ARM64 3

static inline void goape_bcj_decode_isa_at(uint8_t *buf, size_t len, size_t base_off, int bcj_kind) {
    if (bcj_kind == GOAPE_BCJ_X86) {
        goape_bcj_x86_decode_at(buf, len, base_off);
    } else if (bcj_kind == GOAPE_BCJ_ARM64) {
        goape_bcj_arm64_decode_at(buf, len, base_off);
    } else if (bcj_kind == GOAPE_BCJ_HOST) {
#if defined(__aarch64__) || defined(__arm64__)
        goape_bcj_arm64_decode_at(buf, len, base_off);
#elif defined(__x86_64__) || defined(_M_X64)
        goape_bcj_x86_decode_at(buf, len, base_off);
#else
        (void)buf; (void)len; (void)base_off;
#endif
    }
}

static inline void goape_bcj_decode_at(uint8_t *buf, size_t len, size_t base_off) {
    goape_bcj_decode_isa_at(buf, len, base_off, GOAPE_BCJ_HOST);
}

static inline void goape_bcj_decode_chunked_isa(uint8_t *buf, size_t len, int bcj_kind) {
    if (bcj_kind == GOAPE_BCJ_NONE || len == 0) return;
    size_t chunk = (len < (512u << 10)) ? len : (((len + 3) / 4 + 4095) & ~(size_t)4095);
    for (size_t off = 0; off < len; off += chunk) {
        size_t clen = (len - off < chunk) ? (len - off) : chunk;
        goape_bcj_decode_isa_at(buf + off, clen, off, bcj_kind);
    }
}

#if defined(__aarch64__) || defined(__arm64__)
static inline void goape_flush_icache_arm64(void *start, size_t len) {
    if (!start || len == 0) return;
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    size_t dline = (size_t)4 << ((ctr >> 16) & 0xFu);
    size_t iline = (size_t)4 << (ctr & 0xFu);
    uintptr_t s = (uintptr_t)start;
    uintptr_t e = s + len;
    if ((ctr & (1ULL << 28)) == 0) {
        for (uintptr_t p = s & ~(dline - 1); p < e; p += dline) {
            __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
        }
    }
    __asm__ volatile("dsb ish" ::: "memory");
    if ((ctr & (1ULL << 29)) == 0) {
        for (uintptr_t p = s & ~(iline - 1); p < e; p += iline) {
            __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
        }
        __asm__ volatile("dsb ish" ::: "memory");
    }
    __asm__ volatile("isb" ::: "memory");
}
#endif

static inline uint32_t goape_rd32_le(const uint8_t *p) {
    uint32_t v;
    __builtin_memcpy(&v, p, 4);
    return v;
}

static inline int goape_exdiff_apply_chunk(
    uint8_t *out, size_t total_out_len,
    const uint8_t *old, size_t old_len,
    const uint8_t *chunk, size_t chunk_len,
    int bcj_kind, size_t *out_written
) {
    if (chunk_len < GOAPE_GXDF_HDR_SIZE) return -1;
    uint32_t magic    = goape_rd32_le(chunk + 0);
    uint32_t out_off  = goape_rd32_le(chunk + 4);
    uint32_t out_len  = goape_rd32_le(chunk + 8);
    uint32_t ctrl_cnt = goape_rd32_le(chunk + 12);
    uint32_t diff_len = goape_rd32_le(chunk + 16);
    uint32_t ext_len  = goape_rd32_le(chunk + 20);
    if (magic != GOAPE_GXDF_MAGIC) return -1;
    if ((uint64_t)out_off > total_out_len || (uint64_t)out_len > total_out_len - (uint64_t)out_off) return -1;
    uint64_t ctrl_bytes = (uint64_t)ctrl_cnt * 12ULL;
    uint64_t need = (uint64_t)GOAPE_GXDF_HDR_SIZE + ctrl_bytes + (uint64_t)diff_len + (uint64_t)ext_len;
    if (need > chunk_len) return -1;

    const uint8_t *add_arr  = chunk + GOAPE_GXDF_HDR_SIZE;
    const uint8_t *ext_arr  = add_arr + (size_t)ctrl_cnt * 4;
    const uint8_t *seek_arr = ext_arr + (size_t)ctrl_cnt * 4;
    const uint8_t *diff     = chunk + GOAPE_GXDF_HDR_SIZE + (size_t)ctrl_bytes;
    const uint8_t *extra    = diff + diff_len;

    uint8_t *dst = out + out_off;
    size_t dst_pos = 0, d_pos = 0, e_pos = 0;
    int64_t old_pos = 0;

    for (uint32_t i = 0; i < ctrl_cnt; i++) {
        uint32_t add_l  = goape_rd32_le(add_arr + (size_t)i * 4);
        uint32_t ext_l  = goape_rd32_le(ext_arr + (size_t)i * 4);
        int32_t  seek_d = (int32_t)goape_rd32_le(seek_arr + (size_t)i * 4);

        if (add_l > out_len - dst_pos || add_l > diff_len - d_pos) return -1;
        if (add_l > 0) {
            if (old_pos >= 0 && (uint64_t)old_pos <= old_len && add_l <= old_len - (size_t)old_pos) {
                const uint8_t *op = old + (size_t)old_pos;
                const uint8_t *dp = diff + d_pos;
                uint8_t *wp = dst + dst_pos;
                uint32_t k = 0;
#ifdef GOAPE_SIMD_NEON
                for (; k + 16 <= add_l; k += 16) {
                    vst1q_u8(wp + k, vaddq_u8(vld1q_u8(op + k), vld1q_u8(dp + k)));
                }
#elif defined(GOAPE_SIMD_SSE2)
                for (; k + 16 <= add_l; k += 16) {
                    _mm_storeu_si128((__m128i *)(wp + k), _mm_add_epi8(_mm_loadu_si128((const __m128i *)(op + k)), _mm_loadu_si128((const __m128i *)(dp + k))));
                }
#endif
                for (; k < add_l; k++) {
                    wp[k] = (uint8_t)(op[k] + dp[k]);
                }
            } else {
                for (uint32_t k = 0; k < add_l; k++) {
                    int64_t op = old_pos + (int64_t)k;
                    uint8_t ob = (op >= 0 && (uint64_t)op < old_len) ? old[(size_t)op] : 0;
                    dst[dst_pos + k] = (uint8_t)(ob + diff[d_pos + k]);
                }
            }
            dst_pos += add_l;
            old_pos += (int64_t)add_l;
            d_pos += add_l;
        }
        if (ext_l > out_len - dst_pos || ext_l > ext_len - e_pos) return -1;
        if (ext_l > 0) {
            __builtin_memcpy(dst + dst_pos, extra + e_pos, ext_l);
            dst_pos += ext_l;
            e_pos += ext_l;
        }
        old_pos += (int64_t)seek_d;
    }
    if (dst_pos != out_len) return -1;
    if (bcj_kind != GOAPE_BCJ_NONE) {
        goape_bcj_decode_isa_at(dst, out_len, out_off, bcj_kind);
    }
    if (out_written) *out_written = out_len;
    return 0;
}

static inline int goape_exdiff_apply_stream(
    uint8_t *out, size_t total_out_len,
    const uint8_t *old, size_t old_len,
    const uint8_t *stream, size_t stream_len,
    int bcj_kind
) {
    size_t pos = 0, total_written = 0;
    while (pos < stream_len) {
        if (stream_len - pos < GOAPE_GXDF_HDR_SIZE) return -1;
        uint32_t out_off  = goape_rd32_le(stream + pos + 4);
        uint32_t ctrl_cnt = goape_rd32_le(stream + pos + 12);
        uint32_t diff_len = goape_rd32_le(stream + pos + 16);
        uint32_t ext_len  = goape_rd32_le(stream + pos + 20);
        if ((size_t)out_off != total_written) return -1;
        uint64_t csz = (uint64_t)GOAPE_GXDF_HDR_SIZE + (uint64_t)ctrl_cnt * 12ULL + (uint64_t)diff_len + (uint64_t)ext_len;
        if (csz > stream_len - pos) return -1;
        size_t w = 0;
        if (goape_exdiff_apply_chunk(out, total_out_len, old, old_len, stream + pos, (size_t)csz, bcj_kind, &w) != 0) {
            return -1;
        }
        total_written += w;
        pos += (size_t)csz;
    }
    return (total_written == total_out_len) ? 0 : -1;
}

#ifdef GOAPE_FREESTANDING_MEM
typedef uint32_t __attribute__((aligned(1))) goape_u32_ua;
typedef uint64_t __attribute__((aligned(1))) goape_u64_ua;

#ifdef GOAPE_SIMD_SSE2
typedef __m128i goape_v128;
static inline goape_v128 goape_vload(const void *p) { return _mm_loadu_si128((const __m128i *)p); }
static inline void goape_vstore(void *p, goape_v128 v) { _mm_storeu_si128((__m128i *)p, v); }
static inline goape_v128 goape_vsplat8(uint8_t b) { return _mm_set1_epi8((char)b); }
#elif defined(GOAPE_SIMD_NEON)
typedef uint8x16_t goape_v128;
static inline goape_v128 goape_vload(const void *p) { return vld1q_u8((const uint8_t *)p); }
static inline void goape_vstore(void *p, goape_v128 v) { vst1q_u8((uint8_t *)p, v); }
static inline goape_v128 goape_vsplat8(uint8_t b) { return vdupq_n_u8(b); }
#endif

#if defined(__clang__)
#define GOAPE_NO_BUILTIN_MEM __attribute__((no_builtin("memcpy", "memmove", "memset")))
#else
#define GOAPE_NO_BUILTIN_MEM
#endif

/* Branchless overlapping SWAR + 4x128-bit SIMD memcpy/memmove/memset for freestanding loaders. */
GOAPE_NO_BUILTIN_MEM
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (n == 0) return dst;
    if (n < 4) {
        d[0] = s[0];
        d[n >> 1] = s[n >> 1];
        d[n - 1] = s[n - 1];
        return dst;
    }
    if (n <= 8) {
        *(goape_u32_ua *)d = *(const goape_u32_ua *)s;
        *(goape_u32_ua *)(d + n - 4) = *(const goape_u32_ua *)(s + n - 4);
        return dst;
    }
    if (n <= 16) {
        *(goape_u64_ua *)d = *(const goape_u64_ua *)s;
        *(goape_u64_ua *)(d + n - 8) = *(const goape_u64_ua *)(s + n - 8);
        return dst;
    }
#if defined(GOAPE_SIMD_SSE2) || defined(GOAPE_SIMD_NEON)
    if (n <= 32) {
        goape_v128 v0 = goape_vload(s);
        goape_v128 v1 = goape_vload(s + n - 16);
        goape_vstore(d, v0);
        goape_vstore(d + n - 16, v1);
        return dst;
    }
    uint8_t *dend = d + n;
    const uint8_t *send = s + n;
    while (n >= 64) {
        goape_v128 v0 = goape_vload(s);
        goape_v128 v1 = goape_vload(s + 16);
        goape_v128 v2 = goape_vload(s + 32);
        goape_v128 v3 = goape_vload(s + 48);
        goape_vstore(d, v0);
        goape_vstore(d + 16, v1);
        goape_vstore(d + 32, v2);
        goape_vstore(d + 48, v3);
        d += 64;
        s += 64;
        n -= 64;
    }
    while (n >= 16) {
        goape_vstore(d, goape_vload(s));
        d += 16;
        s += 16;
        n -= 16;
    }
    goape_vstore(dend - 16, goape_vload(send - 16));
    return dst;
#else
    while (n >= 8) {
        *(goape_u64_ua *)d = *(const goape_u64_ua *)s;
        d += 8;
        s += 8;
        n -= 8;
    }
    while (n--) *d++ = *s++;
    return dst;
#endif
}

GOAPE_NO_BUILTIN_MEM
void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0) return dst;
    if (n < 4) {
        uint8_t a = s[0], b = s[n >> 1], c = s[n - 1];
        d[0] = a;
        d[n >> 1] = b;
        d[n - 1] = c;
        return dst;
    }
    if (n <= 8) {
        uint32_t a = *(const goape_u32_ua *)s;
        uint32_t b = *(const goape_u32_ua *)(s + n - 4);
        *(goape_u32_ua *)d = a;
        *(goape_u32_ua *)(d + n - 4) = b;
        return dst;
    }
    if (n <= 16) {
        uint64_t a = *(const goape_u64_ua *)s;
        uint64_t b = *(const goape_u64_ua *)(s + n - 8);
        *(goape_u64_ua *)d = a;
        *(goape_u64_ua *)(d + n - 8) = b;
        return dst;
    }
#if defined(GOAPE_SIMD_SSE2) || defined(GOAPE_SIMD_NEON)
    if (n <= 32) {
        goape_v128 v0 = goape_vload(s);
        goape_v128 v1 = goape_vload(s + n - 16);
        goape_vstore(d, v0);
        goape_vstore(d + n - 16, v1);
        return dst;
    }
    if ((uintptr_t)d - (uintptr_t)s >= n) {
        uint8_t *dend = d + n;
        goape_v128 tail = goape_vload(s + n - 16);
        while (n >= 64) {
            goape_v128 v0 = goape_vload(s);
            goape_v128 v1 = goape_vload(s + 16);
            goape_v128 v2 = goape_vload(s + 32);
            goape_v128 v3 = goape_vload(s + 48);
            goape_vstore(d, v0);
            goape_vstore(d + 16, v1);
            goape_vstore(d + 32, v2);
            goape_vstore(d + 48, v3);
            d += 64;
            s += 64;
            n -= 64;
        }
        while (n >= 16) {
            goape_vstore(d, goape_vload(s));
            d += 16;
            s += 16;
            n -= 16;
        }
        goape_vstore(dend - 16, tail);
        return dst;
    }
    uint8_t *dstart = d;
    goape_v128 head = goape_vload(s);
    d += n;
    s += n;
    while (n >= 64) {
        d -= 64;
        s -= 64;
        goape_v128 v3 = goape_vload(s + 48);
        goape_v128 v2 = goape_vload(s + 32);
        goape_v128 v1 = goape_vload(s + 16);
        goape_v128 v0 = goape_vload(s);
        goape_vstore(d + 48, v3);
        goape_vstore(d + 32, v2);
        goape_vstore(d + 16, v1);
        goape_vstore(d, v0);
        n -= 64;
    }
    while (n >= 16) {
        d -= 16;
        s -= 16;
        goape_vstore(d, goape_vload(s));
        n -= 16;
    }
    goape_vstore(dstart, head);
    return dst;
#else
    if (d < s) {
        while (n >= 8) {
            *(goape_u64_ua *)d = *(const goape_u64_ua *)s;
            d += 8;
            s += 8;
            n -= 8;
        }
        while (n--) *d++ = *s++;
    } else {
        d += n;
        s += n;
        while (n >= 8) {
            d -= 8;
            s -= 8;
            *(goape_u64_ua *)d = *(const goape_u64_ua *)s;
            n -= 8;
        }
        while (n--) *--d = *--s;
    }
    return dst;
#endif
}

GOAPE_NO_BUILTIN_MEM
void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t b = (uint8_t)c;
    if (n == 0) return dst;
    if (n < 4) {
        d[0] = b;
        d[n >> 1] = b;
        d[n - 1] = b;
        return dst;
    }
    uint64_t w = (uint64_t)b * 0x0101010101010101ULL;
    if (n <= 8) {
        *(goape_u32_ua *)d = (uint32_t)w;
        *(goape_u32_ua *)(d + n - 4) = (uint32_t)w;
        return dst;
    }
    if (n <= 16) {
        *(goape_u64_ua *)d = w;
        *(goape_u64_ua *)(d + n - 8) = w;
        return dst;
    }
#if defined(GOAPE_SIMD_SSE2) || defined(GOAPE_SIMD_NEON)
    goape_v128 v = goape_vsplat8(b);
    if (n <= 32) {
        goape_vstore(d, v);
        goape_vstore(d + n - 16, v);
        return dst;
    }
    uint8_t *dend = d + n;
    while (n >= 64) {
        goape_vstore(d, v);
        goape_vstore(d + 16, v);
        goape_vstore(d + 32, v);
        goape_vstore(d + 48, v);
        d += 64;
        n -= 64;
    }
    while (n >= 16) {
        goape_vstore(d, v);
        d += 16;
        n -= 16;
    }
    goape_vstore(dend - 16, v);
    return dst;
#else
    while (n >= 8) {
        *(goape_u64_ua *)d = w;
        d += 8;
        n -= 8;
    }
    while (n--) *d++ = b;
    return dst;
#endif
}

void *malloc(size_t n) { (void)n; return 0; }
void *calloc(size_t a, size_t b) { (void)a; (void)b; return 0; }
void free(void *p) { (void)p; }
#endif

static inline void goape_wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline uint32_t goape_gopcln_add_nz(uint32_t d, uint32_t prev) {
    if (d == 0) return 0;
    uint32_t v = prev + d;
    if (v < prev || v == 0) v++;
    return v;
}

static inline size_t goape_gopcln_find_magic(const uint8_t *b, size_t n) {
    if (n < 128) return (size_t)-1;
    size_t lim = n - 128;
    size_t i = 0;
#ifdef GOAPE_SIMD_NEON
    {
        uint32x4_t target = vdupq_n_u32(0xfffffff1u);
        for (; i + 16 <= lim; i += 16) {
            uint32x4_t v = vld1q_u32((const uint32_t *)(const void *)(b + i));
            uint32x4_t eq = vceqq_u32(v, target);
            uint64x2_t eq64 = vreinterpretq_u64_u32(eq);
            if ((vgetq_lane_u64(eq64, 0) | vgetq_lane_u64(eq64, 1)) != 0) {
                for (size_t k = 0; k < 16; k += 4) {
                    size_t pos = i + k;
                    if (goape_rd32_le(b + pos) == 0xfffffff1u &&
                        b[pos + 4] == 0x00 && b[pos + 5] == 0x00) {
                        uint8_t minLC = b[pos + 6];
                        uint8_t ptrSize = b[pos + 7];
                        if (ptrSize == 8 && (minLC == 1 || minLC == 2 || minLC == 4)) {
                            return pos;
                        }
                    }
                }
            }
        }
    }
#elif defined(GOAPE_SIMD_SSE2)
    {
        __m128i target = _mm_set1_epi32((int)0xfffffff1u);
        for (; i + 16 <= lim; i += 16) {
            __m128i v = _mm_loadu_si128((const __m128i *)(const void *)(b + i));
            int mask = _mm_movemask_epi8(_mm_cmpeq_epi32(v, target));
            if (mask) {
                for (size_t k = 0; k < 16; k += 4) {
                    size_t pos = i + k;
                    if (goape_rd32_le(b + pos) == 0xfffffff1u &&
                        b[pos + 4] == 0x00 && b[pos + 5] == 0x00) {
                        uint8_t minLC = b[pos + 6];
                        uint8_t ptrSize = b[pos + 7];
                        if (ptrSize == 8 && (minLC == 1 || minLC == 2 || minLC == 4)) {
                            return pos;
                        }
                    }
                }
            }
        }
    }
#endif
    /* Fast path: Go gopclntab is always 4/8-byte aligned in ELF/Mach-O/PE. */
    for (; i <= lim; i += 4) {
        if (goape_rd32_le(b + i) == 0xfffffff1u &&
            b[i + 4] == 0x00 && b[i + 5] == 0x00) {
            uint8_t minLC = b[i + 6];
            uint8_t ptrSize = b[i + 7];
            if (ptrSize == 8 && (minLC == 1 || minLC == 2 || minLC == 4)) {
                return i;
            }
        }
    }
    for (i = 0; i <= lim; i++) {
        if (b[i] == 0xf1 && b[i + 1] == 0xff && b[i + 2] == 0xff &&
            b[i + 3] == 0xff && b[i + 4] == 0x00 && b[i + 5] == 0x00) {
            uint8_t minLC = b[i + 6];
            uint8_t ptrSize = b[i + 7];
            if (ptrSize == 8 && (minLC == 1 || minLC == 2 || minLC == 4)) {
                return i;
            }
        }
    }
    return (size_t)-1;
}

static inline size_t goape_gopcln_pctab_range_at(const uint8_t *b, size_t n, size_t idx, size_t *out_start) {
    if (idx == (size_t)-1 || idx + 128 > n) return 0;
    uint64_t pctab_off = (uint64_t)goape_rd32_le(b + idx + 56) | ((uint64_t)goape_rd32_le(b + idx + 60) << 32);
    uint64_t pcln_off  = (uint64_t)goape_rd32_le(b + idx + 64) | ((uint64_t)goape_rd32_le(b + idx + 68) << 32);
    if (pctab_off < pcln_off && pcln_off <= (uint64_t)(n - idx)) {
        if (out_start) *out_start = idx + (size_t)pctab_off;
        return (size_t)(pcln_off - pctab_off);
    }
    return 0;
}

static inline size_t goape_gopcln_pctab_len_at(const uint8_t *b, size_t n, size_t idx) {
    return goape_gopcln_pctab_range_at(b, n, idx, 0);
}

/* Compute scratch buffer size needed for CAPE v4 gopclntab decode:
 * max(func_reg_len, 2 * pc_len). Safe before ftab delta decode! */
static inline size_t goape_gopcln_scratch_len_at(const uint8_t *b, size_t n, size_t idx) {
    if (idx == (size_t)-1 || idx + 128 > n) return 0;
    size_t pc_len = goape_gopcln_pctab_len_at(b, n, idx);
    size_t need = pc_len * 2u;
    uint64_t nfunc    = (uint64_t)goape_rd32_le(b + idx + 8)  | ((uint64_t)goape_rd32_le(b + idx + 12) << 32);
    uint64_t pcln_off = (uint64_t)goape_rd32_le(b + idx + 64) | ((uint64_t)goape_rd32_le(b + idx + 68) << 32);
    if (nfunc > 0 && nfunc <= 500000 && pcln_off <= (uint64_t)(n - idx)) {
        uint64_t ftab_start = (uint64_t)idx + pcln_off;
        if (ftab_start + (nfunc + 1) * 8 <= (uint64_t)n) {
            uint32_t f0 = goape_rd32_le(b + ftab_start + 4);
            uint32_t flast = f0;
            for (uint64_t i = 1; i < nfunc; i++) {
                flast += goape_rd32_le(b + ftab_start + i * 8 + 4);
            }
            if (flast >= f0 && ftab_start + (uint64_t)flast + 44 <= (uint64_t)n) {
                size_t reg_len = (size_t)(flast - f0) + 44u;
                if (reg_len > need) need = reg_len;
            }
        }
    }
    return need;
}

/* CAPE v4: Decode ftab + un-columnarize _func fixed fields + reverse pcdata[]/funcdata[] deltas. */
static inline void goape_gopcln_decode_meta_at(uint8_t *b, size_t n, size_t idx, uint8_t *scratch, size_t scratch_len) {
    if (idx == (size_t)-1 || idx + 128 > n || !scratch) return;
    uint64_t nfunc    = (uint64_t)goape_rd32_le(b + idx + 8)  | ((uint64_t)goape_rd32_le(b + idx + 12) << 32);
    uint64_t pcln_off = (uint64_t)goape_rd32_le(b + idx + 64) | ((uint64_t)goape_rd32_le(b + idx + 68) << 32);
    if (nfunc == 0 || nfunc > 500000 || pcln_off > (uint64_t)(n - idx)) return;
    uint64_t ftab_start = (uint64_t)idx + pcln_off;
    if (ftab_start + (nfunc + 1) * 8 > (uint64_t)n) return;

    /* 3. Reverse ftab delta forward */
    uint32_t prev_e = goape_rd32_le(b + ftab_start);
    uint32_t prev_f = goape_rd32_le(b + ftab_start + 4);
    uint32_t f0 = prev_f;
    for (uint64_t i = 1; i < nfunc; i++) {
        uint8_t *p = b + ftab_start + i * 8;
        prev_e += goape_rd32_le(p);
        prev_f += goape_rd32_le(p + 4);
        goape_wr32_le(p, prev_e);
        goape_wr32_le(p + 4, prev_f);
    }

    /* 2. Un-columnarize _func fixed fields + reverse pcdata[]/funcdata[] deltas */
    uint64_t reg_start = ftab_start + (uint64_t)f0;
    uint64_t reg_end = ftab_start + (uint64_t)prev_f + 44u;
    if (reg_end > (uint64_t)n || reg_end < reg_start + nfunc * 44u) return;
    size_t reg_len = (size_t)(reg_end - reg_start);
    if (scratch_len < reg_len) return;
    __builtin_memcpy(scratch, b + reg_start, reg_len);

    uint32_t prev_fields[6] = {0, 0, 0, 0, 0, 0};
    static const int8_t mono[11] = {0, 1, -1, -1, 2, 3, 4, -1, 5, -1, -1};
    uint32_t prev_pc[16];
    uint32_t prev_fd[16];
    for (int k = 0; k < 16; k++) { prev_pc[k] = 0; prev_fd[k] = 0; }

    size_t rest_pos = (size_t)(nfunc * 44u);
    for (uint64_t i = 0; i < nfunc; i++) {
        uint32_t f = goape_rd32_le(b + ftab_start + i * 8 + 4);
        uint64_t fo = ftab_start + (uint64_t)f;
        for (uint64_t k = 0; k < 11; k++) {
            uint32_t v = goape_rd32_le(scratch + (size_t)(k * nfunc * 4u + i * 4u));
            int8_t m = mono[k];
            if (m >= 0 && v != 0) {
                v = goape_gopcln_add_nz(v, prev_fields[m]);
                prev_fields[m] = v;
            }
            goape_wr32_le(b + fo + k * 4u, v);
        }
        uint32_t npcdata = goape_rd32_le(b + fo + 28);
        uint32_t nfuncdata = (uint32_t)b[fo + 43];
        uint64_t next_off = (i + 1 < nfunc)
            ? (ftab_start + (uint64_t)goape_rd32_le(b + ftab_start + (i + 1) * 8 + 4))
            : (fo + 44u);
        if (next_off > fo + 44u) {
            size_t tlen = (size_t)(next_off - (fo + 44u));
            if (rest_pos + tlen > reg_len) return;
            __builtin_memcpy(b + fo + 44u, scratch + rest_pos, tlen);
            rest_pos += tlen;
            if (npcdata <= 16 && (uint64_t)npcdata * 4u <= (uint64_t)tlen) {
                for (uint32_t k = 0; k < npcdata; k++) {
                    uint8_t *p = b + fo + 44u + (uint64_t)k * 4u;
                    uint32_t d = goape_rd32_le(p);
                    if (d != 0) {
                        uint32_t v = goape_gopcln_add_nz(d, prev_pc[k]);
                        goape_wr32_le(p, v);
                        prev_pc[k] = v;
                    }
                }
                uint64_t fd_base = fo + 44u + (uint64_t)npcdata * 4u;
                if (nfuncdata <= 16 && fd_base + (uint64_t)nfuncdata * 4u <= next_off) {
                    for (uint32_t k = 0; k < nfuncdata; k++) {
                        uint8_t *p = b + fd_base + (uint64_t)k * 4u;
                        uint32_t d = goape_rd32_le(p);
                        if (d != 0) {
                            uint32_t v = goape_gopcln_add_nz(d, prev_fd[k]);
                            goape_wr32_le(p, v);
                            prev_fd[k] = v;
                        }
                    }
                }
            }
        }
    }
}

/* CAPE v4: Re-interleave kind-split pctab (requires meta decoded first; needs scratch_len >= 2*pc_len). */
static inline void goape_gopcln_decode_pctab_at(uint8_t *b, size_t n, size_t idx, uint8_t *scratch, size_t scratch_len) {
    if (idx == (size_t)-1 || idx + 128 > n || !scratch) return;
    uint64_t nfunc     = (uint64_t)goape_rd32_le(b + idx + 8)  | ((uint64_t)goape_rd32_le(b + idx + 12) << 32);
    uint64_t pctab_off = (uint64_t)goape_rd32_le(b + idx + 56) | ((uint64_t)goape_rd32_le(b + idx + 60) << 32);
    uint64_t pcln_off  = (uint64_t)goape_rd32_le(b + idx + 64) | ((uint64_t)goape_rd32_le(b + idx + 68) << 32);
    if (nfunc == 0 || nfunc > 500000 || pctab_off >= pcln_off || pcln_off > (uint64_t)(n - idx)) return;
    uint64_t ftab_start = (uint64_t)idx + pcln_off;
    if (ftab_start + (nfunc + 1) * 8 > (uint64_t)n) return;
    size_t pc_len = (size_t)(pcln_off - pctab_off);
    if (scratch_len < pc_len * 2u) return;

    uint8_t *pc = b + idx + pctab_off;
    uint8_t *tmp_pc = scratch;
    uint8_t *kind_at = scratch + pc_len;
    __builtin_memcpy(tmp_pc, pc, pc_len);
    __builtin_memset(kind_at, 0, pc_len);

    size_t kind_cnt[5] = {0, 0, 0, 0, 0};
#define GOAPE_PCTAB_MARK(off_val, k_val) do { \
        uint32_t _o = (off_val); \
        if (_o > 0 && (size_t)_o < pc_len) { \
            uint8_t _prev = kind_at[_o]; \
            if (_prev == 0) { kind_at[_o] = (k_val); kind_cnt[k_val]++; } \
            else if ((k_val) < _prev) { kind_at[_o] = (k_val); kind_cnt[_prev]--; kind_cnt[k_val]++; } \
        } \
    } while (0)

    for (uint64_t i = 0; i < nfunc; i++) {
        uint32_t f = goape_rd32_le(b + ftab_start + i * 8 + 4);
        uint64_t fo = ftab_start + (uint64_t)f;
        if (fo + 44u > (uint64_t)n) continue;
        GOAPE_PCTAB_MARK(goape_rd32_le(b + fo + 16), 1u);
        GOAPE_PCTAB_MARK(goape_rd32_le(b + fo + 20), 2u);
        GOAPE_PCTAB_MARK(goape_rd32_le(b + fo + 24), 3u);
        uint32_t npc = goape_rd32_le(b + fo + 28);
        if (npc <= 16 && fo + 44u + (uint64_t)npc * 4u <= (uint64_t)n) {
            for (uint32_t k = 0; k < npc; k++) {
                GOAPE_PCTAB_MARK(goape_rd32_le(b + fo + 44u + (uint64_t)k * 4u), 4u);
            }
        }
    }
#undef GOAPE_PCTAB_MARK

    size_t uv_pos[5] = {0, 0, 0, 0, 0};
    size_t pd_pos[5] = {0, 0, 0, 0, 0};
    size_t pd_cnt[5] = {0, 0, 0, 0, 0};
    size_t cur = 0;
    for (int k = 1; k <= 4; k++) {
        uv_pos[k] = cur;
        size_t pcnt = 0;
        size_t rem = kind_cnt[k];
        while (rem > 0 && cur < pc_len) {
            /* First uv in a stream is never a terminator, even if 0. */
            uint8_t x = tmp_pc[cur++];
            if (__builtin_expect(x >= 0x80u, 0)) {
                while (cur < pc_len && tmp_pc[cur++] >= 0x80u) {}
            }
            pcnt++;
            /* Subsequent uvs: 0 terminates the stream. SWAR + ctzll skips all leading 1-byte non-zero uvs! */
            while (cur < pc_len) {
                if (__builtin_expect(cur + 8u <= pc_len, 1)) {
                    uint64_t w;
                    __builtin_memcpy(&w, tmp_pc + cur, 8);
                    uint64_t bad = (w & 0x8080808080808080ULL) |
                                   ((w - 0x0101010101010101ULL) & ~w & 0x8080808080808080ULL);
                    if (bad == 0) {
                        cur += 8u;
                        pcnt += 8u;
                        continue;
                    }
                    unsigned ng = (unsigned)__builtin_ctzll(bad) >> 3;
                    cur += ng;
                    pcnt += ng;
                }
                uint8_t y = tmp_pc[cur++];
                if (__builtin_expect(y == 0, 1)) break;
                if (__builtin_expect(y < 0x80u, 1)) {
                    pcnt++;
                } else {
                    uint64_t v = (uint64_t)(y & 0x7Fu);
                    unsigned sh = 7;
                    while (cur < pc_len) {
                        uint8_t z = tmp_pc[cur++];
                        if (sh < 64) v |= (uint64_t)(z & 0x7Fu) << sh;
                        if (z < 0x80u) break;
                        sh += 7;
                    }
                    if (v == 0) break;
                    pcnt++;
                }
            }
            rem--;
        }
        pd_cnt[k] = pcnt;
    }
    for (int k = 1; k <= 4; k++) {
        pd_pos[k] = cur;
        size_t rem = pd_cnt[k];
        while (rem >= 8u && cur + 8u <= pc_len) {
            uint64_t w;
            __builtin_memcpy(&w, tmp_pc + cur, 8);
            size_t c = (size_t)__builtin_popcountll((~w) & 0x8080808080808080ULL);
            rem -= c;
            cur += 8u;
        }
        while (rem > 0 && cur < pc_len) {
            if (tmp_pc[cur++] < 0x80u) rem--;
        }
    }
    size_t unref_pos = cur;

    /* Unified NEON/SSE2/SWAR fast path: track covered high-water mark `prev_end`
     * so any unreferenced gap bytes [prev_end, off) (including pctab[0]) are copied
     * from tmp_pc[unref_pos..] without writing kind_at[] or needing a scalar fallback! */
    size_t prev_end = 0;
    size_t off = 0;
    while (off < pc_len) {
        if (off + 8u <= pc_len) {
            uint64_t kw;
            __builtin_memcpy(&kw, kind_at + off, 8);
            if (kw == 0) { off += 8u; continue; }
        }
        uint8_t k = kind_at[off];
        if (k == 0) { off++; continue; }
        if (off > prev_end && unref_pos < pc_len) {
            size_t gap = off - prev_end;
            if (gap > pc_len - unref_pos) gap = pc_len - unref_pos;
            __builtin_memcpy(pc + prev_end, tmp_pc + unref_pos, gap);
            unref_pos += gap;
        }
        size_t oi = off;
        size_t up = uv_pos[k];
        size_t dp = pd_pos[k];
        /* First (uv, pd) pair */
        if (up < pc_len && oi < pc_len) {
            uint8_t x = tmp_pc[up++];
            pc[oi++] = x;
            if (__builtin_expect(x >= 0x80u, 0)) {
                while (up < pc_len && oi < pc_len) {
                    uint8_t z = tmp_pc[up++];
                    pc[oi++] = z;
                    if (z < 0x80u) break;
                }
            }
            if (dp < pc_len && oi < pc_len) {
                uint8_t y = tmp_pc[dp++];
                pc[oi++] = y;
                if (__builtin_expect(y >= 0x80u, 0)) {
                    while (dp < pc_len && oi < pc_len) {
                        uint8_t z = tmp_pc[dp++];
                        pc[oi++] = z;
                        if (z < 0x80u) break;
                    }
                }
            }
        }
        /* Subsequent pairs: NEON/SSE2/SWAR 8-pair wild-zip + ctzll! */
        while (oi < pc_len && up < pc_len) {
#if defined(GOAPE_SIMD_NEON)
            if (__builtin_expect(up + 8u <= pc_len && dp + 8u <= pc_len && oi + 16u <= pc_len, 1)) {
                uint64_t wu, wd;
                __builtin_memcpy(&wu, tmp_pc + up, 8);
                __builtin_memcpy(&wd, tmp_pc + dp, 8);
                uint64_t bad = (wu & 0x8080808080808080ULL) |
                               ((wu - 0x0101010101010101ULL) & ~wu & 0x8080808080808080ULL) |
                               (wd & 0x8080808080808080ULL);
                uint8x8x2_t z = vzip_u8(vreinterpret_u8_u64(vdup_n_u64(wu)),
                                        vreinterpret_u8_u64(vdup_n_u64(wd)));
                vst1q_u8(pc + oi, vcombine_u8(z.val[0], z.val[1]));
                if (bad == 0) {
                    up += 8u; dp += 8u; oi += 16u;
                    continue;
                }
                unsigned ng = (unsigned)__builtin_ctzll(bad) >> 3;
                up += ng; dp += ng; oi += (size_t)ng * 2u;
            }
#elif defined(GOAPE_SIMD_SSE2)
            if (__builtin_expect(up + 8u <= pc_len && dp + 8u <= pc_len && oi + 16u <= pc_len, 1)) {
                uint64_t wu, wd;
                __builtin_memcpy(&wu, tmp_pc + up, 8);
                __builtin_memcpy(&wd, tmp_pc + dp, 8);
                uint64_t bad = (wu & 0x8080808080808080ULL) |
                               ((wu - 0x0101010101010101ULL) & ~wu & 0x8080808080808080ULL) |
                               (wd & 0x8080808080808080ULL);
                __m128i vu = _mm_cvtsi64_si128((long long)wu);
                __m128i vd = _mm_cvtsi64_si128((long long)wd);
                _mm_storeu_si128((__m128i *)(pc + oi), _mm_unpacklo_epi8(vu, vd));
                if (bad == 0) {
                    up += 8u; dp += 8u; oi += 16u;
                    continue;
                }
                unsigned ng = (unsigned)__builtin_ctzll(bad) >> 3;
                up += ng; dp += ng; oi += (size_t)ng * 2u;
            }
#endif
            uint8_t x = tmp_pc[up++];
            if (__builtin_expect(x == 0, 1)) {
                pc[oi++] = 0;
                break;
            }
            if (__builtin_expect(x < 0x80u, 1)) {
                pc[oi++] = x;
                if (__builtin_expect(dp < pc_len && oi < pc_len, 1)) {
                    uint8_t y = tmp_pc[dp++];
                    pc[oi++] = y;
                    if (__builtin_expect(y >= 0x80u, 0)) {
                        while (dp < pc_len && oi < pc_len) {
                            uint8_t z = tmp_pc[dp++];
                            pc[oi++] = z;
                            if (z < 0x80u) break;
                        }
                    }
                }
            } else {
                pc[oi++] = x;
                uint64_t v = (uint64_t)(x & 0x7Fu);
                unsigned sh = 7;
                while (up < pc_len && oi < pc_len) {
                    uint8_t z = tmp_pc[up++];
                    pc[oi++] = z;
                    if (sh < 64) v |= (uint64_t)(z & 0x7Fu) << sh;
                    if (z < 0x80u) break;
                    sh += 7;
                }
                if (v == 0) break;
                while (dp < pc_len && oi < pc_len) {
                    uint8_t z = tmp_pc[dp++];
                    pc[oi++] = z;
                    if (z < 0x80u) break;
                }
            }
        }
        uv_pos[k] = up;
        pd_pos[k] = dp;
        if (oi > prev_end) prev_end = oi;
        off++;
    }
    if (prev_end < pc_len && unref_pos < pc_len) {
        size_t gap = pc_len - prev_end;
        if (gap > pc_len - unref_pos) gap = pc_len - unref_pos;
        __builtin_memcpy(pc + prev_end, tmp_pc + unref_pos, gap);
    }
}

static inline void goape_gopcln_decode_at(uint8_t *b, size_t n, size_t idx, uint8_t *scratch, size_t scratch_len) {
    goape_gopcln_decode_meta_at(b, n, idx, scratch, scratch_len);
    goape_gopcln_decode_pctab_at(b, n, idx, scratch, scratch_len);
}

#endif /* GOAPE_HDR_H */
