// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

/*
 * go-ape native fast-loader for macOS (arm64 & x86_64).
 *
 * Matches Cosmopolitan's ape-m1 in-memory execution architecture, extended with
 * built-in RFC 8878 Zstd + cross-OS dictionary delta decompression:
 *   - Uncompressed Mach-O (comp=0): loads directly from file into anonymous RAM
 *     via pread + rebasing/binding + mprotect(RX) + sys_icache_invalidate.
 *   - Zstd / Zstd+Delta Mach-O (comp=2): decompresses (optionally using the
 *     native Windows PE or sibling arm64 base as a raw Zstd dictionary) directly
 *     into RAM and loads the Mach-O in-process!
 *       * ZERO disk writes, ZERO temp files, ZERO cache bloat
 *       * ZERO second execve() and ZERO per-binary AMFI/syspolicyd scan (~24 ms saved!)
 *       * Supports Go (LC_DYLD_INFO_ONLY, LC_MAIN, LC_UNIXTHREAD), TinyGo (lazy binds
 *         + thread-local variables), and modern Apple ld/lld (LC_DYLD_CHAINED_FIXUPS).
 *       * Automatically falls back to disk-cached execv() for unsupported Mach-O
 *         features (e.g. Rosetta 2 cross-arch payload, non-PIE, ObjC, C++ ctors).
 *   - Gzip payload (comp=1): execv()s cached binary on warm hit, or exits 125
 *     so the shell stub handles gzip decompression on cold start.
 *
 * Invocation modes:
 *   Shell mode:      go-ape-ldr --go-ape-run <self_path> <orig_argv0> <cache_dir> [args...]
 *   Assimilate mode: go-ape-ldr --go-ape-assimilate <self_path> <dst_path>
 *   Direct mode:     go-ape-ldr <self_path> [args...]
 */

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/fixup-chains.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_prot.h>
#include <pthread.h>
#include <pthread/qos.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "goape_hdr.h"

#ifdef GOAPE_USE_LZMA
#define GOAPE_ACTIVE_COMP GOAPE_COMP_LZMA
#include "third_party/lzmadec.h"
#elif defined(GOAPE_USE_CAPE)
#define GOAPE_ACTIVE_COMP GOAPE_COMP_CAPE
#include "third_party/capedec.h"
#else
#define GOAPE_ACTIVE_COMP GOAPE_COMP_ZSTD
#define ZSTD_STATIC_LINKING_ONLY
#define ZSTD_NO_UNUSED_FUNCTIONS 1
#define ZSTD_LEGACY_SUPPORT 0
#define ZSTD_FORCE_DECOMPRESS_SEQUENCES_SHORT 1
#define ZSTD_DISABLE_ASM 1
#define NDEBUG 1
#include "third_party/zstddeclib.c"
#endif

extern char **environ;

#if defined(__aarch64__) || defined(__arm64__)
#define TARGET_KEY       "#z:da "
#define FALLBACK_KEY     "#z:dx "
#define HOST_CPU_TYPE    CPU_TYPE_ARM64
#elif defined(__x86_64__)
#define TARGET_KEY       "#z:dx "
#define HOST_CPU_TYPE    CPU_TYPE_X86_64
#else
#error "unsupported darwin architecture"
#endif

#define MAX_SEGS   32
#define MAX_DYLIBS 64

struct seg_info {
    uint64_t  vmaddr;
    uint64_t  vmsize;
    uint64_t  fileoff;
    uint64_t  filesize;
    uint32_t  initprot;
    uint32_t  maxprot;
    uint32_t  flags;
    int       is_pagezero;
    int       is_text;
    uintptr_t mapped_addr;
    size_t    mapped_size;
    uint64_t  ic_start;
    uint64_t  ic_end;
};

struct dylib_req {
    const char *path;
    int         weak;
};

/* Thread-local variable (TLV) runtime support for TinyGo/C Mach-O binaries. */
static const uint8_t *g_tlv_init_data = NULL;
static size_t         g_tlv_init_size = 0;
static size_t         g_tlv_total_size = 0;

static void *goape_tlv_get_addr_c(struct tlv_descriptor *desc) __asm__("_goape_tlv_get_addr_c") __attribute__((used, noinline));
static void *goape_tlv_get_addr_c(struct tlv_descriptor *desc) {
    void *base = pthread_getspecific((pthread_key_t)desc->key);
    if (!base) {
        size_t sz = g_tlv_total_size ? g_tlv_total_size : 16;
        base = calloc(1, sz);
        if (!base) _exit(126);
        if (g_tlv_init_data && g_tlv_init_size > 0) {
            memcpy(base, g_tlv_init_data, g_tlv_init_size);
        }
        pthread_setspecific((pthread_key_t)desc->key, base);
    }
    return (uint8_t *)base + desc->offset;
}

#if defined(__aarch64__) || defined(__arm64__)
__attribute__((naked)) static void *goape_tlv_get_addr(struct tlv_descriptor *desc __attribute__((unused))) {
    __asm__ volatile(
        "stp x29, x30, [sp, #-16]!\n"
        "stp x1,  x2,  [sp, #-16]!\n"
        "stp x3,  x4,  [sp, #-16]!\n"
        "stp x5,  x6,  [sp, #-16]!\n"
        "stp x7,  x8,  [sp, #-16]!\n"
        "stp x9,  x10, [sp, #-16]!\n"
        "stp x11, x12, [sp, #-16]!\n"
        "stp x13, x14, [sp, #-16]!\n"
        "stp x15, x16, [sp, #-16]!\n"
        "stp x17, xzr, [sp, #-16]!\n"
        "stp q0,  q1,  [sp, #-32]!\n"
        "stp q2,  q3,  [sp, #-32]!\n"
        "stp q4,  q5,  [sp, #-32]!\n"
        "stp q6,  q7,  [sp, #-32]!\n"
        "stp q16, q17, [sp, #-32]!\n"
        "stp q18, q19, [sp, #-32]!\n"
        "stp q20, q21, [sp, #-32]!\n"
        "stp q22, q23, [sp, #-32]!\n"
        "stp q24, q25, [sp, #-32]!\n"
        "stp q26, q27, [sp, #-32]!\n"
        "stp q28, q29, [sp, #-32]!\n"
        "stp q30, q31, [sp, #-32]!\n"
        "bl  _goape_tlv_get_addr_c\n"
        "ldp q30, q31, [sp], #32\n"
        "ldp q28, q29, [sp], #32\n"
        "ldp q26, q27, [sp], #32\n"
        "ldp q24, q25, [sp], #32\n"
        "ldp q22, q23, [sp], #32\n"
        "ldp q20, q21, [sp], #32\n"
        "ldp q18, q19, [sp], #32\n"
        "ldp q16, q17, [sp], #32\n"
        "ldp q6,  q7,  [sp], #32\n"
        "ldp q4,  q5,  [sp], #32\n"
        "ldp q2,  q3,  [sp], #32\n"
        "ldp q0,  q1,  [sp], #32\n"
        "ldp x17, xzr, [sp], #16\n"
        "ldp x15, x16, [sp], #16\n"
        "ldp x13, x14, [sp], #16\n"
        "ldp x11, x12, [sp], #16\n"
        "ldp x9,  x10, [sp], #16\n"
        "ldp x7,  x8,  [sp], #16\n"
        "ldp x5,  x6,  [sp], #16\n"
        "ldp x3,  x4,  [sp], #16\n"
        "ldp x1,  x2,  [sp], #16\n"
        "ldp x29, x30, [sp], #16\n"
        "ret\n"
    );
}
#elif defined(__x86_64__)
__attribute__((naked)) static void *goape_tlv_get_addr(struct tlv_descriptor *desc __attribute__((unused))) {
    __asm__ volatile(
        "push %rbp\n"
        "mov  %rsp, %rbp\n"
        "push %rcx\n"
        "push %rdx\n"
        "push %rsi\n"
        "push %rdi\n"
        "push %r8\n"
        "push %r9\n"
        "push %r10\n"
        "push %r11\n"
        "sub  $256, %rsp\n"
        "movdqu %xmm0,    0(%rsp)\n"
        "movdqu %xmm1,   16(%rsp)\n"
        "movdqu %xmm2,   32(%rsp)\n"
        "movdqu %xmm3,   48(%rsp)\n"
        "movdqu %xmm4,   64(%rsp)\n"
        "movdqu %xmm5,   80(%rsp)\n"
        "movdqu %xmm6,   96(%rsp)\n"
        "movdqu %xmm7,  112(%rsp)\n"
        "movdqu %xmm8,  128(%rsp)\n"
        "movdqu %xmm9,  144(%rsp)\n"
        "movdqu %xmm10, 160(%rsp)\n"
        "movdqu %xmm11, 176(%rsp)\n"
        "movdqu %xmm12, 192(%rsp)\n"
        "movdqu %xmm13, 208(%rsp)\n"
        "movdqu %xmm14, 224(%rsp)\n"
        "movdqu %xmm15, 240(%rsp)\n"
        "call _goape_tlv_get_addr_c\n"
        "movdqu   0(%rsp), %xmm0\n"
        "movdqu  16(%rsp), %xmm1\n"
        "movdqu  32(%rsp), %xmm2\n"
        "movdqu  48(%rsp), %xmm3\n"
        "movdqu  64(%rsp), %xmm4\n"
        "movdqu  80(%rsp), %xmm5\n"
        "movdqu  96(%rsp), %xmm6\n"
        "movdqu 112(%rsp), %xmm7\n"
        "movdqu 128(%rsp), %xmm8\n"
        "movdqu 144(%rsp), %xmm9\n"
        "movdqu 160(%rsp), %xmm10\n"
        "movdqu 176(%rsp), %xmm11\n"
        "movdqu 192(%rsp), %xmm12\n"
        "movdqu 208(%rsp), %xmm13\n"
        "movdqu 224(%rsp), %xmm14\n"
        "movdqu 240(%rsp), %xmm15\n"
        "add  $256, %rsp\n"
        "pop  %r11\n"
        "pop  %r10\n"
        "pop  %r9\n"
        "pop  %r8\n"
        "pop  %rdi\n"
        "pop  %rsi\n"
        "pop  %rdx\n"
        "pop  %rcx\n"
        "pop  %rbp\n"
        "ret\n"
    );
}
#endif

static int pread_all(int fd, void *buf, size_t len, uint64_t off) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t r = pread(fd, p, len, (off_t)off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        p += (size_t)r;
        off += (uint64_t)r;
        len -= (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    while (len > 0) {
        ssize_t w = write(fd, buf, len);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        buf += (size_t)w;
        len -= (size_t)w;
    }
    return 0;
}

static void ensure_dir(const char *path) {
    char tmp[1024];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(tmp)) return;
    memcpy(tmp, path, n + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0700);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0700);
}

static inline size_t align_up(uint64_t v, size_t a) {
    return (size_t)((v + a - 1) & ~(uint64_t)(a - 1));
}

/* Unified payload source: either a file slice [sfd, off, len) or an in-memory buffer [mem, len). */
struct payload_src {
    int            sfd;
    uint64_t       file_off;
    const uint8_t *mem;
    uint64_t       len;
};

static int src_read(const struct payload_src *src, void *dst, size_t n, uint64_t off) {
    if (off > src->len || n > src->len - off) return -1;
    if (src->mem) {
        memcpy(dst, src->mem + off, n);
        return 0;
    }
    return pread_all(src->sfd, dst, n, src->file_off + off);
}

static inline int read_uleb128(const uint8_t **pp, const uint8_t *end, uint64_t *out) {
    const uint8_t *p = *pp;
    if (__builtin_expect(p < end && (*p & 0x80) == 0, 1)) {
        *out = *p++;
        *pp = p;
        return 0;
    }
    uint64_t result = 0;
    unsigned shift = 0;
    while (p < end) {
        uint8_t byte = *p++;
        if (shift >= 64) return -1;
        result |= (uint64_t)(byte & 0x7F) << shift;
        if ((byte & 0x80) == 0) {
            *pp = p;
            *out = result;
            return 0;
        }
        shift += 7;
    }
    return -1;
}

static int read_sleb128(const uint8_t **pp, const uint8_t *end, int64_t *out) {
    uint64_t result = 0;
    unsigned shift = 0;
    const uint8_t *p = *pp;
    uint8_t byte = 0;
    while (p < end) {
        byte = *p++;
        if (shift >= 64) return -1;
        result |= (uint64_t)(byte & 0x7F) << shift;
        shift += 7;
        if ((byte & 0x80) == 0) {
            if (shift < 64 && (byte & 0x40)) {
                result |= (~0ULL << shift);
            }
            *pp = p;
            *out = (int64_t)result;
            return 0;
        }
    }
    return -1;
}

static int resolve_symbol(void **handles, int ndylibs, int lib_ordinal, const char *sym_name, int weak, uintptr_t *out) {
    if (!sym_name || !sym_name[0]) return -1;
    if (strcmp(sym_name, "dyld_stub_binder") == 0 ||
        strcmp(sym_name, "_dyld_stub_binder") == 0 ||
        strcmp(sym_name, "__tlv_bootstrap") == 0) {
        *out = 0;
        return 0;
    }
    const char *lookup = (sym_name[0] == '_') ? sym_name + 1 : sym_name;
    void *sym = NULL;

    if (lib_ordinal >= 1 && lib_ordinal <= ndylibs) {
        void *h = handles[lib_ordinal - 1];
        if (h) sym = dlsym(h, lookup);
        if (!sym) sym = dlsym(RTLD_DEFAULT, lookup);
    } else if (lib_ordinal == BIND_SPECIAL_DYLIB_FLAT_LOOKUP || lib_ordinal == BIND_SPECIAL_DYLIB_WEAK_LOOKUP) {
        sym = dlsym(RTLD_DEFAULT, lookup);
    } else {
        return -1;
    }

    if (!sym) {
        if (weak) {
            *out = 0;
            return 0;
        }
        return -1;
    }
    *out = (uintptr_t)sym;
    return 0;
}

typedef uint64_t goape_dar_u64_ua __attribute__((aligned(1)));

static inline void rebase_add_contig(uint8_t *dst, uint64_t count, uint64_t uslide) {
    goape_dar_u64_ua *wp = (goape_dar_u64_ua *)dst;
    uint64_t i = 0;
#if (defined(__aarch64__) || defined(__arm64__)) && !defined(GOAPE_NO_SIMD)
    if (count >= 4) {
        uint64x2_t vs = vdupq_n_u64(uslide);
        for (; i + 4 <= count; i += 4) {
            uint64x2_t a = vld1q_u64((const uint64_t *)(dst + i * 8));
            uint64x2_t b = vld1q_u64((const uint64_t *)(dst + (i + 2) * 8));
            vst1q_u64((uint64_t *)(dst + i * 8), vaddq_u64(a, vs));
            vst1q_u64((uint64_t *)(dst + (i + 2) * 8), vaddq_u64(b, vs));
        }
    }
#elif defined(__x86_64__) && !defined(GOAPE_NO_SIMD)
    if (count >= 4) {
        __m128i vs = _mm_set1_epi64x((long long)uslide);
        for (; i + 4 <= count; i += 4) {
            __m128i a = _mm_loadu_si128((const __m128i *)(dst + i * 8));
            __m128i b = _mm_loadu_si128((const __m128i *)(dst + (i + 2) * 8));
            _mm_storeu_si128((__m128i *)(dst + i * 8), _mm_add_epi64(a, vs));
            _mm_storeu_si128((__m128i *)(dst + (i + 2) * 8), _mm_add_epi64(b, vs));
        }
    }
#endif
    for (; i < count; i++) {
        wp[i] += uslide;
    }
}

static int apply_rebase_stream(
    const uint8_t *data, size_t size,
    struct seg_info *segs, int nsegs, int64_t slide
) {
    const uint8_t *p = data;
    const uint8_t *end = data + size;
    const uint64_t uslide = (uint64_t)slide;
    uint8_t type = 0;
    int seg_index = -1;
    uint8_t *seg_base = NULL;
    size_t seg_limit = 0;
    uint64_t seg_offset = 0;

    uint8_t *seg_addrs[16];
    size_t seg_lims[16];
    int nfast = (nsegs < 16) ? nsegs : 16;
    for (int i = 0; i < 16; i++) {
        if (i < nfast && !segs[i].is_pagezero && segs[i].mapped_size >= 8) {
            seg_addrs[i] = (uint8_t *)segs[i].mapped_addr;
            seg_lims[i] = segs[i].mapped_size - 8;
        } else {
            seg_addrs[i] = NULL;
            seg_lims[i] = 0;
        }
    }

    while (p < end) {
        /* Ultra-fast path for Go's dominant Mach-O rebase pattern:
         * repeating (SET_SEGMENT_AND_OFFSET_ULEB, DO_REBASE_IMM_TIMES) pairs. */
        if (__builtin_expect(type == REBASE_TYPE_POINTER && p + 8 <= end && (*p & REBASE_OPCODE_MASK) == REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB, 1)) {
            int s = *p++ & REBASE_IMMEDIATE_MASK;
            uint64_t off;
            uint8_t b0 = *p++;
            if ((b0 & 0x80) == 0) {
                off = b0;
            } else {
                off = b0 & 0x7Fu;
                uint8_t b1 = *p++;
                off |= (uint64_t)(b1 & 0x7Fu) << 7;
                if (b1 & 0x80) {
                    uint8_t b2 = *p++;
                    off |= (uint64_t)(b2 & 0x7Fu) << 14;
                    if (b2 & 0x80) {
                        uint8_t b3 = *p++;
                        off |= (uint64_t)(b3 & 0x7Fu) << 21;
                        if (__builtin_expect(b3 & 0x80, 0)) {
                            unsigned sh = 28;
                            for (;;) {
                                if (p >= end || sh >= 64) return -1;
                                uint8_t bx = *p++;
                                off |= (uint64_t)(bx & 0x7Fu) << sh;
                                if ((bx & 0x80) == 0) break;
                                sh += 7;
                            }
                        }
                    }
                }
            }
            seg_index = s;
            seg_offset = off;
            seg_base = seg_addrs[s];
            seg_limit = seg_lims[s];
            if (__builtin_expect(p < end && (*p & REBASE_OPCODE_MASK) == REBASE_OPCODE_DO_REBASE_IMM_TIMES, 1)) {
                uint8_t imm = *p++ & REBASE_IMMEDIATE_MASK;
                if (__builtin_expect(imm == 1 && seg_base != NULL && seg_offset <= seg_limit, 1)) {
                    *(goape_dar_u64_ua *)(seg_base + seg_offset) += uslide;
                    seg_offset += 8;
                    continue;
                }
                if (__builtin_expect(!seg_base, 0)) return -1;
                if (imm > 0) {
                    if (__builtin_expect(seg_offset > seg_limit || (uint64_t)(imm - 1) * 8 > seg_limit - seg_offset, 0)) return -1;
                    rebase_add_contig(seg_base + seg_offset, imm, uslide);
                    seg_offset += (uint64_t)imm * 8;
                }
            }
            continue;
        }

        uint8_t op = *p & REBASE_OPCODE_MASK;
        uint8_t imm = *p & REBASE_IMMEDIATE_MASK;
        p++;
        switch (op) {
        case REBASE_OPCODE_DONE:
            return 0;
        case REBASE_OPCODE_SET_TYPE_IMM:
            type = imm;
            break;
        case REBASE_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
            seg_index = imm;
            if (read_uleb128(&p, end, &seg_offset) != 0) return -1;
            seg_base = seg_addrs[seg_index];
            seg_limit = seg_lims[seg_index];
            break;
        case REBASE_OPCODE_ADD_ADDR_ULEB: {
            uint64_t delta;
            if (read_uleb128(&p, end, &delta) != 0) return -1;
            seg_offset += delta;
            break;
        }
        case REBASE_OPCODE_ADD_ADDR_IMM_SCALED:
            seg_offset += (uint64_t)imm * 8;
            break;
        case REBASE_OPCODE_DO_REBASE_IMM_TIMES:
            if (__builtin_expect(type != REBASE_TYPE_POINTER || !seg_base, 0)) return -1;
            if (imm > 0) {
                if (__builtin_expect(seg_offset > seg_limit || (uint64_t)(imm - 1) * 8 > seg_limit - seg_offset, 0)) return -1;
                rebase_add_contig(seg_base + seg_offset, imm, uslide);
                seg_offset += (uint64_t)imm * 8;
            }
            break;
        case REBASE_OPCODE_DO_REBASE_ULEB_TIMES: {
            uint64_t count;
            if (read_uleb128(&p, end, &count) != 0) return -1;
            if (__builtin_expect(type != REBASE_TYPE_POINTER || !seg_base, 0)) return -1;
            if (count > 0) {
                if (__builtin_expect(seg_offset > seg_limit || (count - 1) > (seg_limit - seg_offset) / 8, 0)) return -1;
                rebase_add_contig(seg_base + seg_offset, count, uslide);
                seg_offset += count * 8;
            }
            break;
        }
        case REBASE_OPCODE_DO_REBASE_ADD_ADDR_ULEB: {
            uint64_t delta;
            if (__builtin_expect(type != REBASE_TYPE_POINTER || !seg_base || seg_offset > seg_limit, 0)) return -1;
            *(goape_dar_u64_ua *)(seg_base + seg_offset) += uslide;
            if (read_uleb128(&p, end, &delta) != 0) return -1;
            seg_offset += 8 + delta;
            break;
        }
        case REBASE_OPCODE_DO_REBASE_ULEB_TIMES_SKIPPING_ULEB: {
            uint64_t count, skip;
            if (read_uleb128(&p, end, &count) != 0) return -1;
            if (read_uleb128(&p, end, &skip) != 0) return -1;
            if (skip > UINT64_MAX - 8) return -1;
            if (__builtin_expect(type != REBASE_TYPE_POINTER || !seg_base, 0)) return -1;
            if (count > 0) {
                uint64_t stride = 8 + skip;
                if (__builtin_expect(seg_offset > seg_limit || (count - 1) > (seg_limit - seg_offset) / stride, 0)) return -1;
                uint8_t *cur = seg_base + seg_offset;
                for (uint64_t i = 0; i < count; i++) {
                    *(goape_dar_u64_ua *)cur += uslide;
                    cur += stride;
                }
                if (count > 1 && seg_offset > UINT64_MAX - count * stride) {
                    seg_offset += (count - 1) * stride;
                } else {
                    seg_offset += count * stride;
                }
            }
            break;
        }
        default:
            return -1;
        }
    }
    return 0;
}

struct predl_job {
    char paths[MAX_DYLIBS][256];
    int  weak[MAX_DYLIBS];
    int  ndylibs;
    void *handles[MAX_DYLIBS];
    int  failed;
};

static pthread_t        g_predl_thread;
static int              g_predl_active = 0;
static int              g_predl_valid = 0;
static struct predl_job g_predl_job;

static void join_predl_async(void) {
    if (g_predl_active) {
        pthread_join(g_predl_thread, NULL);
        g_predl_active = 0;
    }
}

struct dyld_info_pool {
    struct seg_info    *segs;
    int                 nsegs;
    int64_t             slide;
    void              **handles;
    int                 ndylibs;
    const uint8_t      *bind_buf;
    size_t              bind_size;
    const uint8_t      *lazy_buf;
    size_t              lazy_size;
    int                 bind_claimed;
    int                 wait_predl;
    struct { void *addr; size_t len; } ic_chunks[64];
    int                 nic;
    int                 next_ic;
    int                 err;
};

static int apply_bind_stream(
    const uint8_t *data, size_t size, int is_lazy,
    struct seg_info *segs, int nsegs, void **handles, int ndylibs
);

static void *dyld_info_worker(void *arg) {
    struct dyld_info_pool *p = (struct dyld_info_pool *)arg;
    if ((p->bind_buf || p->lazy_buf) &&
        __atomic_exchange_n(&p->bind_claimed, 1, __ATOMIC_ACQ_REL) == 0) {
        if (p->wait_predl) {
            join_predl_async();
            if (g_predl_job.failed) {
                __atomic_store_n(&p->err, 1, __ATOMIC_RELAXED);
                return NULL;
            }
            for (int i = 0; i < p->ndylibs; i++) p->handles[i] = g_predl_job.handles[i];
        }
        if (p->bind_buf && apply_bind_stream(p->bind_buf, p->bind_size, 0, p->segs, p->nsegs, p->handles, p->ndylibs) != 0) {
            __atomic_store_n(&p->err, 1, __ATOMIC_RELAXED);
            return NULL;
        }
        if (p->lazy_buf && apply_bind_stream(p->lazy_buf, p->lazy_size, 1, p->segs, p->nsegs, p->handles, p->ndylibs) != 0) {
            __atomic_store_n(&p->err, 1, __ATOMIC_RELAXED);
            return NULL;
        }
    }
    for (;;) {
        int ci = __atomic_fetch_add(&p->next_ic, 1, __ATOMIC_RELAXED);
        if (ci >= p->nic) break;
        sys_icache_invalidate(p->ic_chunks[ci].addr, p->ic_chunks[ci].len);
    }
    return NULL;
}

static int do_bind_at(
    struct seg_info *segs, int nsegs, void **handles, int ndylibs,
    int seg_index, uint64_t seg_offset, uint8_t type,
    int lib_ordinal, const char *sym_name, uint8_t sym_flags, int64_t addend
) {
    if (type != BIND_TYPE_POINTER) return -1;
    if (seg_index < 0 || seg_index >= nsegs || segs[seg_index].is_pagezero) return -1;
    if (segs[seg_index].mapped_size < 8 || seg_offset > segs[seg_index].mapped_size - 8) return -1;
    uintptr_t addr = 0;
    if (resolve_symbol(handles, ndylibs, lib_ordinal, sym_name, (sym_flags & BIND_SYMBOL_FLAGS_WEAK_IMPORT) != 0, &addr) != 0) {
        return -1;
    }
    uint64_t val = (uint64_t)(addr + (uintptr_t)addend);
    memcpy((uint8_t *)(segs[seg_index].mapped_addr + seg_offset), &val, 8);
    return 0;
}

static int apply_bind_stream(
    const uint8_t *data, size_t size, int is_lazy,
    struct seg_info *segs, int nsegs, void **handles, int ndylibs
) {
    const uint8_t *p = data;
    const uint8_t *end = data + size;
    int lib_ordinal = 0;
    const char *sym_name = NULL;
    uint8_t sym_flags = 0;
    uint8_t type = BIND_TYPE_POINTER;
    int64_t addend = 0;
    int seg_index = 0;
    uint64_t seg_offset = 0;

    while (p < end) {
        uint8_t op = *p & BIND_OPCODE_MASK;
        uint8_t imm = *p & BIND_IMMEDIATE_MASK;
        p++;
        switch (op) {
        case BIND_OPCODE_DONE:
            if (!is_lazy) return 0;
            addend = 0;
            type = BIND_TYPE_POINTER;
            break;
        case BIND_OPCODE_SET_DYLIB_ORDINAL_IMM:
            lib_ordinal = imm;
            break;
        case BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB: {
            uint64_t v;
            if (read_uleb128(&p, end, &v) != 0) return -1;
            lib_ordinal = (int)v;
            break;
        }
        case BIND_OPCODE_SET_DYLIB_SPECIAL_IMM:
            lib_ordinal = (imm == 0) ? 0 : (int)(int8_t)(0xF0 | imm);
            break;
        case BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
            sym_flags = imm;
            sym_name = (const char *)p;
            while (p < end && *p != '\0') p++;
            if (p >= end) return -1;
            p++;
            break;
        case BIND_OPCODE_SET_TYPE_IMM:
            type = imm;
            break;
        case BIND_OPCODE_SET_ADDEND_SLEB:
            if (read_sleb128(&p, end, &addend) != 0) return -1;
            break;
        case BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB:
            seg_index = imm;
            if (read_uleb128(&p, end, &seg_offset) != 0) return -1;
            break;
        case BIND_OPCODE_ADD_ADDR_ULEB: {
            uint64_t delta;
            if (read_uleb128(&p, end, &delta) != 0) return -1;
            seg_offset += delta;
            break;
        }
        case BIND_OPCODE_DO_BIND:
            if (do_bind_at(segs, nsegs, handles, ndylibs, seg_index, seg_offset, type, lib_ordinal, sym_name, sym_flags, addend) != 0) return -1;
            seg_offset += 8;
            break;
        case BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB: {
            uint64_t delta;
            if (do_bind_at(segs, nsegs, handles, ndylibs, seg_index, seg_offset, type, lib_ordinal, sym_name, sym_flags, addend) != 0) return -1;
            if (read_uleb128(&p, end, &delta) != 0) return -1;
            seg_offset += 8 + delta;
            break;
        }
        case BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED:
            if (do_bind_at(segs, nsegs, handles, ndylibs, seg_index, seg_offset, type, lib_ordinal, sym_name, sym_flags, addend) != 0) return -1;
            seg_offset += 8 + (uint64_t)imm * 8;
            break;
        case BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB: {
            uint64_t count, skip;
            if (read_uleb128(&p, end, &count) != 0) return -1;
            if (read_uleb128(&p, end, &skip) != 0) return -1;
            if (skip > UINT64_MAX - 8) return -1;
            for (uint64_t i = 0; i < count; i++) {
                if (do_bind_at(segs, nsegs, handles, ndylibs, seg_index, seg_offset, type, lib_ordinal, sym_name, sym_flags, addend) != 0) return -1;
                if (seg_offset > UINT64_MAX - (8 + skip)) {
                    if (i + 1 < count) return -1;
                    break;
                }
                seg_offset += 8 + skip;
            }
            break;
        }
        default:
            return -1;
        }
    }
    return 0;
}

struct fixup_seg_desc {
    const struct dyld_chained_starts_in_segment *ss;
    uint32_t page_base;
    uint16_t page_count;
};

struct fixup_ic_chunk {
    void  *addr;
    size_t len;
};

struct fixup_pool {
    struct fixup_seg_desc segs[MAX_SEGS];
    int                   nsegs;
    uint32_t              total_pages;
    uint32_t              next_page;
    struct fixup_ic_chunk ic_chunks[64];
    int                   nic;
    int                   next_ic;
    uintptr_t             base_addr;
    size_t                span;
    int64_t               slide;
    const uintptr_t      *imports;
    uint32_t              imports_count;
    int                   err;
};

static int apply_fixup_page(
    const struct dyld_chained_starts_in_segment *ss, uint16_t pg,
    uintptr_t base_addr, size_t span, int64_t slide,
    const uintptr_t *imports, uint32_t imports_count
) {
    uint16_t start = ss->page_start[pg];
    if (start == DYLD_CHAINED_PTR_START_NONE) return 0;
    if (start & DYLD_CHAINED_PTR_START_MULTI) return -1;

    uint64_t rel = ss->segment_offset + (uint64_t)pg * ss->page_size + start;
    int is_off = (ss->pointer_format == DYLD_CHAINED_PTR_64_OFFSET);
    for (;;) {
        if (__builtin_expect(span < 8 || rel > span - 8, 0)) return -1;
        uint8_t *loc = (uint8_t *)(base_addr + rel);
        uint64_t raw;
        memcpy(&raw, loc, 8);
        uint64_t is_bind = raw >> 63;
        uint64_t next = (raw >> 51) & 0xFFFULL;
        uint64_t out_val;
        if (__builtin_expect(is_bind != 0, 0)) {
            uint32_t ord = (uint32_t)(raw & 0xFFFFFFULL);
            uint64_t add = (raw >> 24) & 0xFFULL;
            if (__builtin_expect(ord >= imports_count, 0)) return -1;
            out_val = (uint64_t)(imports[ord] + add);
        } else {
            uint64_t target = raw & 0xFFFFFFFFFULL;
            uint64_t high8 = (raw >> 36) & 0xFFULL;
            if (is_off) {
                out_val = ((uint64_t)base_addr + target) | (high8 << 56);
            } else {
                out_val = (uint64_t)((int64_t)target + slide) | (high8 << 56);
            }
        }
        memcpy(loc, &out_val, 8);
        if (next == 0) break;
        rel += next * 4;
    }
    return 0;
}

static void *fixup_pool_worker(void *arg) {
    struct fixup_pool *p = (struct fixup_pool *)arg;
    /* 1. Process parallel icache invalidation chunks first (short & cache-local). */
    for (;;) {
        int ci = __atomic_fetch_add(&p->next_ic, 1, __ATOMIC_RELAXED);
        if (ci >= p->nic) break;
        sys_icache_invalidate(p->ic_chunks[ci].addr, p->ic_chunks[ci].len);
    }
    /* 2. Process chained fixup pages in batches of 16. */
    for (;;) {
        if (__atomic_load_n(&p->err, __ATOMIC_RELAXED)) break;
        uint32_t start_pg = __atomic_fetch_add(&p->next_page, 16u, __ATOMIC_RELAXED);
        if (start_pg >= p->total_pages) break;
        uint32_t end_pg = start_pg + 16u;
        if (end_pg > p->total_pages) end_pg = p->total_pages;
        for (uint32_t g = start_pg; g < end_pg; g++) {
            for (int si = 0; si < p->nsegs; si++) {
                uint32_t b = p->segs[si].page_base;
                if (g >= b && g < b + p->segs[si].page_count) {
                    if (apply_fixup_page(p->segs[si].ss, (uint16_t)(g - b),
                                         p->base_addr, p->span, p->slide,
                                         p->imports, p->imports_count) != 0) {
                        __atomic_store_n(&p->err, 1, __ATOMIC_RELAXED);
                        return NULL;
                    }
                    break;
                }
            }
        }
    }
    return NULL;
}

static int apply_chained_fixups(
    const uint8_t *data, size_t size,
    uintptr_t base_addr, size_t span, int64_t slide,
    void **handles, int ndylibs,
    void *ic_addr, size_t ic_len
) {
    if (size < sizeof(struct dyld_chained_fixups_header)) return -1;
    const struct dyld_chained_fixups_header *hdr = (const struct dyld_chained_fixups_header *)data;
    if (hdr->fixups_version != 0 || hdr->symbols_format != 0) return -1;
    if (hdr->starts_offset >= size || hdr->imports_offset > size || hdr->symbols_offset > size) return -1;

    uintptr_t stack_imports[256];
    uintptr_t *imports = NULL;
    int imports_alloc = 0;
    if (hdr->imports_count > 0) {
        if (hdr->imports_count <= 256) {
            imports = stack_imports;
        } else {
            imports = calloc(hdr->imports_count, sizeof(uintptr_t));
            if (!imports) return -1;
            imports_alloc = 1;
        }
    }

    const uint8_t *imp_base = data + hdr->imports_offset;
    const char *sym_base = (const char *)(data + hdr->symbols_offset);
    size_t sym_max = size - hdr->symbols_offset;

    for (uint32_t i = 0; i < hdr->imports_count; i++) {
        int lib_ordinal = 0;
        int weak = 0;
        uint32_t name_off = 0;
        int64_t addend = 0;

        if (hdr->imports_format == DYLD_CHAINED_IMPORT) {
            if (hdr->imports_offset + (size_t)(i + 1) * sizeof(struct dyld_chained_import) > size) goto fail;
            const struct dyld_chained_import *imp = &((const struct dyld_chained_import *)imp_base)[i];
            lib_ordinal = (int)(int8_t)imp->lib_ordinal;
            weak = (int)imp->weak_import;
            name_off = imp->name_offset;
        } else if (hdr->imports_format == DYLD_CHAINED_IMPORT_ADDEND) {
            if (hdr->imports_offset + (size_t)(i + 1) * sizeof(struct dyld_chained_import_addend) > size) goto fail;
            const struct dyld_chained_import_addend *imp = &((const struct dyld_chained_import_addend *)imp_base)[i];
            lib_ordinal = (int)(int8_t)imp->lib_ordinal;
            weak = (int)imp->weak_import;
            name_off = imp->name_offset;
            addend = imp->addend;
        } else if (hdr->imports_format == DYLD_CHAINED_IMPORT_ADDEND64) {
            if (hdr->imports_offset + (size_t)(i + 1) * sizeof(struct dyld_chained_import_addend64) > size) goto fail;
            const struct dyld_chained_import_addend64 *imp = &((const struct dyld_chained_import_addend64 *)imp_base)[i];
            lib_ordinal = (int)(int16_t)imp->lib_ordinal;
            weak = (int)imp->weak_import;
            name_off = (uint32_t)imp->name_offset;
            addend = (int64_t)imp->addend;
        } else {
            goto fail;
        }
        if (name_off >= sym_max || !memchr(sym_base + name_off, '\0', sym_max - name_off)) goto fail;
        uintptr_t addr = 0;
        if (resolve_symbol(handles, ndylibs, lib_ordinal, sym_base + name_off, weak, &addr) != 0) goto fail;
        imports[i] = addr + (uintptr_t)addend;
    }

    const uint8_t *starts_base = data + hdr->starts_offset;
    size_t starts_avail = size - hdr->starts_offset;
    if (starts_avail < sizeof(struct dyld_chained_starts_in_image)) goto fail;
    const struct dyld_chained_starts_in_image *img_starts = (const struct dyld_chained_starts_in_image *)starts_base;
    if (sizeof(uint32_t) + (size_t)img_starts->seg_count * sizeof(uint32_t) > starts_avail) goto fail;

    struct fixup_pool pool;
    memset(&pool, 0, sizeof(pool));
    pool.base_addr = base_addr;
    pool.span = span;
    pool.slide = slide;
    pool.imports = imports;
    pool.imports_count = hdr->imports_count;

    for (uint32_t s = 0; s < img_starts->seg_count; s++) {
        uint32_t seg_off = img_starts->seg_info_offset[s];
        if (seg_off == 0) continue;
        if (seg_off + sizeof(struct dyld_chained_starts_in_segment) > starts_avail) goto fail;
        const struct dyld_chained_starts_in_segment *ss = (const struct dyld_chained_starts_in_segment *)(starts_base + seg_off);
        if (ss->pointer_format != DYLD_CHAINED_PTR_64 && ss->pointer_format != DYLD_CHAINED_PTR_64_OFFSET) {
            goto fail;
        }
        if (seg_off + offsetof(struct dyld_chained_starts_in_segment, page_start) + (size_t)ss->page_count * sizeof(uint16_t) > starts_avail) {
            goto fail;
        }
        if (ss->page_count > 0 && pool.nsegs < MAX_SEGS) {
            pool.segs[pool.nsegs].ss = ss;
            pool.segs[pool.nsegs].page_base = pool.total_pages;
            pool.segs[pool.nsegs].page_count = ss->page_count;
            pool.nsegs++;
            pool.total_pages += ss->page_count;
        }
    }

    if (ic_addr && ic_len > 0) {
        size_t chunk_sz = 512u * 1024u;
        size_t off = 0;
        while (off < ic_len && pool.nic < 64) {
            size_t take = ic_len - off;
            if (take > chunk_sz && pool.nic + 1 < 64) take = chunk_sz;
            pool.ic_chunks[pool.nic].addr = (uint8_t *)ic_addr + off;
            pool.ic_chunks[pool.nic].len = take;
            pool.nic++;
            off += take;
        }
    }

    int nw = 0;
    if (pool.total_pages >= 64u || pool.nic >= 4) {
        nw = (int)(pool.total_pages / 32u) + (pool.nic / 2);
        if (nw > 8) nw = 8;
        if (nw < 2) nw = 2;
        long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
        if (ncpu > 0 && nw > (int)ncpu) nw = (int)ncpu;
    }

    if (nw > 1) {
        pthread_t threads[8];
        int spawned[8];
        pthread_attr_t pattr;
        int has_pattr = (pthread_attr_init(&pattr) == 0);
        if (has_pattr) {
            pthread_attr_set_qos_class_np(&pattr, QOS_CLASS_USER_INTERACTIVE, 0);
            pthread_attr_setstacksize(&pattr, 65536);
        }
        for (int i = 1; i < nw; i++) {
            spawned[i] = (pthread_create(&threads[i], has_pattr ? &pattr : NULL, fixup_pool_worker, &pool) == 0);
        }
        if (has_pattr) pthread_attr_destroy(&pattr);
        fixup_pool_worker(&pool);
        for (int i = 1; i < nw; i++) {
            if (spawned[i]) pthread_join(threads[i], NULL);
        }
    } else {
        fixup_pool_worker(&pool);
    }

    if (imports_alloc) free(imports);
    return pool.err ? -1 : 0;

fail:
    if (imports_alloc) free(imports);
    return -1;
}

static const uint8_t *locate_linkedit_slice(
    struct seg_info *segs, int nsegs, uint32_t fileoff, uint32_t filesize,
    const struct payload_src *src, uint8_t **allocated
) {
    *allocated = NULL;
    if (filesize == 0) return NULL;
    if ((uint64_t)fileoff + (uint64_t)filesize > src->len) return NULL;

    for (int i = 0; i < nsegs; i++) {
        if (segs[i].is_pagezero || segs[i].mapped_size == 0) continue;
        if ((uint64_t)fileoff >= segs[i].fileoff &&
            (uint64_t)fileoff + (uint64_t)filesize <= segs[i].fileoff + segs[i].filesize) {
            return (const uint8_t *)(segs[i].mapped_addr + ((uint64_t)fileoff - segs[i].fileoff));
        }
    }
    if (src->mem) {
        return src->mem + fileoff;
    }
    uint8_t *buf = malloc(filesize);
    if (!buf) return NULL;
    if (src_read(src, buf, filesize, fileoff) != 0) {
        free(buf);
        return NULL;
    }
    *allocated = buf;
    return buf;
}

#if defined(__x86_64__)
__attribute__((noreturn, noinline))
static void jump_unixthread_x86_64(uintptr_t entry, int argc, char **vec, size_t nptrs) {
    size_t words = 1 + nptrs;
    size_t bytes = ((words * sizeof(uint64_t)) + 15) & ~(size_t)15;
    uint64_t *frame = (uint64_t *)__builtin_alloca(bytes);
    frame[0] = (uint64_t)(uint32_t)argc;
    for (size_t i = 0; i < nptrs; i++) {
        frame[1 + i] = (uint64_t)(uintptr_t)vec[i];
    }
    __asm__ volatile(
        "mov %0, %%rsp\n"
        "xor %%rbp, %%rbp\n"
        "jmp *%1\n"
        :
        : "S"(frame), "a"(entry)
        : "memory"
    );
    __builtin_unreachable();
}
#endif

/*
 * Decompress a Zstd payload (single-frame or multi-frame parallel, with optional
 * raw or Zstd-compressed base dictionary and optional ARM64 BCJ post-filter)
 * directly into an anonymous mmap buffer of size e->raw.
 * Returns MAP_FAILED on error.
 */
#ifdef GOAPE_USE_CAPE
#define MAX_ZSTD_THREADS 32
#define MAX_CAPE_WORKERS 16
#else
#define MAX_ZSTD_THREADS 4
#endif
#ifdef GOAPE_USE_LZMA
static struct goape_lzma_state g_lzma_state[MAX_ZSTD_THREADS] __attribute__((aligned(64)));
#elif defined(GOAPE_USE_CAPE)
/* CAPE decoder states are dynamically mmap'd per decode call to keep static BSS zero. */
#else
static uint8_t g_dctx_buf[MAX_ZSTD_THREADS][196608] __attribute__((aligned(64)));
#endif

struct zstd_frame_job {
    const uint8_t *src;
    size_t         src_len;
    uint8_t       *dst;
    size_t         dst_len;
    size_t         dst_off;
    uint8_t       *final_out;
    size_t         final_out_len;
    const uint8_t *dict;
    size_t         dict_len;
    int            bcj_arm64;
    int            exdiff;
#ifdef GOAPE_USE_LZMA
    struct goape_lzma_state *lzma_st;
    uint8_t        lzma_prop;
#elif defined(GOAPE_USE_CAPE)
    struct goape_cape_state *cape_st;
    size_t         ex_out_off;
    size_t         ex_out_len;
    int            ex_fused;
    size_t         wave_dict_end;
#else
    uint8_t       *dctx_buf;
    size_t         dctx_buf_sz;
#endif
    size_t         written;
    int            ok;
};

static void *zstd_frame_worker(void *arg) {
    struct zstd_frame_job *j = (struct zstd_frame_job *)arg;
#ifdef GOAPE_USE_LZMA
    if (goape_lzma1_decode(j->lzma_st, j->dst, j->dst_len, j->src, j->src_len, j->lzma_prop) != 0) {
        j->ok = 0;
        return NULL;
    }
#elif defined(GOAPE_USE_CAPE)
    if (j->dst_len > 0) {
        const uint8_t *d = j->exdiff ? NULL : j->dict;
        size_t dl = j->exdiff ? 0 : j->dict_len;
        if (goape_cape_decode_frame(j->cape_st, d, dl, j->dst, j->dst_len, j->src, j->src_len) != 0) {
            j->ok = 0;
            return NULL;
        }
    }
    if (j->exdiff && j->ex_fused) {
        if (j->dst_len < GOAPE_GXDF_HDR_SIZE ||
            goape_rd32_le(j->dst + 4) != j->ex_out_off ||
            goape_rd32_le(j->dst + 8) != j->ex_out_len) {
            j->ok = 0;
            return NULL;
        }
        size_t w = 0;
        if (goape_exdiff_apply_chunk(j->final_out, j->final_out_len, j->dict, j->dict_len,
                                     j->dst, j->dst_len, j->bcj_arm64, &w) != 0 ||
            w != j->ex_out_len) {
            j->ok = 0;
            return NULL;
        }
        j->written = w;
    }
#else
    ZSTD_DCtx *dctx = ZSTD_initStaticDCtx(j->dctx_buf, j->dctx_buf_sz);
    if (!dctx) {
        j->ok = 0;
        return NULL;
    }
    ZSTD_DCtx_setParameter(dctx, ZSTD_d_windowLogMax, 28);
    size_t rn;
    if (!j->exdiff && j->dict && j->dict_len > 0) {
        rn = ZSTD_decompress_usingDict(dctx, j->dst, j->dst_len, j->src, j->src_len, j->dict, j->dict_len);
    } else {
        rn = ZSTD_decompressDCtx(dctx, j->dst, j->dst_len, j->src, j->src_len);
    }
    if (ZSTD_isError(rn) || rn != j->dst_len) {
        j->ok = 0;
        return NULL;
    }
#endif
    if (!j->exdiff && j->bcj_arm64 != GOAPE_BCJ_NONE) {
        goape_bcj_decode_isa_at(j->dst, j->dst_len, j->dst_off, j->bcj_arm64);
    }
    j->ok = 1;
    return NULL;
}

static size_t g_gopcln_fileoff = (size_t)-1;
static size_t g_gopcln_filesz = 0;
static int    g_gopcln_pctab_done = 0;
static int    g_gopcln_meta_done = 0;

#ifdef GOAPE_USE_CAPE
/* Scan Mach-O Frame 0 header for __gopclntab offset/size BEFORE dlopen() so worker
 * threads can start gopcln decode as soon as the __gopclntab frames complete! */
static void scan_macho_gopcln(const uint8_t *buf, size_t len) {
    if (len < sizeof(struct mach_header_64)) return;
    struct mach_header_64 mh;
    memcpy(&mh, buf, sizeof(mh));
    if (mh.magic != MH_MAGIC_64 || mh.cputype != HOST_CPU_TYPE ||
        mh.filetype != MH_EXECUTE || (mh.flags & MH_PIE) == 0 ||
        mh.sizeofcmds == 0 || mh.sizeofcmds > 1024 * 1024 ||
        sizeof(mh) + (uint64_t)mh.sizeofcmds > len) {
        return;
    }
    const uint8_t *cur = buf + sizeof(mh);
    const uint8_t *end = cur + mh.sizeofcmds;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        if (cur + sizeof(struct load_command) > end) break;
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmdsize < sizeof(struct load_command) || cur + lc->cmdsize > end) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)cur;
            if (sizeof(struct segment_command_64) + (size_t)sc->nsects * sizeof(struct section_64) <= lc->cmdsize) {
                const struct section_64 *secs = (const struct section_64 *)(sc + 1);
                for (uint32_t s = 0; s < sc->nsects; s++) {
                    if (strncmp(secs[s].sectname, "__gopclntab", 16) == 0 && secs[s].offset > 0 && secs[s].size >= 128) {
                        g_gopcln_fileoff = (size_t)secs[s].offset;
                        g_gopcln_filesz = (size_t)secs[s].size;
                        return;
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
}
#endif

/* Background async dlopen() for non-libSystem Mach-O dylibs (e.g. Security/CoreFoundation):
 * spawned right after Frame 0 decodes so dlopen() overlaps with BOTH Frames 1..N decompression
 * AND exec_macho_in_memory's memmove / mprotect(__TEXT, RX) / parallel icache / rebase! */
static void *predl_async_worker(void *arg) {
    struct predl_job *j = (struct predl_job *)arg;
    for (int i = 0; i < j->ndylibs; i++) {
        if (strcmp(j->paths[i], "/usr/lib/libSystem.B.dylib") == 0) {
            j->handles[i] = RTLD_DEFAULT;
            continue;
        }
        void *h = dlopen(j->paths[i], RTLD_LAZY | RTLD_NOLOAD);
        if (!h) {
            h = dlopen(j->paths[i], RTLD_LAZY | RTLD_GLOBAL);
        }
        if (!h && !j->weak[i]) {
            j->failed = 1;
            return NULL;
        }
        j->handles[i] = h;
    }
    return NULL;
}

static void start_predl_macho_dylibs(const uint8_t *buf, size_t len) {
    join_predl_async();
    g_predl_valid = 0;
    if (len < sizeof(struct mach_header_64)) return;
    struct mach_header_64 mh;
    memcpy(&mh, buf, sizeof(mh));
    if (mh.magic != MH_MAGIC_64 || mh.cputype != HOST_CPU_TYPE ||
        mh.filetype != MH_EXECUTE || (mh.flags & MH_PIE) == 0 ||
        mh.sizeofcmds == 0 || mh.sizeofcmds > 1024 * 1024 ||
        sizeof(mh) + (uint64_t)mh.sizeofcmds > len) {
        return;
    }
    g_predl_job.ndylibs = 0;
    g_predl_job.failed = 0;
    int has_ext = 0;
    const uint8_t *cur = buf + sizeof(mh);
    const uint8_t *end = cur + mh.sizeofcmds;
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        if (cur + sizeof(struct load_command) > end) break;
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmdsize < sizeof(struct load_command) || cur + lc->cmdsize > end) break;
        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB ||
            lc->cmd == LC_REEXPORT_DYLIB || lc->cmd == LC_LAZY_LOAD_DYLIB) {
            if (lc->cmdsize >= sizeof(struct dylib_command) && g_predl_job.ndylibs < MAX_DYLIBS) {
                const struct dylib_command *dc = (const struct dylib_command *)cur;
                uint32_t noff = dc->dylib.name.offset;
                if (noff < lc->cmdsize) {
                    const char *name = (const char *)(cur + noff);
                    const void *nul = memchr(name, '\0', lc->cmdsize - noff);
                    if (nul) {
                        size_t nlen = (size_t)((const char *)nul - name);
                        if (nlen >= sizeof(g_predl_job.paths[0])) return;
                        int idx = g_predl_job.ndylibs++;
                        memcpy(g_predl_job.paths[idx], name, nlen + 1);
                        g_predl_job.weak[idx] = (lc->cmd == LC_LOAD_WEAK_DYLIB);
                        g_predl_job.handles[idx] = NULL;
                        if (strcmp(name, "/usr/lib/libSystem.B.dylib") != 0) has_ext = 1;
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
    if (!has_ext) return;
    pthread_attr_t pattr;
    int has_pattr = (pthread_attr_init(&pattr) == 0);
    if (has_pattr) {
        pthread_attr_set_qos_class_np(&pattr, QOS_CLASS_USER_INTERACTIVE, 0);
        pthread_attr_setstacksize(&pattr, 65536);
    }
    if (pthread_create(&g_predl_thread, has_pattr ? &pattr : NULL, predl_async_worker, &g_predl_job) == 0) {
        g_predl_active = 1;
        g_predl_valid = 1;
    }
    if (has_pattr) pthread_attr_destroy(&pattr);
}

struct pctab_async_job {
    uint8_t *buf;
    size_t   len;
    size_t   gidx;
    uint8_t *scratch;
    size_t   scratch_len;
    int      scratch_alloc;
};

static pthread_t g_pctab_thread;
static int       g_pctab_active = 0;
static struct pctab_async_job g_pctab_job;
static size_t    g_pctab_range_start = 0;
static size_t    g_pctab_range_end = 0;

static void *pctab_async_worker(void *arg) {
    struct pctab_async_job *j = (struct pctab_async_job *)arg;
    goape_gopcln_decode_pctab_at(j->buf, j->len, j->gidx, j->scratch, j->scratch_len);
    return NULL;
}

#ifdef GOAPE_USE_CAPE
/* Static BSS: zero bytes on disk, zero mmap/munmap syscalls on startup! */
static struct goape_cape_state g_cape_states[MAX_CAPE_WORKERS] __attribute__((aligned(64)));
#endif

static void release_cape_states(void) {
}

static void join_pctab_async(void) {
    if (g_pctab_active) {
        pthread_join(g_pctab_thread, NULL);
        if (g_pctab_job.scratch_alloc && g_pctab_job.scratch) {
            free(g_pctab_job.scratch);
            g_pctab_job.scratch = NULL;
            g_pctab_job.scratch_alloc = 0;
        }
        g_pctab_active = 0;
        g_pctab_range_start = 0;
        g_pctab_range_end = 0;
    }
    release_cape_states();
}

#ifdef GOAPE_USE_CAPE
struct cape_work_pool {
    struct zstd_frame_job *jobs;
    int                    nframes;
    int                    next_idx;
    uint8_t               *out_buf;
    size_t                 out_len;
    int                    want_gopcln;
    uint32_t               done_mask;
    uint32_t               w1_mask;
    uint32_t               all_mask;
    uint32_t               gopcln_mask;
    size_t                 gopcln_idx;
    int                    gopcln_ready;
    int                    predl_done;
    int                    gopcln_claimed;
    int                    pctab_done;
    int                    meta_done;
};

struct cape_worker_arg {
    struct cape_work_pool   *pool;
    struct goape_cape_state *st;
};

static void try_inpool_gopcln(struct cape_work_pool *pool, struct goape_cape_state *st) {
    if (!pool->want_gopcln) return;
    if (!__atomic_load_n(&pool->gopcln_ready, __ATOMIC_ACQUIRE)) return;
    uint32_t mask = pool->gopcln_mask;
    uint32_t done = __atomic_load_n(&pool->done_mask, __ATOMIC_ACQUIRE);
    if (mask == 0 || (done & mask) != mask) return;
    int still_busy = ((done & pool->all_mask) != pool->all_mask) ||
                     !__atomic_load_n(&pool->predl_done, __ATOMIC_ACQUIRE);
    if (!still_busy) return;

    size_t gidx = pool->gopcln_idx;
    if (gidx + 128 > pool->out_len || goape_rd32_le(pool->out_buf + gidx) != 0xfffffff1u) return;

    if (__atomic_exchange_n(&pool->gopcln_claimed, 1, __ATOMIC_ACQ_REL) == 0) {
        size_t sc_len = goape_gopcln_scratch_len_at(pool->out_buf, pool->out_len, gidx);
        if (sc_len > 0) {
            uint8_t *sc = (sc_len <= sizeof(*st)) ? (uint8_t *)st : (uint8_t *)malloc(sc_len);
            if (sc) {
                goape_gopcln_decode_meta_at(pool->out_buf, pool->out_len, gidx, sc, sc_len);
                if (sc != (uint8_t *)st) free(sc);
                __atomic_store_n(&pool->meta_done, 1, __ATOMIC_RELEASE);
            }
        } else {
            __atomic_store_n(&pool->meta_done, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&pool->pctab_done, 1, __ATOMIC_RELEASE);
        }
    }
}

static void *cape_pool_worker(void *arg) {
    struct cape_worker_arg *wa = (struct cape_worker_arg *)arg;
    struct cape_work_pool *pool = wa->pool;
    for (;;) {
        int idx = __atomic_fetch_add(&pool->next_idx, 1, __ATOMIC_RELAXED);
        if (idx >= pool->nframes) break;
        if (pool->jobs[idx].wave_dict_end > 0) {
            uint32_t w1m = pool->w1_mask;
            while ((__atomic_load_n(&pool->done_mask, __ATOMIC_ACQUIRE) & w1m) != w1m) {
                sched_yield();
            }
        }
        pool->jobs[idx].cape_st = wa->st;
        zstd_frame_worker(&pool->jobs[idx]);
        if (pool->jobs[idx].ok && idx < 32) {
            __atomic_fetch_or(&pool->done_mask, (1u << (unsigned)idx), __ATOMIC_RELEASE);
        }
    }
    try_inpool_gopcln(pool, wa->st);
    return NULL;
}

static void run_cape_pool(struct zstd_frame_job *jobs, int nframes, struct goape_cape_state *states, int overlap_dlopen, int want_gopcln, uint8_t *out_buf, size_t out_len) {
    int nworkers = (nframes < MAX_CAPE_WORKERS) ? nframes : MAX_CAPE_WORKERS;
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu > 0 && nworkers > (int)ncpu) nworkers = (int)ncpu;
    if (nworkers < 1) nworkers = 1;
    struct cape_work_pool pool;
    memset(&pool, 0, sizeof(pool));
    pool.jobs = jobs;
    pool.nframes = nframes;
    pool.next_idx = overlap_dlopen ? 1 : 0;
    pool.out_buf = out_buf;
    pool.out_len = out_len;
    pool.want_gopcln = want_gopcln;
    pool.all_mask = (nframes >= 32) ? 0xFFFFFFFFu : ((1u << (unsigned)nframes) - 1u);
    uint32_t w1m = 0;
    for (int i = 0; i < nframes && i < 32; i++) {
        if (jobs[i].wave_dict_end == 0) w1m |= (1u << (unsigned)i);
    }
    pool.w1_mask = w1m;
    pool.predl_done = overlap_dlopen ? 0 : 1;
    struct cape_worker_arg wargs[MAX_CAPE_WORKERS];
    for (int i = 0; i < nworkers; i++) {
        wargs[i].pool = &pool;
        wargs[i].st = &states[i];
    }
    if (nworkers == 1) {
        pool.next_idx = 0;
        cape_pool_worker(&wargs[0]);
        return;
    }
    pthread_t threads[MAX_CAPE_WORKERS];
    int spawned[MAX_CAPE_WORKERS];
    pthread_attr_t pattr;
    int has_pattr = (pthread_attr_init(&pattr) == 0);
    if (has_pattr) {
        pthread_attr_set_qos_class_np(&pattr, QOS_CLASS_USER_INTERACTIVE, 0);
        pthread_attr_setstacksize(&pattr, 65536);
    }
    for (int i = 1; i < nworkers; i++) {
        spawned[i] = (pthread_create(&threads[i], has_pattr ? &pattr : NULL, cape_pool_worker, &wargs[i]) == 0);
    }
    if (has_pattr) pthread_attr_destroy(&pattr);
    if (overlap_dlopen) {
        /* Main thread decodes Frame 0 first, publishes __gopclntab frame mask so idle workers
         * start gopcln decode while dlopen() & remaining frames run, then pre-loads dylibs! */
        jobs[0].cape_st = wargs[0].st;
        zstd_frame_worker(&jobs[0]);
        if (jobs[0].ok) {
            __atomic_fetch_or(&pool.done_mask, 1u, __ATOMIC_RELEASE);
            if (jobs[0].dst && jobs[0].dst_len >= sizeof(struct mach_header_64)) {
                if (want_gopcln) {
                    scan_macho_gopcln(jobs[0].dst, jobs[0].dst_len);
                    if (g_gopcln_fileoff != (size_t)-1 && g_gopcln_filesz >= 128 &&
                        g_gopcln_fileoff + g_gopcln_filesz <= out_len) {
                        uint32_t gmask = 0;
                        size_t gs = g_gopcln_fileoff;
                        size_t ge = g_gopcln_fileoff + g_gopcln_filesz;
                        for (int i = 0; i < nframes && i < 32; i++) {
                            size_t fs = jobs[i].dst_off;
                            size_t fe = fs + jobs[i].dst_len;
                            if (!(fe <= gs || fs >= ge)) gmask |= (1u << (unsigned)i);
                        }
                        if (gmask != 0) {
                            pool.gopcln_idx = g_gopcln_fileoff;
                            pool.gopcln_mask = gmask;
                            __atomic_store_n(&pool.gopcln_ready, 1, __ATOMIC_RELEASE);
                        }
                    }
                }
                start_predl_macho_dylibs(jobs[0].dst, jobs[0].dst_len);
            }
        }
        __atomic_store_n(&pool.predl_done, 1, __ATOMIC_RELEASE);
    }
    cape_pool_worker(&wargs[0]);
    for (int i = 1; i < nworkers; i++) {
        if (spawned[i]) pthread_join(threads[i], NULL);
    }
    if (pool.pctab_done) g_gopcln_pctab_done = 1;
    if (pool.meta_done) g_gopcln_meta_done = 1;
}
#endif

static size_t g_last_decomp_cap = 0;

static int decompress_zstd_buf(
    uint8_t *out, size_t out_len,
    const uint8_t *src, size_t src_len,
    const uint8_t *dict, size_t dict_len,
    int bcj_kind, int exdiff, int want_gopcln
) {
    (void)want_gopcln;
    struct zstd_frame_job jobs[MAX_ZSTD_THREADS];
    int nframes = 0;
    size_t sp = 0, dp = 0;
    size_t max_exdiff = (out_len < (256u << 20)) ? (out_len * 2 + (64u << 20)) : (512u << 20);
    if (max_exdiff > (512u << 20)) max_exdiff = (512u << 20);

#ifdef GOAPE_USE_LZMA
    if (src_len < GOAPE_GLZM_HDR_SIZE || goape_rd32_le(src) != GOAPE_GLZM_MAGIC) return -1;
    uint32_t nf = goape_rd32_le(src + 4);
    if (nf == 0 || nf > MAX_ZSTD_THREADS) return -1;
    size_t data_off = GOAPE_GLZM_HDR_SIZE + (size_t)nf * GOAPE_GLZM_ENT_SIZE;
    if (data_off > src_len) return -1;
    sp = data_off;
    for (uint32_t i = 0; i < nf; i++) {
        const uint8_t *ent = src + GOAPE_GLZM_HDR_SIZE + (size_t)i * GOAPE_GLZM_ENT_SIZE;
        size_t cl = goape_rd32_le(ent + 0);
        size_t rl = goape_rd32_le(ent + 4);
        uint8_t pr = (uint8_t)goape_rd32_le(ent + 8);
        size_t cap = exdiff ? max_exdiff : out_len;
        if (cl < 5 || cl > src_len - sp || rl > cap - dp) return -1;
        jobs[i].src = src + sp;
        jobs[i].src_len = cl;
        jobs[i].dst = NULL;
        jobs[i].dst_len = rl;
        jobs[i].dst_off = dp;
        jobs[i].final_out = out;
        jobs[i].final_out_len = out_len;
        jobs[i].dict = dict;
        jobs[i].dict_len = dict_len;
        jobs[i].bcj_arm64 = bcj_kind;
        jobs[i].exdiff = exdiff;
        jobs[i].lzma_st = &g_lzma_state[i];
        jobs[i].lzma_prop = pr;
        jobs[i].written = 0;
        jobs[i].ok = 0;
        sp += cl;
        dp += rl;
    }
    nframes = (int)nf;
    if (sp != src_len) return -1;
#elif defined(GOAPE_USE_CAPE)
    if (exdiff && dict && dict_len > 0) {
        size_t gneed = 0;
        int gpr = goape_grlc_probe(src, src_len, &gneed);
        if (gpr < 0) return -1;
        if (gpr > 0) {
            uint8_t *gsc = (uint8_t *)malloc(gneed);
            if (!gsc) return -1;
            int grc = goape_grlc_apply(&g_cape_states[0], &src, &src_len, (uint8_t *)(uintptr_t)dict, dict_len, gsc, gneed);
            free(gsc);
            if (grc < 0) return -1;
        }
    }
    if (src_len < GOAPE_CAPE_HDR_SIZE || goape_rd32_le(src) != GOAPE_CAPE_MAGIC) return -1;
    uint32_t nf = goape_rd32_le(src + 4);
    if (nf == 0 || nf > MAX_ZSTD_THREADS) return -1;
    size_t data_off = GOAPE_CAPE_HDR_SIZE + (size_t)nf * GOAPE_CAPE_ENT_SIZE;
    if (data_off > src_len) return -1;
    struct goape_cape_state *cape_states = g_cape_states;
    int has_wave2 = 0;
    sp = data_off;
    for (uint32_t i = 0; i < nf; i++) {
        const uint8_t *ent = src + GOAPE_CAPE_HDR_SIZE + (size_t)i * GOAPE_CAPE_ENT_SIZE;
        size_t cl = goape_rd32_le(ent + 0);
        size_t rl = goape_rd32_le(ent + 4);
        uint32_t aux = goape_rd32_le(ent + 8);
        size_t cap = exdiff ? max_exdiff : out_len;
        if (cl > src_len - sp || rl > cap - dp || (rl > 0 && cl == 0)) {
            return -1;
        }
        jobs[i].src = src + sp;
        jobs[i].src_len = cl;
        jobs[i].dst = NULL;
        jobs[i].dst_len = rl;
        jobs[i].dst_off = dp;
        jobs[i].final_out = out;
        jobs[i].final_out_len = out_len;
        jobs[i].dict = dict;
        jobs[i].dict_len = dict_len;
        jobs[i].bcj_arm64 = bcj_kind;
        jobs[i].exdiff = exdiff;
        jobs[i].cape_st = NULL;
        jobs[i].ex_out_off = aux;
        jobs[i].ex_out_len = 0;
        jobs[i].ex_fused = 0;
        jobs[i].wave_dict_end = 0;
        if (!exdiff && (aux & GOAPE_CAPE_WAVE_DICT_FLAG)) {
            size_t wde = (size_t)(aux & ~GOAPE_CAPE_WAVE_DICT_FLAG);
            if (wde > dp) return -1;
            jobs[i].wave_dict_end = wde;
            jobs[i].dict = out;
            jobs[i].dict_len = wde;
            has_wave2 = 1;
        }
        jobs[i].written = 0;
        jobs[i].ok = 0;
        sp += cl;
        dp += rl;
    }
    nframes = (int)nf;
    if (sp != src_len) {
        return -1;
    }
    if (has_wave2 && bcj_kind != GOAPE_BCJ_NONE) {
        for (int i = 0; i < nframes; i++) {
            if (jobs[i].wave_dict_end == 0) jobs[i].bcj_arm64 = GOAPE_BCJ_NONE;
        }
    }
    if (exdiff && nframes > 0 && jobs[0].ex_out_off == 0) {
        int can_fuse = 1;
        for (int i = 0; i < nframes; i++) {
            size_t next_off = (i + 1 < nframes) ? jobs[i + 1].ex_out_off : out_len;
            if (next_off < jobs[i].ex_out_off || next_off > out_len) {
                can_fuse = 0;
                break;
            }
            jobs[i].ex_out_len = next_off - jobs[i].ex_out_off;
        }
        if (can_fuse) {
            for (int i = 0; i < nframes; i++) jobs[i].ex_fused = 1;
        }
    }
#else
    while (sp < src_len && nframes < MAX_ZSTD_THREADS) {
        size_t fcs = ZSTD_findFrameCompressedSize(src + sp, src_len - sp);
        if (ZSTD_isError(fcs) || fcs == 0 || fcs > src_len - sp) {
            nframes = 0;
            break;
        }
        unsigned long long dcs = ZSTD_getFrameContentSize(src + sp, fcs);
        size_t cap = exdiff ? max_exdiff : out_len;
        if (dcs == ZSTD_CONTENTSIZE_UNKNOWN || dcs == ZSTD_CONTENTSIZE_ERROR || dcs > (unsigned long long)(cap - dp)) {
            nframes = 0;
            break;
        }
        jobs[nframes].src = src + sp;
        jobs[nframes].src_len = fcs;
        jobs[nframes].dst = NULL;
        jobs[nframes].dst_len = (size_t)dcs;
        jobs[nframes].dst_off = dp;
        jobs[nframes].final_out = out;
        jobs[nframes].final_out_len = out_len;
        jobs[nframes].dict = dict;
        jobs[nframes].dict_len = dict_len;
        jobs[nframes].bcj_arm64 = bcj_kind;
        jobs[nframes].exdiff = exdiff;
        jobs[nframes].dctx_buf = g_dctx_buf[nframes];
        jobs[nframes].dctx_buf_sz = sizeof(g_dctx_buf[0]);
        jobs[nframes].written = 0;
        jobs[nframes].ok = 0;
        sp += fcs;
        dp += (size_t)dcs;
        nframes++;
    }
#endif

    if (exdiff) {
        if (nframes == 0 || sp != src_len || dp == 0) {
            return -1;
        }
        void *exbuf = mmap(NULL, dp, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (exbuf == MAP_FAILED) {
            return -1;
        }
        for (int i = 0; i < nframes; i++) {
            jobs[i].dst = (uint8_t *)exbuf + jobs[i].dst_off;
        }
#ifdef GOAPE_USE_CAPE
        run_cape_pool(jobs, nframes, cape_states, 0, 0, out, out_len);
#else
        pthread_t threads[MAX_ZSTD_THREADS];
        int spawned[MAX_ZSTD_THREADS];
        pthread_attr_t pattr;
        int has_pattr = (pthread_attr_init(&pattr) == 0);
        if (has_pattr) {
            pthread_attr_set_qos_class_np(&pattr, QOS_CLASS_USER_INTERACTIVE, 0);
            pthread_attr_setstacksize(&pattr, 65536);
        }
        for (int i = 1; i < nframes; i++) {
            spawned[i] = (pthread_create(&threads[i], has_pattr ? &pattr : NULL, zstd_frame_worker, &jobs[i]) == 0);
            if (!spawned[i]) {
                zstd_frame_worker(&jobs[i]);
            }
        }
        if (has_pattr) pthread_attr_destroy(&pattr);
        zstd_frame_worker(&jobs[0]);
        for (int i = 1; i < nframes; i++) {
            if (spawned[i]) pthread_join(threads[i], NULL);
        }
#endif
        int all_ok = 1;
        for (int i = 0; i < nframes; i++) {
            if (!jobs[i].ok) all_ok = 0;
        }
        int rc = -1;
        if (all_ok) {
#ifdef GOAPE_USE_CAPE
            if (jobs[0].ex_fused) {
                size_t total_w = 0;
                for (int i = 0; i < nframes; i++) total_w += jobs[i].written;
                rc = (total_w == out_len) ? 0 : -1;
            } else
#endif
            {
                rc = goape_exdiff_apply_stream(out, out_len, dict, dict_len,
                                              (const uint8_t *)exbuf, dp, bcj_kind);
            }
        }
        munmap(exbuf, dp);
        return rc;
    }

    if (nframes >= 1 && sp == src_len && dp == out_len) {
        for (int i = 0; i < nframes; i++) {
            jobs[i].dst = out + jobs[i].dst_off;
        }
#ifdef GOAPE_USE_CAPE
        run_cape_pool(jobs, nframes, cape_states, (bcj_kind != GOAPE_BCJ_NONE && nframes >= 2 && jobs[0].dst_off == 0), want_gopcln, out, out_len);
        int all_ok = 1;
        for (int i = 0; i < nframes; i++) {
            if (!jobs[i].ok) all_ok = 0;
        }
        if (all_ok && has_wave2 && bcj_kind != GOAPE_BCJ_NONE) {
            for (int i = 0; i < nframes; i++) {
                if (jobs[i].wave_dict_end == 0 && jobs[i].dst_len > 0) {
                    goape_bcj_decode_isa_at(jobs[i].dst, jobs[i].dst_len, jobs[i].dst_off, bcj_kind);
                }
            }
        }
        return all_ok ? 0 : -1;
#else
        if (nframes == 1) {
            zstd_frame_worker(&jobs[0]);
            return jobs[0].ok ? 0 : -1;
        }
        pthread_t threads[MAX_ZSTD_THREADS];
        int spawned[MAX_ZSTD_THREADS];
        pthread_attr_t pattr;
        int has_pattr = (pthread_attr_init(&pattr) == 0);
        if (has_pattr) {
            pthread_attr_set_qos_class_np(&pattr, QOS_CLASS_USER_INTERACTIVE, 0);
            pthread_attr_setstacksize(&pattr, 65536);
        }
        for (int i = 1; i < nframes; i++) {
            spawned[i] = (pthread_create(&threads[i], has_pattr ? &pattr : NULL, zstd_frame_worker, &jobs[i]) == 0);
            if (!spawned[i]) {
                zstd_frame_worker(&jobs[i]);
            }
        }
        if (has_pattr) pthread_attr_destroy(&pattr);
        zstd_frame_worker(&jobs[0]);
        if (jobs[0].ok && bcj_kind != GOAPE_BCJ_NONE && jobs[0].dst_off == 0) {
            start_predl_macho_dylibs(jobs[0].dst, jobs[0].dst_len);
        }
        int all_ok = jobs[0].ok;
        for (int i = 1; i < nframes; i++) {
            if (spawned[i]) pthread_join(threads[i], NULL);
            if (!jobs[i].ok) all_ok = 0;
        }
        return all_ok ? 0 : -1;
#endif
    }

#ifdef GOAPE_USE_CAPE
    return -1;
#elif defined(GOAPE_USE_LZMA)
    return -1;
#else
    ZSTD_DCtx *dctx = ZSTD_initStaticDCtx(g_dctx_buf[0], sizeof(g_dctx_buf[0]));
    if (!dctx) return -1;
    ZSTD_DCtx_setParameter(dctx, ZSTD_d_windowLogMax, 28);
    size_t rn;
    if (dict && dict_len > 0) {
        rn = ZSTD_decompress_usingDict(dctx, out, out_len, src, src_len, dict, dict_len);
    } else {
        rn = ZSTD_decompressDCtx(dctx, out, out_len, src, src_len);
    }
    if (ZSTD_isError(rn) || rn != out_len) return -1;
    if (bcj_kind != GOAPE_BCJ_NONE) {
        goape_bcj_decode_chunked_isa(out, out_len, bcj_kind);
    }
    return 0;
#endif
}

static uint8_t *decompress_zstd_rec(
    const uint8_t *fbytes, uint64_t file_size,
    const struct goape_entry *e, const char *hdr, size_t hdr_len,
    int bcj_kind, int depth
) {
    if (depth > 6) return MAP_FAILED;
    if (e->raw == 0 || e->len == 0 || e->off > file_size || e->len > file_size - e->off) return MAP_FAILED;
    if (e->dlen > 0 && (e->doff > file_size || e->dlen > file_size - e->doff)) return MAP_FAILED;

    const uint8_t *dict_ptr = NULL;
    size_t dict_len = 0;
    uint8_t *dict_alloc = NULL;
    size_t dict_alloc_len = 0;
    int dict_mode = e->dflags & GOAPE_DICT_ZSTD;
    int bcj = ((e->dflags & GOAPE_FILTER_BCJ) != 0) ? bcj_kind : GOAPE_BCJ_NONE;
    int exdiff = (e->dflags & GOAPE_FILTER_EXDIFF) != 0;

    if (e->dlen > 0) {
        if (dict_mode == GOAPE_DICT_RAW) {
            dict_ptr = fbytes + e->doff;
            dict_len = (size_t)e->dlen;
        } else if (dict_mode == GOAPE_DICT_ZSTD && e->draw > 0) {
            struct goape_entry sub;
            if (hdr && goape_find_entry_by_off(hdr, hdr_len, e->doff, &sub)) {
                if (sub.comp != GOAPE_ACTIVE_COMP || sub.len != e->dlen || sub.raw != e->draw) return MAP_FAILED;
                uint8_t *dm = decompress_zstd_rec(fbytes, file_size, &sub, hdr, hdr_len, GOAPE_BCJ_NONE, depth + 1);
                if (dm == MAP_FAILED) return MAP_FAILED;
                dict_alloc = dm;
                dict_alloc_len = (size_t)sub.raw;
            } else {
                void *dm = mmap(NULL, (size_t)e->draw, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (dm == MAP_FAILED) return MAP_FAILED;
                if (decompress_zstd_buf((uint8_t *)dm, (size_t)e->draw, fbytes + e->doff, (size_t)e->dlen, NULL, 0, GOAPE_BCJ_NONE, 0, 0) != 0) {
                    munmap(dm, (size_t)e->draw);
                    return MAP_FAILED;
                }
                dict_alloc = (uint8_t *)dm;
                dict_alloc_len = (size_t)e->draw;
            }
            dict_ptr = dict_alloc;
            dict_len = dict_alloc_len;
        } else {
            return MAP_FAILED;
        }
    }

    size_t alloc_sz = (size_t)e->raw;
    if (depth == 0) {
        long ps = sysconf(_SC_PAGESIZE);
        size_t psz = (ps > 0) ? (size_t)ps : 16384;
        size_t extra = (64u << 20);
        size_t res = align_up(alloc_sz, psz) + extra;
        if (res > alloc_sz) alloc_sz = res;
    }
    void *out = mmap(NULL, alloc_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (out == MAP_FAILED && alloc_sz != (size_t)e->raw) {
        alloc_sz = (size_t)e->raw;
        out = mmap(NULL, alloc_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    }
    if (out == MAP_FAILED) {
        if (dict_alloc) munmap(dict_alloc, dict_alloc_len);
        return MAP_FAILED;
    }

    int want_gp = (depth == 0 && (e->dflags & GOAPE_FILTER_GOPCLN) != 0);
    int rc = decompress_zstd_buf((uint8_t *)out, (size_t)e->raw, fbytes + e->off, (size_t)e->len, dict_ptr, dict_len, bcj, exdiff, want_gp);
    if (dict_alloc) munmap(dict_alloc, dict_alloc_len);
    if (rc != 0) {
        munmap(out, alloc_sz);
        return MAP_FAILED;
    }
    if (depth == 0) {
        if (want_gp && (!g_gopcln_pctab_done || !g_gopcln_meta_done)) {
            size_t gidx = (size_t)-1;
            if (g_gopcln_fileoff != (size_t)-1 && g_gopcln_fileoff + 128 <= (size_t)e->raw &&
                goape_rd32_le((const uint8_t *)out + g_gopcln_fileoff) == 0xfffffff1u) {
                gidx = g_gopcln_fileoff;
            } else {
                gidx = goape_gopcln_find_magic((const uint8_t *)out, (size_t)e->raw);
            }
            if (gidx != (size_t)-1) {
                size_t sc_len = goape_gopcln_scratch_len_at((const uint8_t *)out, (size_t)e->raw, gidx);
                uint8_t *sc = NULL;
                int sc_alloc = 0;
#ifdef GOAPE_USE_CAPE
                if (sc_len > 0 && sizeof(g_cape_states) >= sc_len) {
                    sc = (uint8_t *)g_cape_states;
                }
#endif
                if (sc_len > 0 && !sc) {
                    sc = (uint8_t *)malloc(sc_len);
                    sc_alloc = 1;
                }
                if (!g_gopcln_meta_done && sc && sc_len > 0) {
                    goape_gopcln_decode_meta_at((uint8_t *)out, (size_t)e->raw, gidx, sc, sc_len);
                    g_gopcln_meta_done = 1;
                }
                if (!g_gopcln_pctab_done && sc && sc_len > 0) {
                    size_t pc_start = 0;
                    size_t pcl = goape_gopcln_pctab_range_at((const uint8_t *)out, (size_t)e->raw, gidx, &pc_start);
                    if (pcl > 0) {
                        g_pctab_job.buf = (uint8_t *)out;
                        g_pctab_job.len = (size_t)e->raw;
                        g_pctab_job.gidx = gidx;
                        g_pctab_job.scratch = sc;
                        g_pctab_job.scratch_len = sc_len;
                        g_pctab_job.scratch_alloc = sc_alloc;
                        pthread_attr_t pattr;
                        int has_pattr = (pthread_attr_init(&pattr) == 0);
                        if (has_pattr) {
                            pthread_attr_set_qos_class_np(&pattr, QOS_CLASS_USER_INTERACTIVE, 0);
                            pthread_attr_setstacksize(&pattr, 65536);
                        }
                        if (pthread_create(&g_pctab_thread, has_pattr ? &pattr : NULL, pctab_async_worker, &g_pctab_job) == 0) {
                            g_pctab_active = 1;
                            g_pctab_range_start = pc_start;
                            g_pctab_range_end = pc_start + pcl;
                            sc_alloc = 0;
                        } else {
                            goape_gopcln_decode_pctab_at((uint8_t *)out, (size_t)e->raw, gidx, sc, sc_len);
                        }
                        if (has_pattr) pthread_attr_destroy(&pattr);
                    }
                }
                if (sc_alloc && sc) free(sc);
            }
        }
        g_last_decomp_cap = alloc_sz;
    }
    return (uint8_t *)out;
}

static uint8_t *decompress_zstd_entry(int sfd, uint64_t file_size, const struct goape_entry *e, const char *hdr, size_t hdr_len, int bcj_kind, int allow_async_pctab) {
    g_gopcln_fileoff = (size_t)-1;
    g_gopcln_filesz = 0;
    g_gopcln_pctab_done = 0;
    g_gopcln_meta_done = 0;
    /* When standalone (e->dlen == 0), map ONLY the page-aligned payload slice
     * instead of the entire multi-platform .com file (saves VM/TLB work on 20-75 MiB APEs). */
    if (e->dlen == 0 && e->off <= file_size && e->len <= file_size - e->off) {
        long ps = sysconf(_SC_PAGESIZE);
        size_t psz = (ps > 0) ? (size_t)ps : 16384;
        uint64_t map_off = e->off & ~(uint64_t)(psz - 1);
        uint64_t delta = e->off - map_off;
        size_t map_len = (size_t)(delta + e->len);
        void *file_map = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, sfd, (off_t)map_off);
        if (file_map == MAP_FAILED) return MAP_FAILED;
        struct goape_entry el = *e;
        el.off = delta;
        uint8_t *out = decompress_zstd_rec((const uint8_t *)file_map, (uint64_t)map_len, &el, hdr, hdr_len, bcj_kind, 0);
        if (!allow_async_pctab || out == MAP_FAILED) {
            join_predl_async();
            join_pctab_async();
        }
        munmap(file_map, map_len);
        return out;
    }
    void *file_map = mmap(NULL, (size_t)file_size, PROT_READ, MAP_PRIVATE, sfd, 0);
    if (file_map == MAP_FAILED) return MAP_FAILED;
    uint8_t *out = decompress_zstd_rec((const uint8_t *)file_map, file_size, e, hdr, hdr_len, bcj_kind, 0);
    if (!allow_async_pctab || out == MAP_FAILED) {
        join_pctab_async();
    }
    munmap(file_map, (size_t)file_size);
    return out;
}

#define MAX_SEG_READ_CHUNKS 64
#define MAX_SEG_READ_WORKERS 4

struct seg_read_chunk {
    void    *dst;
    uint64_t off;
    size_t   len;
};

struct seg_read_pool {
    const struct payload_src *src;
    struct seg_read_chunk     chunks[MAX_SEG_READ_CHUNKS];
    int                       nchunks;
    int                       next_idx;
    int                       err;
};

static void *seg_read_worker(void *arg) {
    struct seg_read_pool *pool = (struct seg_read_pool *)arg;
    for (;;) {
        int idx = __atomic_fetch_add(&pool->next_idx, 1, __ATOMIC_RELAXED);
        if (idx >= pool->nchunks) break;
        if (src_read(pool->src, pool->chunks[idx].dst, pool->chunks[idx].len, pool->chunks[idx].off) != 0) {
            __atomic_store_n(&pool->err, 1, __ATOMIC_RELAXED);
            break;
        }
    }
    return NULL;
}

/*
 * Loads and executes a 64-bit PIE Mach-O directly from src (file or RAM buffer).
 * If mem_to_unmap != NULL, unmaps it before transferring control to entry.
 * Never returns on success; returns -1 cleanly on unsupported Mach-O features.
 */
static int exec_macho_in_memory(
    const struct payload_src *src, int sfd_to_close,
    void *mem_to_unmap, size_t mem_to_unmap_len,
    const char *self_path, int child_argc, char **child_argv
) {
    if (src->len < sizeof(struct mach_header_64)) return -1;

    struct mach_header_64 mh;
    if (src_read(src, &mh, sizeof(mh), 0) != 0) return -1;

    if (mh.magic != MH_MAGIC_64) return -1;
    if (mh.cputype != HOST_CPU_TYPE) return -1;
    if (mh.filetype != MH_EXECUTE) return -1;
    if ((mh.flags & MH_PIE) == 0) return -1;
    if (mh.sizeofcmds == 0 || mh.sizeofcmds > 1024 * 1024) return -1;
    if (sizeof(mh) + (uint64_t)mh.sizeofcmds > src->len) return -1;

    uint8_t *cmds = malloc(mh.sizeofcmds);
    if (!cmds) return -1;
    if (src_read(src, cmds, mh.sizeofcmds, sizeof(mh)) != 0) {
        free(cmds);
        return -1;
    }

    long pagesz_l = sysconf(_SC_PAGESIZE);
    size_t pagesz = (pagesz_l > 0) ? (size_t)pagesz_l : 16384;

    struct seg_info segs[MAX_SEGS];
    int nsegs = 0;
    struct dylib_req dylibs[MAX_DYLIBS];
    int ndylibs = 0;

    uint64_t min_vm = UINT64_MAX;
    uint64_t max_vm = 0;
    int text_seg_idx = -1;

    int has_lc_main = 0;
    uint64_t entry_off = 0;
    int has_unixthread = 0;
    uint64_t unixthread_rip = 0;

    int has_dyld_info = 0;
    struct dyld_info_command dyld_info;
    memset(&dyld_info, 0, sizeof(dyld_info));

    int has_chained_fixups = 0;
    struct linkedit_data_command chained_fixups;
    memset(&chained_fixups, 0, sizeof(chained_fixups));

    int has_tlv = 0;
    uint64_t tlv_vars_vm = 0, tlv_vars_size = 0;
    uint64_t tlv_init_vm = 0, tlv_init_size = 0;
    uint64_t tlv_bss_vm = 0,  tlv_bss_size = 0;

    const uint8_t *cur = cmds;
    const uint8_t *cmds_end = cmds + mh.sizeofcmds;

    for (uint32_t i = 0; i < mh.ncmds; i++) {
        if (cur + sizeof(struct load_command) > cmds_end) goto fail_cmds;
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmdsize < sizeof(struct load_command) || cur + lc->cmdsize > cmds_end) goto fail_cmds;

        switch (lc->cmd) {
        case LC_SEGMENT_64: {
            if (nsegs >= MAX_SEGS || lc->cmdsize < sizeof(struct segment_command_64)) goto fail_cmds;
            const struct segment_command_64 *sc = (const struct segment_command_64 *)cur;
            struct seg_info *si = &segs[nsegs];
            memset(si, 0, sizeof(*si));
            si->vmaddr = sc->vmaddr;
            si->vmsize = sc->vmsize;
            si->fileoff = sc->fileoff;
            si->filesize = sc->filesize;
            si->initprot = (uint32_t)sc->initprot;
            si->maxprot = (uint32_t)sc->maxprot;
            si->flags = sc->flags;

            if (strncmp(sc->segname, "__PAGEZERO", 16) == 0) {
                si->is_pagezero = 1;
            } else {
                if (sc->filesize > sc->vmsize) goto fail_cmds;
                if (sc->fileoff > src->len || sc->filesize > src->len - sc->fileoff) goto fail_cmds;
                if (strncmp(sc->segname, "__TEXT", 16) == 0) {
                    si->is_text = 1;
                    text_seg_idx = nsegs;
                }
                if (sc->vmsize > 0) {
                    size_t aligned_vm = align_up(sc->vmsize, pagesz);
                    if (aligned_vm < sc->vmsize || sc->vmaddr > UINT64_MAX - aligned_vm) goto fail_cmds;
                    if (sc->vmaddr < min_vm) min_vm = sc->vmaddr;
                    uint64_t seg_end = sc->vmaddr + aligned_vm;
                    if (seg_end > max_vm) max_vm = seg_end;
                }
                if (sizeof(struct segment_command_64) + (size_t)sc->nsects * sizeof(struct section_64) > lc->cmdsize) {
                    goto fail_cmds;
                }
                const struct section_64 *secs = (const struct section_64 *)(sc + 1);
                for (uint32_t s = 0; s < sc->nsects; s++) {
                    uint32_t stype = secs[s].flags & SECTION_TYPE;
                    if (stype == S_MOD_INIT_FUNC_POINTERS || stype == S_INIT_FUNC_OFFSETS) {
                        goto fail_cmds;
                    }
                    if (strncmp(secs[s].sectname, "__objc_", 7) == 0) {
                        goto fail_cmds;
                    }
                    if (stype == S_THREAD_LOCAL_VARIABLES) {
                        has_tlv = 1;
                        tlv_vars_vm = secs[s].addr;
                        tlv_vars_size = secs[s].size;
                    } else if (stype == S_THREAD_LOCAL_REGULAR) {
                        tlv_init_vm = secs[s].addr;
                        tlv_init_size = secs[s].size;
                    } else if (stype == S_THREAD_LOCAL_ZEROFILL) {
                        tlv_bss_vm = secs[s].addr;
                        tlv_bss_size = secs[s].size;
                    }
                    if ((secs[s].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) &&
                        secs[s].size > 0 && secs[s].addr >= sc->vmaddr &&
                        secs[s].addr - sc->vmaddr <= sc->vmsize &&
                        secs[s].size <= sc->vmsize - (secs[s].addr - sc->vmaddr)) {
                        uint64_t rs = secs[s].addr - sc->vmaddr;
                        uint64_t re = rs + secs[s].size;
                        if (si->ic_end == 0 || rs < si->ic_start) si->ic_start = rs;
                        if (re > si->ic_end) si->ic_end = re;
                    }
                }
            }
            nsegs++;
            break;
        }
        case LC_LOAD_DYLIB:
        case LC_LOAD_WEAK_DYLIB:
        case LC_REEXPORT_DYLIB:
        case LC_LAZY_LOAD_DYLIB: {
            if (ndylibs >= MAX_DYLIBS || lc->cmdsize < sizeof(struct dylib_command)) goto fail_cmds;
            const struct dylib_command *dc = (const struct dylib_command *)cur;
            uint32_t noff = dc->dylib.name.offset;
            if (noff >= lc->cmdsize) goto fail_cmds;
            const char *name = (const char *)(cur + noff);
            size_t maxlen = lc->cmdsize - noff;
            if (!memchr(name, '\0', maxlen)) goto fail_cmds;
            dylibs[ndylibs].path = name;
            dylibs[ndylibs].weak = (lc->cmd == LC_LOAD_WEAK_DYLIB);
            ndylibs++;
            break;
        }
        case LC_MAIN: {
            if (lc->cmdsize < sizeof(struct entry_point_command)) goto fail_cmds;
            const struct entry_point_command *ep = (const struct entry_point_command *)cur;
            has_lc_main = 1;
            entry_off = ep->entryoff;
            break;
        }
        case LC_UNIXTHREAD: {
#if defined(__x86_64__)
            if (lc->cmdsize < 16 + 17 * sizeof(uint64_t)) goto fail_cmds;
            const uint32_t *u32 = (const uint32_t *)(cur + sizeof(struct load_command));
            uint32_t flavor = u32[0];
            uint32_t count = u32[1];
            if (flavor != 4 || count < 34) goto fail_cmds;
            const uint64_t *regs = (const uint64_t *)(cur + 16);
            unixthread_rip = regs[16];
            has_unixthread = 1;
#else
            goto fail_cmds;
#endif
            break;
        }
        case LC_DYLD_INFO:
        case LC_DYLD_INFO_ONLY: {
            if (lc->cmdsize < sizeof(struct dyld_info_command)) goto fail_cmds;
            memcpy(&dyld_info, cur, sizeof(dyld_info));
            if (dyld_info.weak_bind_size > 0) goto fail_cmds;
            has_dyld_info = 1;
            break;
        }
        case LC_DYLD_CHAINED_FIXUPS: {
            if (lc->cmdsize < sizeof(struct linkedit_data_command)) goto fail_cmds;
            memcpy(&chained_fixups, cur, sizeof(chained_fixups));
            has_chained_fixups = 1;
            break;
        }
        case LC_SYMTAB:
        case LC_DYSYMTAB:
        case LC_LOAD_DYLINKER:
        case LC_UUID:
        case LC_BUILD_VERSION:
        case LC_VERSION_MIN_MACOSX:
        case LC_SOURCE_VERSION:
        case LC_FUNCTION_STARTS:
        case LC_DATA_IN_CODE:
        case LC_CODE_SIGNATURE:
        case LC_DYLD_EXPORTS_TRIE:
        case LC_SEGMENT_SPLIT_INFO:
        case LC_NOTE:
        case LC_LINKER_OPTIMIZATION_HINT:
            break;
        default:
            if (lc->cmd & LC_REQ_DYLD) goto fail_cmds;
            break;
        }
        cur += lc->cmdsize;
    }

    if (text_seg_idx < 0 || min_vm >= max_vm) goto fail_cmds;
    if (!has_lc_main && !has_unixthread) goto fail_cmds;
    if (has_unixthread && (unixthread_rip < min_vm || unixthread_rip >= max_vm)) goto fail_cmds;
    if (!has_dyld_info && !has_chained_fixups) goto fail_cmds;

    size_t span = (size_t)(max_vm - min_vm);
    int in_place = 0;
    if (src->mem && mem_to_unmap == src->mem && span <= g_last_decomp_cap) {
        in_place = 1;
        uint64_t prev_fo = 0;
        int seen_seg = 0;
        for (int i = 0; i < nsegs; i++) {
            if (segs[i].is_pagezero || segs[i].vmsize == 0) continue;
            uint64_t vm_off = segs[i].vmaddr - min_vm;
            size_t map_sz = align_up(segs[i].vmsize, pagesz);
            if ((vm_off & (pagesz - 1)) != 0 || vm_off + map_sz > span) {
                in_place = 0; break;
            }
            if (segs[i].filesize > 0) {
                if (vm_off < segs[i].fileoff || (seen_seg && segs[i].fileoff < prev_fo)) {
                    in_place = 0; break;
                }
                prev_fo = segs[i].fileoff;
                seen_seg = 1;
            }
        }
    }

    void *handles[MAX_DYLIBS];
    memset(handles, 0, sizeof(handles));
    void *base = NULL;
    uintptr_t base_addr = 0;
    int64_t slide = 0;

    int handles_ready = 0;
    if (in_place) {
        /* If background predl_async_worker is loading dylibs, let it keep running in parallel
         * with memmove(__LINKEDIT), mprotect(__TEXT, RX), parallel icache, and rebase! */
        if (!g_predl_valid || g_predl_job.ndylibs != ndylibs) {
            join_predl_async();
            for (int i = 0; i < ndylibs; i++) {
                if (strcmp(dylibs[i].path, "/usr/lib/libSystem.B.dylib") == 0) {
                    handles[i] = RTLD_DEFAULT;
                    continue;
                }
                void *h = dlopen(dylibs[i].path, RTLD_LAZY | RTLD_NOLOAD);
                if (!h) {
                    h = dlopen(dylibs[i].path, RTLD_LAZY | RTLD_GLOBAL);
                }
                if (!h && !dylibs[i].weak) goto fail_cmds;
                handles[i] = h;
            }
            handles_ready = 1;
        }
        base = mem_to_unmap;
        base_addr = (uintptr_t)base;
        slide = (int64_t)(base_addr - min_vm);
        /* Walk segments in reverse order so __LINKEDIT shifts past __DATA BSS
         * without touching __TEXT / __DATA_CONST / __DATA (0 memcpy, 0 page faults!). */
        for (int i = nsegs - 1; i >= 0; i--) {
            if (segs[i].is_pagezero || segs[i].vmsize == 0) continue;
            uint64_t vm_off = segs[i].vmaddr - min_vm;
            uintptr_t seg_addr = base_addr + (uintptr_t)vm_off;
            size_t map_sz = align_up(segs[i].vmsize, pagesz);
            if (segs[i].filesize > 0 && vm_off != segs[i].fileoff) {
                if (g_pctab_active &&
                    !(segs[i].fileoff + segs[i].filesize <= g_pctab_range_start ||
                      segs[i].fileoff >= g_pctab_range_end) &&
                    !(vm_off + segs[i].filesize <= g_pctab_range_start ||
                      vm_off >= g_pctab_range_end)) {
                    join_pctab_async();
                }
                memmove((void *)seg_addr, (const void *)(base_addr + (uintptr_t)segs[i].fileoff), (size_t)segs[i].filesize);
            }
            if (map_sz > segs[i].filesize) {
                size_t zstart = (size_t)vm_off + (size_t)segs[i].filesize;
                size_t zend = (size_t)vm_off + map_sz;
                if (zend > src->len) zend = (size_t)src->len;
                if (zend > zstart) {
                    if (g_pctab_active && !(zend <= g_pctab_range_start || zstart >= g_pctab_range_end)) {
                        join_pctab_async();
                    }
                    memset((void *)(base_addr + zstart), 0, zend - zstart);
                }
            }
            segs[i].mapped_addr = seg_addr;
            segs[i].mapped_size = map_sz;
        }
        if (g_last_decomp_cap > span) {
            munmap((uint8_t *)base + span, g_last_decomp_cap - span);
        }
        g_last_decomp_cap = 0;
        mem_to_unmap = NULL;
        mem_to_unmap_len = 0;
    } else {
        join_pctab_async();
        base = mmap(NULL, span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED) goto fail_cmds;
        base_addr = (uintptr_t)base;
        slide = (int64_t)(base_addr - min_vm);

        struct seg_read_pool rpool;
        rpool.src = src;
        rpool.nchunks = 0;
        rpool.next_idx = 0;
        rpool.err = 0;

        for (int i = 0; i < nsegs; i++) {
            if (segs[i].is_pagezero || segs[i].vmsize == 0) continue;
            uintptr_t seg_addr = base_addr + (uintptr_t)(segs[i].vmaddr - min_vm);
            size_t map_sz = align_up(segs[i].vmsize, pagesz);
            if ((seg_addr & (pagesz - 1)) != 0 || seg_addr + map_sz > base_addr + span) {
                goto fail_unmap;
            }
            segs[i].mapped_addr = seg_addr;
            segs[i].mapped_size = map_sz;
            if (segs[i].filesize == 0) continue;

            /* Zero-copy file-backed MAP_PRIVATE for page-aligned non-executable segments
             * (__DATA_CONST, __DATA, __LINKEDIT): demand-paged with 0 copy and 0 faults on untouched pages. */
            if (src->mem == NULL && !(segs[i].initprot & VM_PROT_EXECUTE) &&
                ((src->file_off + segs[i].fileoff) & (pagesz - 1)) == 0) {
                size_t fm_sz = align_up(segs[i].filesize, pagesz);
                int want_w = (segs[i].initprot & VM_PROT_WRITE) || (fm_sz > segs[i].filesize);
                void *fm = mmap((void *)seg_addr, fm_sz,
                                PROT_READ | (want_w ? PROT_WRITE : 0),
                                MAP_PRIVATE | MAP_FIXED, src->sfd,
                                (off_t)(src->file_off + segs[i].fileoff));
                if (fm == (void *)seg_addr) {
                    if (fm_sz > segs[i].filesize) {
                        memset((uint8_t *)seg_addr + segs[i].filesize, 0, fm_sz - (size_t)segs[i].filesize);
                    }
                    continue;
                }
            }

            /* Queue remaining segments (e.g. __TEXT) into parallel pread chunks. */
            size_t rem = (size_t)segs[i].filesize;
            uint64_t off = segs[i].fileoff;
            uint8_t *dst = (uint8_t *)seg_addr;
            size_t csz = 512u * 1024u;
            while (rem > 0) {
                size_t take = rem;
                if (take > csz && rpool.nchunks + 1 < MAX_SEG_READ_CHUNKS) take = csz;
                rpool.chunks[rpool.nchunks].dst = dst;
                rpool.chunks[rpool.nchunks].off = off;
                rpool.chunks[rpool.nchunks].len = take;
                rpool.nchunks++;
                dst += take;
                off += take;
                rem -= take;
            }
        }

        /* Overlap parallel segment pread with dlopen() of external frameworks! */
        int has_ext_dylib = 0;
        for (int i = 0; i < ndylibs; i++) {
            if (strcmp(dylibs[i].path, "/usr/lib/libSystem.B.dylib") != 0) {
                has_ext_dylib = 1;
                break;
            }
        }
        pthread_t rthreads[MAX_SEG_READ_WORKERS];
        int rspawned[MAX_SEG_READ_WORKERS];
        int nw = 0;
        if (rpool.nchunks > 1 || (rpool.nchunks == 1 && has_ext_dylib)) {
            nw = has_ext_dylib ? rpool.nchunks : (rpool.nchunks - 1);
            if (nw > MAX_SEG_READ_WORKERS) nw = MAX_SEG_READ_WORKERS;
            pthread_attr_t pattr;
            int has_pattr = (pthread_attr_init(&pattr) == 0);
            if (has_pattr) {
                pthread_attr_set_qos_class_np(&pattr, QOS_CLASS_USER_INTERACTIVE, 0);
                pthread_attr_setstacksize(&pattr, 65536);
            }
            for (int i = 0; i < nw; i++) {
                rspawned[i] = (pthread_create(&rthreads[i], has_pattr ? &pattr : NULL, seg_read_worker, &rpool) == 0);
            }
            if (has_pattr) pthread_attr_destroy(&pattr);
        }

        int dl_fail = 0;
        for (int i = 0; i < ndylibs; i++) {
            if (strcmp(dylibs[i].path, "/usr/lib/libSystem.B.dylib") == 0) {
                handles[i] = RTLD_DEFAULT;
                continue;
            }
            void *h = dlopen(dylibs[i].path, RTLD_LAZY | RTLD_NOLOAD);
            if (!h) {
                h = dlopen(dylibs[i].path, RTLD_LAZY | RTLD_GLOBAL);
            }
            if (!h && !dylibs[i].weak) {
                dl_fail = 1;
                break;
            }
            handles[i] = h;
        }

        if (!dl_fail && rpool.nchunks > 0) {
            seg_read_worker(&rpool);
        }
        for (int i = 0; i < nw; i++) {
            if (rspawned[i]) pthread_join(rthreads[i], NULL);
        }
        if (dl_fail || __atomic_load_n(&rpool.err, __ATOMIC_RELAXED)) {
            goto fail_unmap;
        }
        handles_ready = 1;
    }

    int text_prot_done = 0;
    if (has_dyld_info) {
        /* Unified parallel pool for LC_DYLD_INFO_ONLY (all Go macOS binaries):
         * runs mprotect(__TEXT, RX), parallel sys_icache_invalidate(__TEXT),
         * parallel split apply_rebase_range, and concurrent apply_bind_stream! */
        struct dyld_info_pool dpool;
        memset(&dpool, 0, sizeof(dpool));
        dpool.segs = segs;
        dpool.nsegs = nsegs;
        dpool.slide = slide;
        dpool.handles = handles;
        dpool.ndylibs = ndylibs;
        dpool.wait_predl = !handles_ready;

        if (text_seg_idx >= 0 && segs[text_seg_idx].mapped_size > 0) {
            uint64_t t_off = segs[text_seg_idx].vmaddr - min_vm;
            int pctab_overlaps_text = g_pctab_active &&
                !(t_off + segs[text_seg_idx].mapped_size <= g_pctab_range_start ||
                  t_off >= g_pctab_range_end);
            if (!pctab_overlaps_text) {
                int tprot = 0;
                if (segs[text_seg_idx].initprot & VM_PROT_READ)    tprot |= PROT_READ;
                if (segs[text_seg_idx].initprot & VM_PROT_WRITE)   tprot |= PROT_WRITE;
                if (segs[text_seg_idx].initprot & VM_PROT_EXECUTE) tprot |= PROT_EXEC;
                if (segs[text_seg_idx].flags & SG_READ_ONLY)       tprot &= ~PROT_WRITE;
                if ((tprot & PROT_EXEC) && !(tprot & PROT_WRITE) &&
                    mprotect((void *)segs[text_seg_idx].mapped_addr, segs[text_seg_idx].mapped_size, tprot) == 0) {
                    text_prot_done = 1;
                    uint8_t *ic_base = (uint8_t *)segs[text_seg_idx].mapped_addr;
                    size_t ic_len = segs[text_seg_idx].mapped_size;
                    if (segs[text_seg_idx].ic_end > segs[text_seg_idx].ic_start &&
                        segs[text_seg_idx].ic_end <= segs[text_seg_idx].mapped_size) {
                        ic_base += (size_t)segs[text_seg_idx].ic_start;
                        ic_len = (size_t)(segs[text_seg_idx].ic_end - segs[text_seg_idx].ic_start);
                    }
                    size_t chunk_sz = 512u * 1024u;
                    size_t off = 0;
                    while (off < ic_len && dpool.nic < 64) {
                        size_t take = ic_len - off;
                        if (take > chunk_sz && dpool.nic + 1 < 64) take = chunk_sz;
                        dpool.ic_chunks[dpool.nic].addr = ic_base + off;
                        dpool.ic_chunks[dpool.nic].len = take;
                        dpool.nic++;
                        off += take;
                    }
                }
            }
        }

        uint8_t *rebase_alloc = NULL, *bind_alloc = NULL, *lazy_alloc = NULL;
        const uint8_t *rebase_buf = NULL;
        int dyld_rc = 0;
        if (dyld_info.rebase_size > 0) {
            rebase_buf = locate_linkedit_slice(segs, nsegs, dyld_info.rebase_off, dyld_info.rebase_size, src, &rebase_alloc);
            if (!rebase_buf) dyld_rc = -1;
        }
        if (dyld_rc == 0 && dyld_info.bind_size > 0) {
            dpool.bind_buf = locate_linkedit_slice(segs, nsegs, dyld_info.bind_off, dyld_info.bind_size, src, &bind_alloc);
            dpool.bind_size = dyld_info.bind_size;
            if (!dpool.bind_buf) dyld_rc = -1;
        }
        if (dyld_rc == 0 && dyld_info.lazy_bind_size > 0) {
            dpool.lazy_buf = locate_linkedit_slice(segs, nsegs, dyld_info.lazy_bind_off, dyld_info.lazy_bind_size, src, &lazy_alloc);
            dpool.lazy_size = dyld_info.lazy_bind_size;
            if (!dpool.lazy_buf) dyld_rc = -1;
        }

        if (dyld_rc == 0) {
            int bg_tasks = ((dpool.bind_buf || dpool.lazy_buf) ? 1 : 0) + (dpool.nic > 0 ? ((dpool.nic > 4) ? 4 : dpool.nic) : 0);
            if (bg_tasks > 5) bg_tasks = 5;
            long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
            if (ncpu > 0 && bg_tasks >= (int)ncpu) bg_tasks = (int)ncpu - 1;
            pthread_t threads[5];
            int spawned[5];
            int nw = 0;
            if (bg_tasks > 0) {
                pthread_attr_t pattr;
                int has_pattr = (pthread_attr_init(&pattr) == 0);
                if (has_pattr) {
                    pthread_attr_set_qos_class_np(&pattr, QOS_CLASS_USER_INTERACTIVE, 0);
                    pthread_attr_setstacksize(&pattr, 65536);
                }
                for (int i = 0; i < bg_tasks; i++) {
                    spawned[i] = (pthread_create(&threads[i], has_pattr ? &pattr : NULL, dyld_info_worker, &dpool) == 0);
                }
                if (has_pattr) pthread_attr_destroy(&pattr);
                nw = bg_tasks;
            }
            if (rebase_buf && apply_rebase_stream(rebase_buf, dyld_info.rebase_size, segs, nsegs, slide) != 0) {
                dyld_rc = -1;
            }
            dyld_info_worker(&dpool);
            for (int i = 0; i < nw; i++) {
                if (spawned[i]) pthread_join(threads[i], NULL);
            }
            if (dpool.err) dyld_rc = -1;
        }
        free(rebase_alloc);
        free(bind_alloc);
        free(lazy_alloc);
        if (dyld_rc != 0) goto fail_unmap;
        if (!handles_ready) {
            join_predl_async();
            if (g_predl_job.failed) goto fail_unmap;
            handles_ready = 1;
        }
    } else if (has_chained_fixups && chained_fixups.datasize > 0) {
        if (!handles_ready) {
            join_predl_async();
            if (g_predl_job.failed) goto fail_unmap;
            for (int i = 0; i < ndylibs; i++) handles[i] = g_predl_job.handles[i];
            handles_ready = 1;
        }
        /* Flip __TEXT to RX early so parallel fixup workers also run sys_icache_invalidate
         * in the same thread pool (zero extra pthread_create overhead). */
        void *ic_addr = NULL;
        size_t ic_len = 0;
        if (text_seg_idx >= 0 && segs[text_seg_idx].mapped_size > 0 && !g_pctab_active) {
            int tprot = 0;
            if (segs[text_seg_idx].initprot & VM_PROT_READ)    tprot |= PROT_READ;
            if (segs[text_seg_idx].initprot & VM_PROT_WRITE)   tprot |= PROT_WRITE;
            if (segs[text_seg_idx].initprot & VM_PROT_EXECUTE) tprot |= PROT_EXEC;
            if (segs[text_seg_idx].flags & SG_READ_ONLY)       tprot &= ~PROT_WRITE;
            if ((tprot & PROT_EXEC) && !(tprot & PROT_WRITE)) {
                if (mprotect((void *)segs[text_seg_idx].mapped_addr, segs[text_seg_idx].mapped_size, tprot) == 0) {
                    text_prot_done = 1;
                    if (segs[text_seg_idx].ic_end > segs[text_seg_idx].ic_start &&
                        segs[text_seg_idx].ic_end <= segs[text_seg_idx].mapped_size) {
                        ic_addr = (void *)(segs[text_seg_idx].mapped_addr + (size_t)segs[text_seg_idx].ic_start);
                        ic_len = (size_t)(segs[text_seg_idx].ic_end - segs[text_seg_idx].ic_start);
                    } else {
                        ic_addr = (void *)segs[text_seg_idx].mapped_addr;
                        ic_len = segs[text_seg_idx].mapped_size;
                    }
                }
            }
        }
        uint8_t *alloc_buf = NULL;
        const uint8_t *buf = locate_linkedit_slice(segs, nsegs, chained_fixups.dataoff, chained_fixups.datasize, src, &alloc_buf);
        int rc = buf ? apply_chained_fixups(buf, chained_fixups.datasize, base_addr, span, slide, handles, ndylibs, ic_addr, ic_len) : -1;
        free(alloc_buf);
        if (rc != 0) goto fail_unmap;
    }

    if (has_tlv && tlv_vars_size > 0) {
        if (tlv_vars_vm < min_vm || tlv_vars_vm > max_vm || tlv_vars_size > max_vm - tlv_vars_vm) {
            goto fail_unmap;
        }
        uint64_t tlv_start = 0, tlv_end = 0;
        if (tlv_init_size > 0) {
            if (tlv_init_vm < min_vm || tlv_init_vm > max_vm || tlv_init_size > max_vm - tlv_init_vm) {
                goto fail_unmap;
            }
            tlv_start = tlv_init_vm;
            tlv_end = tlv_init_vm + tlv_init_size;
            g_tlv_init_data = (const uint8_t *)(base_addr + (uintptr_t)(tlv_init_vm - min_vm));
            g_tlv_init_size = (size_t)tlv_init_size;
        }
        if (tlv_bss_size > 0) {
            if (tlv_bss_vm < min_vm || tlv_bss_vm > max_vm || tlv_bss_size > max_vm - tlv_bss_vm) {
                goto fail_unmap;
            }
            if (tlv_start == 0 || tlv_bss_vm < tlv_start) tlv_start = tlv_bss_vm;
            if (tlv_bss_vm + tlv_bss_size > tlv_end) tlv_end = tlv_bss_vm + tlv_bss_size;
        }
        g_tlv_total_size = (tlv_end > tlv_start) ? (size_t)(tlv_end - tlv_start) : 16;
        if (g_tlv_init_size > g_tlv_total_size) goto fail_unmap;

        pthread_key_t key;
        if (pthread_key_create(&key, free) != 0) goto fail_unmap;

        size_t count = (size_t)(tlv_vars_size / sizeof(struct tlv_descriptor));
        struct tlv_descriptor *descs = (struct tlv_descriptor *)(base_addr + (uintptr_t)(tlv_vars_vm - min_vm));
        for (size_t i = 0; i < count; i++) {
            descs[i].thunk = goape_tlv_get_addr;
            descs[i].key = (unsigned long)key;
        }
    }

    int deferred_pctab_seg = -1;
    int deferred_pctab_prot = 0;
    for (int i = 0; i < nsegs; i++) {
        if (segs[i].is_pagezero || segs[i].mapped_size == 0) continue;
        if (text_prot_done && i == text_seg_idx) continue;
        int prot = 0;
        if (segs[i].initprot & VM_PROT_READ)    prot |= PROT_READ;
        if (segs[i].initprot & VM_PROT_WRITE)   prot |= PROT_WRITE;
        if (segs[i].initprot & VM_PROT_EXECUTE) prot |= PROT_EXEC;
        if (segs[i].flags & SG_READ_ONLY)       prot &= ~PROT_WRITE;
        if (g_pctab_active) {
            uint64_t seg_off = segs[i].vmaddr - min_vm;
            if (!(seg_off + segs[i].mapped_size <= g_pctab_range_start ||
                  seg_off >= g_pctab_range_end)) {
                if (!(prot & PROT_EXEC)) {
                    deferred_pctab_seg = i;
                    deferred_pctab_prot = prot;
                    continue;
                }
                join_pctab_async();
            }
        }
        if (mprotect((void *)segs[i].mapped_addr, segs[i].mapped_size, prot) != 0) {
            goto fail_unmap;
        }
        if (prot & PROT_EXEC) {
            if (segs[i].ic_end > segs[i].ic_start && segs[i].ic_end <= segs[i].mapped_size) {
                sys_icache_invalidate((void *)(segs[i].mapped_addr + (size_t)segs[i].ic_start),
                                      (size_t)(segs[i].ic_end - segs[i].ic_start));
            } else {
                sys_icache_invalidate((void *)segs[i].mapped_addr, segs[i].mapped_size);
            }
        }
    }

    if (has_lc_main && entry_off >= segs[text_seg_idx].mapped_size) {
        goto fail_unmap;
    }

    size_t envc = 0;
    if (environ) {
        while (environ[envc] != NULL) envc++;
    }
    char abs_self[PATH_MAX];
    const char *exec_path = self_path;
    if (self_path[0] != '/') {
        char cwd_buf[PATH_MAX];
        if (getcwd(cwd_buf, sizeof(cwd_buf)) != NULL &&
            snprintf(abs_self, sizeof(abs_self), "%s/%s", cwd_buf, self_path) < (int)sizeof(abs_self)) {
            exec_path = abs_self;
        }
    }
    size_t exec_path_len = strlen(exec_path);
    size_t ep_len = strlen("executable_path=") + exec_path_len + 1;
    char *ep_str = malloc(ep_len);
    size_t total_ptrs = (size_t)child_argc + 1 + envc + 1 + 1 + 1;
    char **vec = malloc(total_ptrs * sizeof(char *));
    if (!ep_str || !vec) {
        free(ep_str);
        free(vec);
        goto fail_unmap;
    }
    memcpy(ep_str, "executable_path=", 16);
    memcpy(ep_str + 16, exec_path, exec_path_len + 1);

    size_t idx = 0;
    for (int i = 0; i < child_argc; i++) vec[idx++] = child_argv[i];
    vec[idx++] = NULL;
    for (size_t i = 0; i < envc; i++) vec[idx++] = environ[i];
    vec[idx++] = NULL;
    vec[idx++] = ep_str;
    vec[idx++] = NULL;

    uintptr_t text_base = segs[text_seg_idx].mapped_addr;

    free(cmds);
    cmds = NULL;
    join_pctab_async();
    if (deferred_pctab_seg >= 0) {
        if (mprotect((void *)segs[deferred_pctab_seg].mapped_addr,
                     segs[deferred_pctab_seg].mapped_size, deferred_pctab_prot) != 0) {
            goto fail_unmap;
        }
    }
    if (mem_to_unmap) munmap(mem_to_unmap, mem_to_unmap_len);
    if (sfd_to_close >= 0) close(sfd_to_close);

    if (has_lc_main) {
        typedef int (*main_fn)(int, char **, char **, char **);
        main_fn entry = (main_fn)(text_base + (uintptr_t)entry_off);
        int rc = entry(child_argc, vec, vec + child_argc + 1, vec + child_argc + 2 + envc);
        _exit(rc);
    }
#if defined(__x86_64__)
    if (has_unixthread) {
        uintptr_t entry = (uintptr_t)((int64_t)unixthread_rip + slide);
        jump_unixthread_x86_64(entry, child_argc, vec, total_ptrs);
    }
#endif
    _exit(126);

fail_unmap:
    join_predl_async();
    join_pctab_async();
    munmap(base, span);
    if (in_place) _exit(125);
fail_cmds:
    join_predl_async();
    join_pctab_async();
    free(cmds);
    return -1;
}

static int parse_darwin_entry(const char *hdr, size_t n, struct goape_entry *e, int *bcj_kind) {
    if (goape_parse_entry_key(hdr, n, TARGET_KEY, e) == 0) {
        if (bcj_kind) *bcj_kind = GOAPE_BCJ_HOST;
        return 0;
    }
#ifdef FALLBACK_KEY
    if (goape_parse_entry_key(hdr, n, FALLBACK_KEY, e) == 0) {
        if (bcj_kind) *bcj_kind = GOAPE_BCJ_X86;
        return 0;
    }
#endif
    return -1;
}

static int write_payload_to_path(int sfd, uint64_t file_size, const struct goape_entry *e, const uint8_t *decomp_mem, const char *dst_path) {
    umask(0);
    int dfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (dfd < 0) return -1;

    int ok = 0;
    if (decomp_mem) {
        ok = (write_all(dfd, decomp_mem, (size_t)e->raw) == 0);
    } else if (e->comp == GOAPE_COMP_NONE && e->off + e->len <= file_size) {
        long pagesz = sysconf(_SC_PAGESIZE);
        if (pagesz <= 0) pagesz = 16384;
        uint64_t page_mask = (uint64_t)(pagesz - 1);
        uint64_t map_off = e->off & ~page_mask;
        uint64_t delta = e->off - map_off;
        size_t map_len = (size_t)(delta + e->len);
        void *mapped = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, sfd, (off_t)map_off);
        if (mapped != MAP_FAILED) {
            ok = (write_all(dfd, (const uint8_t *)mapped + delta, (size_t)e->len) == 0);
            munmap(mapped, map_len);
        }
    }
    close(dfd);
    if (!ok) {
        unlink(dst_path);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 125;

    /* Assimilate mode: go-ape-ldr --go-ape-assimilate <self_path> <dst_path> */
    if (strcmp(argv[1], "--go-ape-assimilate") == 0) {
        if (argc < 4) return 125;
        int sfd = open(argv[2], O_RDONLY);
        if (sfd < 0) return 125;
        struct stat st;
        char hdr[4096];
        ssize_t n = pread(sfd, hdr, sizeof(hdr), 0);
        struct goape_entry e;
        int bcj_kind = GOAPE_BCJ_HOST;
        if (n <= 0 || fstat(sfd, &st) != 0 || parse_darwin_entry(hdr, (size_t)n, &e, &bcj_kind) != 0) {
            close(sfd);
            return 125;
        }
        uint8_t *decomp = NULL;
        if (e.comp == GOAPE_ACTIVE_COMP) {
            decomp = decompress_zstd_entry(sfd, (uint64_t)st.st_size, &e, hdr, (size_t)n, bcj_kind, 0);
            if (decomp == MAP_FAILED) {
                close(sfd);
                return 125;
            }
        } else if (e.comp != GOAPE_COMP_NONE) {
            close(sfd);
            return 125;
        }
        int rc = write_payload_to_path(sfd, (uint64_t)st.st_size, &e, decomp, argv[3]);
        if (decomp) munmap(decomp, (size_t)e.raw);
        close(sfd);
        return rc == 0 ? 0 : 125;
    }

    const char *self_path;
    const char *orig_argv0;
    const char *cache_dir;
    int arg_start;

    char default_cache[512];
    if (strcmp(argv[1], "--go-ape-run") == 0) {
        if (argc < 5) return 125;
        self_path = argv[2];
        orig_argv0 = argv[3];
        cache_dir = argv[4];
        arg_start = 5;
    } else {
        /* Direct invocation: go-ape-ldr <self_path> [args...] */
        self_path = argv[1];
        orig_argv0 = argv[1];
        cache_dir = getenv("GOAPE_CACHE_DIR");
        if (!cache_dir || !cache_dir[0]) {
            const char *home = getenv("HOME");
            if (home && home[0] && snprintf(default_cache, sizeof(default_cache), "%s/.cache/go-ape", home) < (int)sizeof(default_cache)) {
                cache_dir = default_cache;
            } else {
                snprintf(default_cache, sizeof(default_cache), "/tmp/.go-ape-%u", (unsigned)getuid());
                cache_dir = default_cache;
            }
        }
        arg_start = 2;
    }

    int sfd = open(self_path, O_RDONLY);
    if (sfd < 0) return 125;

    char hdr[4096];
    ssize_t n = pread(sfd, hdr, sizeof(hdr), 0);
    if (n <= 0) {
        close(sfd);
        return 125;
    }

    struct goape_entry e;
    int bcj_kind = GOAPE_BCJ_HOST;
    if (parse_darwin_entry(hdr, (size_t)n, &e, &bcj_kind) != 0) {
        close(sfd);
        return 125;
    }

    int child_argc = 1 + (argc - arg_start);
    char **child_argv = malloc((size_t)(child_argc + 1) * sizeof(char *));
    if (!child_argv) {
        close(sfd);
        return 125;
    }
    child_argv[0] = (char *)orig_argv0;
    for (int i = 1; i < child_argc; i++) {
        child_argv[i] = argv[arg_start + i - 1];
    }
    child_argv[child_argc] = NULL;

    struct stat st;
    int has_stat = (fstat(sfd, &st) == 0);
    uint64_t file_size = has_stat ? (uint64_t)st.st_size : 0;

    uint8_t *decomp = NULL;
    if (e.comp == GOAPE_COMP_NONE && has_stat && e.off + e.len <= file_size) {
        struct payload_src src = { sfd, e.off, NULL, e.len };
        exec_macho_in_memory(&src, sfd, NULL, 0, self_path, child_argc, child_argv);
    } else if (e.comp == GOAPE_ACTIVE_COMP && has_stat) {
        decomp = decompress_zstd_entry(sfd, file_size, &e, hdr, (size_t)n, bcj_kind, 1);
        if (decomp != MAP_FAILED) {
            size_t dcap = g_last_decomp_cap ? g_last_decomp_cap : (size_t)e.raw;
            struct payload_src src = { -1, 0, decomp, e.raw };
            exec_macho_in_memory(&src, sfd, decomp, dcap, self_path, child_argc, child_argv);
            join_pctab_async();
        } else {
            decomp = NULL;
        }
    }

    size_t decomp_unmap_sz = g_last_decomp_cap ? g_last_decomp_cap : (size_t)e.raw;
    /* Fallback path: cached execv() (used for gzip warm hits, Rosetta 2 cross-arch, non-PIE, ObjC/C++ ctors). */
    char dst[1024];
    int dn = snprintf(dst, sizeof(dst), "%s/%s", cache_dir, e.hash);
    if (dn <= 0 || (size_t)dn >= sizeof(dst)) {
        if (decomp) munmap(decomp, decomp_unmap_sz);
        close(sfd);
        return 125;
    }

    if (access(dst, X_OK) == 0) {
        if (decomp) munmap(decomp, decomp_unmap_sz);
        close(sfd);
        execv(dst, child_argv);
        return 126;
    }

    if (e.comp == GOAPE_COMP_GZIP || !has_stat) {
        if (decomp) munmap(decomp, decomp_unmap_sz);
        close(sfd);
        return 125;
    }
    if (e.comp == GOAPE_ACTIVE_COMP && !decomp) {
        close(sfd);
        return 125;
    }

    ensure_dir(cache_dir);
    char tmp[1024];
    int tn = snprintf(tmp, sizeof(tmp), "%s/.t.%d", cache_dir, (int)getpid());
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
        if (decomp) munmap(decomp, decomp_unmap_sz);
        close(sfd);
        return 125;
    }

    int wrc = write_payload_to_path(sfd, file_size, &e, decomp, tmp);
    if (decomp) munmap(decomp, decomp_unmap_sz);
    close(sfd);

    if (wrc != 0 || rename(tmp, dst) != 0) {
        unlink(tmp);
        return 125;
    }

    execv(dst, child_argv);
    return 126;
}
