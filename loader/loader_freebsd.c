// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

/*
 * go-ape zero-libc native fast-loader for FreeBSD (x86_64 & aarch64).
 *
 * Matches go-ape's Linux & Cosmopolitan architecture on FreeBSD:
 *   - Uncompressed static ELF64 (comp=0, ET_EXEC, no PT_INTERP): zero-copy mmap
 *     directly from the APE file, in-place auxv patching, jump straight to e_entry.
 *   - Zstd / Zstd+Delta static ELF64 (comp=2): in-memory Zstd (+ optional raw/zstd
 *     base dictionary) -> in-memory ELF64 execution with ZERO disk writes!
 *   - Supports --go-ape-run, --go-ape-assimilate, and direct invocation.
 */

#include <stdint.h>
#include <stddef.h>

#define GOAPE_FREESTANDING_MEM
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

#define O_RDONLY       0x0000
#define O_WRONLY       0x0001
#define O_CREAT        0x0200
#define O_TRUNC        0x0400
#define SEEK_END       2
#define AT_FDCWD       (-100)
#define X_OK           1

#define PROT_READ      0x1
#define PROT_WRITE     0x2
#define PROT_EXEC      0x4
#define MAP_PRIVATE    0x0002
#define MAP_FIXED      0x0010
#define MAP_ANON       0x1000

#define ET_EXEC        2
#define PT_LOAD        1
#define PT_DYNAMIC     2
#define PT_INTERP      3
#define PF_X           1
#define PF_W           2
#define PF_R           4

#define AT_NULL        0
#define AT_PHDR        3
#define AT_PHENT       4
#define AT_PHNUM       5
#define AT_PAGESZ      6
#define AT_ENTRY       9
#define AT_EXECPATH    15

/* FreeBSD syscall numbers (identical on amd64 and arm64). */
#define SYS_exit       1
#define SYS_write      4
#define SYS_close      6
#define SYS_unlink     10
#define SYS_getpid     20
#define SYS_execve     59
#define SYS_umask      60
#define SYS_munmap     73
#define SYS_mprotect   74
#define SYS___getcwd   326
#define SYS_faccessat  466
#define SYS_pread      475
#define SYS_mmap       477
#define SYS_lseek      478
#define SYS_openat     499

typedef struct {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

#if defined(__x86_64__)
#define TARGET_KEY "#z:fx "
#define HOST_EM    62

static inline long sys1(long n, long a1) {
    long r;
    __asm__ volatile("syscall\n jnc 1f\n neg %%rax\n 1:" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "cc", "memory");
    return r;
}
static inline long sys2(long n, long a1, long a2) {
    long r;
    __asm__ volatile("syscall\n jnc 1f\n neg %%rax\n 1:" : "=a"(r) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "cc", "memory");
    return r;
}
static inline long sys3(long n, long a1, long a2, long a3) {
    long r;
    __asm__ volatile("syscall\n jnc 1f\n neg %%rax\n 1:" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "cc", "memory");
    return r;
}
static inline long sys4(long n, long a1, long a2, long a3, long a4) {
    long r;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall\n jnc 1f\n neg %%rax\n 1:" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "cc", "memory");
    return r;
}
static inline long sys6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    long r;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    __asm__ volatile("syscall\n jnc 1f\n neg %%rax\n 1:" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "cc", "memory");
    return r;
}

__attribute__((noreturn))
static void jump_elf(uint64_t entry, long *new_sp) {
    /* FreeBSD amd64 passes pointer to [argc, argv...] in %rdi (and %rsp aligned). */
    __asm__ volatile(
        "mov %0, %%rdi\n"
        "mov %0, %%rsp\n"
        "xor %%rbp, %%rbp\n"
        "jmp *%1\n"
        :
        : "S"(new_sp), "a"(entry)
        : "rdi", "memory"
    );
    __builtin_unreachable();
}

#elif defined(__aarch64__)
#define TARGET_KEY "#z:fa "
#define HOST_EM    183

static inline long sys1(long n, long a1) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    __asm__ volatile("svc #0\n b.cc 1f\n neg x0, x0\n 1:" : "+r"(x0) : "r"(x8) : "cc", "memory");
    return x0;
}
static inline long sys2(long n, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    __asm__ volatile("svc #0\n b.cc 1f\n neg x0, x0\n 1:" : "+r"(x0) : "r"(x8), "r"(x1) : "cc", "memory");
    return x0;
}
static inline long sys3(long n, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    __asm__ volatile("svc #0\n b.cc 1f\n neg x0, x0\n 1:" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "cc", "memory");
    return x0;
}
static inline long sys4(long n, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    __asm__ volatile("svc #0\n b.cc 1f\n neg x0, x0\n 1:" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "cc", "memory");
    return x0;
}
static inline long sys6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    register long x5 __asm__("x5") = a6;
    __asm__ volatile("svc #0\n b.cc 1f\n neg x0, x0\n 1:" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "cc", "memory");
    return x0;
}

__attribute__((noreturn))
static void jump_elf(uint64_t entry, long *new_sp) {
    /* FreeBSD arm64 passes pointer to [argc, argv...] in x0 (and sp aligned). */
    register uint64_t r_entry __asm__("x16") = entry;
    register long *r_sp __asm__("x17") = new_sp;
    __asm__ volatile(
        "mov x0, %0\n"
        "mov sp, %0\n"
        "mov x29, #0\n"
        "mov x30, #0\n"
        "br %1\n"
        :
        : "r"(r_sp), "r"(r_entry)
        : "x0", "x30", "memory"
    );
    __builtin_unreachable();
}
#else
#error "unsupported freebsd architecture"
#endif

void _start(void);

static int pread_full(long fd, void *buf, size_t n, uint64_t off) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        long r = sys4(SYS_pread, fd, (long)p, (long)n, (long)off);
        if (r == -4) continue;
        if (r <= 0) return -1;
        p += (size_t)r;
        off += (uint64_t)r;
        n -= (size_t)r;
    }
    return 0;
}

static int write_full(long fd, const uint8_t *buf, size_t n) {
    while (n > 0) {
        long w = sys3(SYS_write, fd, (long)buf, (long)n);
        if (w == -4) continue;
        if (w <= 0) return -1;
        buf += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int mmap_ok(long r) {
    return (uint64_t)r < (uint64_t)(-4095L);
}

static int overlaps_loader(uint64_t start, uint64_t end, uint64_t pc, uint64_t sp) {
    uint64_t pc_lo = (pc > 65536) ? pc - 65536 : 0;
    uint64_t pc_hi = pc + 524288;
    if (!(end <= pc_lo || start >= pc_hi)) return 1;
    uint64_t sp_lo = (sp > 65536) ? sp - 65536 : 0;
    uint64_t sp_hi = sp + 65536;
    if (!(end <= sp_lo || start >= sp_hi)) return 1;
    return 0;
}

#ifdef GOAPE_USE_LZMA
static struct goape_lzma_state g_lzma_st __attribute__((aligned(64)));

static int decompress_zstd_buf_fb(
    void *dctx_unused, uint8_t *out, size_t out_len,
    const uint8_t *src, size_t src_len,
    const uint8_t *dict, size_t dict_len,
    int bcj_arm64, int exdiff
) {
    (void)dctx_unused;
    if (src_len < GOAPE_GLZM_HDR_SIZE || goape_rd32_le(src) != GOAPE_GLZM_MAGIC) return -1;
    uint32_t nf = goape_rd32_le(src + 4);
    if (nf == 0 || nf > 4) return -1;
    size_t sp = GOAPE_GLZM_HDR_SIZE + (size_t)nf * GOAPE_GLZM_ENT_SIZE;
    if (sp > src_len) return -1;
    size_t max_exdiff = (out_len < (256u << 20)) ? (out_len * 2 + (64u << 20)) : (512u << 20);
    if (max_exdiff > (512u << 20)) max_exdiff = (512u << 20);
    size_t cap = exdiff ? max_exdiff : out_len;
    size_t total_rl = 0;
    size_t cur_sp = sp;
    for (uint32_t i = 0; i < nf; i++) {
        const uint8_t *ent = src + GOAPE_GLZM_HDR_SIZE + (size_t)i * GOAPE_GLZM_ENT_SIZE;
        size_t cl = goape_rd32_le(ent + 0);
        size_t rl = goape_rd32_le(ent + 4);
        if (cl < 5 || cl > src_len - cur_sp || rl > cap - total_rl) return -1;
        cur_sp += cl;
        total_rl += rl;
    }
    if (cur_sp != src_len) return -1;

    if (exdiff) {
        if (total_rl == 0) return -1;
        long exbuf = sys6(SYS_mmap, 0, (long)total_rl, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (!mmap_ok(exbuf)) return -1;
        size_t dp = 0;
        for (uint32_t i = 0; i < nf; i++) {
            const uint8_t *ent = src + GOAPE_GLZM_HDR_SIZE + (size_t)i * GOAPE_GLZM_ENT_SIZE;
            size_t cl = goape_rd32_le(ent + 0);
            size_t rl = goape_rd32_le(ent + 4);
            uint8_t pr = (uint8_t)goape_rd32_le(ent + 8);
            if (goape_lzma1_decode(&g_lzma_st, (uint8_t *)(uintptr_t)exbuf + dp, rl, src + sp, cl, pr) != 0) {
                sys2(SYS_munmap, exbuf, (long)total_rl);
                return -1;
            }
            sp += cl;
            dp += rl;
        }
        int rc = goape_exdiff_apply_stream(out, out_len, dict, dict_len, (const uint8_t *)(uintptr_t)exbuf, total_rl, bcj_arm64);
        sys2(SYS_munmap, exbuf, (long)total_rl);
        return rc;
    }
    if (total_rl != out_len) return -1;
    size_t dp = 0;
    for (uint32_t i = 0; i < nf; i++) {
        const uint8_t *ent = src + GOAPE_GLZM_HDR_SIZE + (size_t)i * GOAPE_GLZM_ENT_SIZE;
        size_t cl = goape_rd32_le(ent + 0);
        size_t rl = goape_rd32_le(ent + 4);
        uint8_t pr = (uint8_t)goape_rd32_le(ent + 8);
        if (goape_lzma1_decode(&g_lzma_st, out + dp, rl, src + sp, cl, pr) != 0) return -1;
        if (bcj_arm64) goape_bcj_decode_at(out + dp, rl, dp);
        sp += cl;
        dp += rl;
    }
    return 0;
}
#elif defined(GOAPE_USE_CAPE)
static int decompress_zstd_buf_fb(
    void *cape_st_ptr, uint8_t *out, size_t out_len,
    const uint8_t *src, size_t src_len,
    const uint8_t *dict, size_t dict_len,
    int bcj_arm64, int exdiff
) {
    struct goape_cape_state *st = (struct goape_cape_state *)cape_st_ptr;
    if (!st) return -1;
    if (exdiff && dict && dict_len > 0) {
        size_t gneed = 0;
        int gpr = goape_grlc_probe(src, src_len, &gneed);
        if (gpr < 0) return -1;
        if (gpr > 0) {
            long gm = sys6(SYS_mmap, 0, (long)gneed, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
            if (!mmap_ok(gm)) return -1;
            int grc = goape_grlc_apply(st, &src, &src_len, (uint8_t *)(uintptr_t)dict, dict_len, (uint8_t *)(uintptr_t)gm, gneed);
            sys2(SYS_munmap, gm, (long)gneed);
            if (grc < 0) return -1;
        }
    }
    if (src_len < GOAPE_CAPE_HDR_SIZE || goape_rd32_le(src) != GOAPE_CAPE_MAGIC) return -1;
    uint32_t nf = goape_rd32_le(src + 4);
    if (nf == 0 || nf > 16) return -1;
    size_t sp = GOAPE_CAPE_HDR_SIZE + (size_t)nf * GOAPE_CAPE_ENT_SIZE;
    if (sp > src_len) return -1;
    size_t max_exdiff = (out_len < (256u << 20)) ? (out_len * 2 + (64u << 20)) : (512u << 20);
    if (max_exdiff > (512u << 20)) max_exdiff = (512u << 20);
    size_t cap = exdiff ? max_exdiff : out_len;
    size_t total_rl = 0;
    size_t cur_sp = sp;
    for (uint32_t i = 0; i < nf; i++) {
        const uint8_t *ent = src + GOAPE_CAPE_HDR_SIZE + (size_t)i * GOAPE_CAPE_ENT_SIZE;
        size_t cl = goape_rd32_le(ent + 0);
        size_t rl = goape_rd32_le(ent + 4);
        if (cl > src_len - cur_sp || rl > cap - total_rl || (rl > 0 && cl == 0)) return -1;
        cur_sp += cl;
        total_rl += rl;
    }
    if (cur_sp != src_len) return -1;

    if (exdiff) {
        if (total_rl == 0) return -1;
        long exbuf = sys6(SYS_mmap, 0, (long)total_rl, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (!mmap_ok(exbuf)) return -1;
        size_t dp = 0;
        for (uint32_t i = 0; i < nf; i++) {
            const uint8_t *ent = src + GOAPE_CAPE_HDR_SIZE + (size_t)i * GOAPE_CAPE_ENT_SIZE;
            size_t cl = goape_rd32_le(ent + 0);
            size_t rl = goape_rd32_le(ent + 4);
            if (rl > 0 && goape_cape_decode_frame(st, 0, 0, (uint8_t *)(uintptr_t)exbuf + dp, rl, src + sp, cl) != 0) {
                sys2(SYS_munmap, exbuf, (long)total_rl);
                return -1;
            }
            sp += cl;
            dp += rl;
        }
        int rc = goape_exdiff_apply_stream(out, out_len, dict, dict_len, (const uint8_t *)(uintptr_t)exbuf, total_rl, bcj_arm64 ? GOAPE_BCJ_HOST : GOAPE_BCJ_NONE);
        sys2(SYS_munmap, exbuf, (long)total_rl);
        return rc;
    }
    if (total_rl != out_len) return -1;
    size_t dp = 0;
    int has_wave2 = 0;
    for (uint32_t i = 0; i < nf; i++) {
        const uint8_t *ent = src + GOAPE_CAPE_HDR_SIZE + (size_t)i * GOAPE_CAPE_ENT_SIZE;
        if (goape_rd32_le(ent + 8) & GOAPE_CAPE_WAVE_DICT_FLAG) { has_wave2 = 1; break; }
    }
    for (uint32_t i = 0; i < nf; i++) {
        const uint8_t *ent = src + GOAPE_CAPE_HDR_SIZE + (size_t)i * GOAPE_CAPE_ENT_SIZE;
        size_t cl = goape_rd32_le(ent + 0);
        size_t rl = goape_rd32_le(ent + 4);
        uint32_t aux = goape_rd32_le(ent + 8);
        const uint8_t *fdict = dict;
        size_t fdict_len = dict_len;
        if (aux & GOAPE_CAPE_WAVE_DICT_FLAG) {
            size_t wde = (size_t)(aux & ~GOAPE_CAPE_WAVE_DICT_FLAG);
            if (wde > dp) return -1;
            fdict = out;
            fdict_len = wde;
        }
        if (rl > 0 && goape_cape_decode_frame(st, fdict, fdict_len, out + dp, rl, src + sp, cl) != 0) return -1;
        if (bcj_arm64 && (!has_wave2 || (aux & GOAPE_CAPE_WAVE_DICT_FLAG))) {
            goape_bcj_decode_at(out + dp, rl, dp);
        }
        sp += cl;
        dp += rl;
    }
    if (bcj_arm64 && has_wave2) {
        dp = 0;
        for (uint32_t i = 0; i < nf; i++) {
            const uint8_t *ent = src + GOAPE_CAPE_HDR_SIZE + (size_t)i * GOAPE_CAPE_ENT_SIZE;
            size_t rl = goape_rd32_le(ent + 4);
            uint32_t aux = goape_rd32_le(ent + 8);
            if (!(aux & GOAPE_CAPE_WAVE_DICT_FLAG) && rl > 0) {
                goape_bcj_decode_at(out + dp, rl, dp);
            }
            dp += rl;
        }
    }
    return 0;
}
#else
static uint8_t g_dctx_buf[262144] __attribute__((aligned(64)));

static int decompress_zstd_buf_fb(
    ZSTD_DCtx *dctx, uint8_t *out, size_t out_len,
    const uint8_t *src, size_t src_len,
    const uint8_t *dict, size_t dict_len,
    int bcj_arm64, int exdiff
) {
    if (exdiff) {
        size_t max_exdiff = (out_len < (256u << 20)) ? (out_len * 2 + (64u << 20)) : (512u << 20);
        if (max_exdiff > (512u << 20)) max_exdiff = (512u << 20);
        size_t total_dcs = 0, sp = 0;
        while (sp < src_len) {
            size_t fcs = ZSTD_findFrameCompressedSize(src + sp, src_len - sp);
            if (ZSTD_isError(fcs) || fcs == 0 || fcs > src_len - sp) return -1;
            unsigned long long dcs = ZSTD_getFrameContentSize(src + sp, fcs);
            if (dcs == ZSTD_CONTENTSIZE_UNKNOWN || dcs == ZSTD_CONTENTSIZE_ERROR || dcs > (unsigned long long)(max_exdiff - total_dcs)) return -1;
            total_dcs += (size_t)dcs;
            sp += fcs;
        }
        if (total_dcs == 0) return -1;
        long exbuf = sys6(SYS_mmap, 0, (long)total_dcs, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (!mmap_ok(exbuf)) return -1;
        ZSTD_DCtx_reset(dctx, ZSTD_reset_session_only);
        size_t rn = ZSTD_decompressDCtx(dctx, (void *)(uintptr_t)exbuf, total_dcs, src, src_len);
        int rc = (!ZSTD_isError(rn) && rn == total_dcs)
            ? goape_exdiff_apply_stream(out, out_len, dict, dict_len, (const uint8_t *)(uintptr_t)exbuf, total_dcs, bcj_arm64)
            : -1;
        sys2(SYS_munmap, exbuf, (long)total_dcs);
        return rc;
    }
    ZSTD_DCtx_reset(dctx, ZSTD_reset_session_only);
    size_t rn;
    if (dict && dict_len > 0) {
        rn = ZSTD_decompress_usingDict(dctx, out, out_len, src, src_len, dict, dict_len);
    } else {
        rn = ZSTD_decompressDCtx(dctx, out, out_len, src, src_len);
    }
    if (ZSTD_isError(rn) || rn != out_len) return -1;
    if (bcj_arm64) {
        goape_bcj_decode_chunked_isa(out, out_len, GOAPE_BCJ_HOST);
    }
    return 0;
}
#endif

static uint8_t *decompress_zstd_rec_fb(
    void *dctx, const uint8_t *fbytes, uint64_t file_size,
    const struct goape_entry *e, const char *hdr, size_t hdr_len,
    int apply_bcj, int depth
) {
    if (depth > 6) return 0;
    if (e->raw == 0 || e->len == 0 || e->off > file_size || e->len > file_size - e->off) return 0;
    if (e->dlen > 0 && (e->doff > file_size || e->dlen > file_size - e->doff)) return 0;

    const uint8_t *dict_ptr = 0;
    size_t dict_len = 0;
    long dict_map = 0;
    size_t dict_map_len = 0;
    int dict_mode = e->dflags & GOAPE_DICT_ZSTD;
    int bcj = apply_bcj && ((e->dflags & GOAPE_FILTER_BCJ) != 0);
    int exdiff = (e->dflags & GOAPE_FILTER_EXDIFF) != 0;

    if (e->dlen > 0) {
        if (dict_mode == GOAPE_DICT_RAW) {
            dict_ptr = fbytes + e->doff;
            dict_len = (size_t)e->dlen;
        } else if (dict_mode == GOAPE_DICT_ZSTD && e->draw > 0) {
            struct goape_entry sub;
            if (hdr && goape_find_entry_by_off(hdr, hdr_len, e->doff, &sub)) {
                if (sub.comp != GOAPE_ACTIVE_COMP || sub.len != e->dlen || sub.raw != e->draw) return 0;
                uint8_t *dm = decompress_zstd_rec_fb(dctx, fbytes, file_size, &sub, hdr, hdr_len, 0, depth + 1);
                if (!dm) return 0;
                dict_map = (long)(uintptr_t)dm;
                dict_map_len = (size_t)sub.raw;
            } else {
                dict_map = sys6(SYS_mmap, 0, (long)e->draw, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
                if (!mmap_ok(dict_map)) return 0;
                if (decompress_zstd_buf_fb(dctx, (uint8_t *)(uintptr_t)dict_map, (size_t)e->draw, fbytes + e->doff, (size_t)e->dlen, 0, 0, 0, 0) != 0) {
                    sys2(SYS_munmap, dict_map, (long)e->draw);
                    return 0;
                }
                dict_map_len = (size_t)e->draw;
            }
            dict_ptr = (const uint8_t *)(uintptr_t)dict_map;
            dict_len = dict_map_len;
        } else {
            return 0;
        }
    }

    long out = sys6(SYS_mmap, 0, (long)e->raw, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (!mmap_ok(out)) {
        if (dict_map_len) sys2(SYS_munmap, dict_map, (long)dict_map_len);
        return 0;
    }

    int rc = decompress_zstd_buf_fb(dctx, (uint8_t *)(uintptr_t)out, (size_t)e->raw, fbytes + e->off, (size_t)e->len, dict_ptr, dict_len, bcj, exdiff);
    if (dict_map_len) sys2(SYS_munmap, dict_map, (long)dict_map_len);
    if (rc != 0) {
        sys2(SYS_munmap, out, (long)e->raw);
        return 0;
    }
    if (depth == 0 && (e->dflags & GOAPE_FILTER_GOPCLN)) {
        size_t gidx = goape_gopcln_find_magic((const uint8_t *)(uintptr_t)out, (size_t)e->raw);
        if (gidx != (size_t)-1) {
            size_t sc_len = goape_gopcln_scratch_len_at((const uint8_t *)(uintptr_t)out, (size_t)e->raw, gidx);
            long sc = sc_len ? sys6(SYS_mmap, 0, (long)sc_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0) : -1;
            goape_gopcln_decode_at((uint8_t *)(uintptr_t)out, (size_t)e->raw, gidx,
                                   mmap_ok(sc) ? (uint8_t *)(uintptr_t)sc : 0, mmap_ok(sc) ? sc_len : 0);
            if (mmap_ok(sc)) sys2(SYS_munmap, sc, (long)sc_len);
        }
    }
    return (uint8_t *)(uintptr_t)out;
}

static uint8_t *decompress_zstd(long sfd, uint64_t file_size, const struct goape_entry *e, const char *hdr, size_t hdr_len) {
    long fmap = sys6(SYS_mmap, 0, (long)file_size, PROT_READ, MAP_PRIVATE, sfd, 0);
    if (!mmap_ok(fmap)) return 0;
    void *dctx = 0;
#ifdef GOAPE_USE_CAPE
    long zst = sys6(SYS_mmap, 0, (long)sizeof(struct goape_cape_state), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (!mmap_ok(zst)) {
        sys2(SYS_munmap, fmap, (long)file_size);
        return 0;
    }
    dctx = (void *)(uintptr_t)zst;
#elif !defined(GOAPE_USE_LZMA)
    dctx = ZSTD_initStaticDCtx(g_dctx_buf, sizeof(g_dctx_buf));
    if (!dctx) {
        sys2(SYS_munmap, fmap, (long)file_size);
        return 0;
    }
    ZSTD_DCtx_setParameter((ZSTD_DCtx *)dctx, ZSTD_d_windowLogMax, 28);
#endif
    uint8_t *out = decompress_zstd_rec_fb(dctx, (const uint8_t *)(uintptr_t)fmap, file_size, e, hdr, hdr_len, 1, 0);
#ifdef GOAPE_USE_CAPE
    sys2(SYS_munmap, zst, (long)sizeof(struct goape_cape_state));
#endif
    sys2(SYS_munmap, fmap, (long)file_size);
    return out;
}

static char g_goape_exe_env[4200];

static void build_goape_exe_env_fb(const char *self_path) {
    g_goape_exe_env[0] = '\0';
    if (!self_path || !self_path[0]) return;
    long pid = sys1(SYS_getpid, 0);
    if (pid <= 0) return;
    char *p = g_goape_exe_env;
    char *end = g_goape_exe_env + sizeof(g_goape_exe_env) - 1;
    const char *pfx = "GOAPE_EXE=";
    while (*pfx && p < end) *p++ = *pfx++;
    char dbuf[24];
    int dn = 0;
    uint64_t u = (uint64_t)pid;
    while (u > 0 && dn < (int)sizeof(dbuf)) {
        dbuf[dn++] = (char)('0' + (u % 10));
        u /= 10;
    }
    while (dn > 0 && p < end) *p++ = dbuf[--dn];
    if (p >= end) { g_goape_exe_env[0] = '\0'; return; }
    *p++ = ':';
    if (self_path[0] != '/') {
        char cwd[2048];
        if (sys2(SYS___getcwd, (long)cwd, (long)sizeof(cwd)) == 0 && cwd[0] == '/') {
            size_t cl = goape_strlen(cwd);
            if (p + cl + 1 >= end) { g_goape_exe_env[0] = '\0'; return; }
            memcpy(p, cwd, cl);
            p += cl;
            if (cl > 0 && p[-1] != '/') *p++ = '/';
        }
    }
    size_t sl = goape_strlen(self_path);
    if (p + sl >= end) { g_goape_exe_env[0] = '\0'; return; }
    memcpy(p, self_path, sl);
    p[sl] = '\0';
}

static void try_exec_elf_in_memory(
    long sfd, uint64_t off, const uint8_t *mem_buf, uint64_t len,
    long *sp, int arg_shift, const char *self_path, char *orig_argv0
) {
    if (len < sizeof(Elf64_Ehdr)) return;

    Elf64_Ehdr eh;
    if (mem_buf) {
        memcpy(&eh, mem_buf, sizeof(eh));
    } else {
        if (pread_full(sfd, &eh, sizeof(eh), off) != 0) return;
    }

    if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' || eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F') return;
    if (eh.e_ident[4] != 2 || eh.e_ident[5] != 1) return;
    if (eh.e_type != ET_EXEC || eh.e_machine != HOST_EM) return;
    if (eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 16) return;
    if (eh.e_phoff > len || (uint64_t)eh.e_phnum * sizeof(Elf64_Phdr) > len - eh.e_phoff) return;

    Elf64_Phdr phdrs[16];
    if (mem_buf) {
        memcpy(phdrs, mem_buf + eh.e_phoff, (size_t)eh.e_phnum * sizeof(Elf64_Phdr));
    } else {
        if (pread_full(sfd, phdrs, (size_t)eh.e_phnum * sizeof(Elf64_Phdr), off + eh.e_phoff) != 0) return;
    }

    long argc = sp[0];
    long *envp = sp + 1 + argc + 1;
    long *auxv = envp;
    while (*auxv != 0) auxv++;
    auxv++;

    uint64_t pagesz = 4096;
    for (long *a = auxv; a[0] != AT_NULL; a += 2) {
        if (a[0] == AT_PAGESZ && a[1] >= 4096) {
            pagesz = (uint64_t)a[1];
            break;
        }
    }
    uint64_t pmask = pagesz - 1;

    uint64_t self_pc = (uint64_t)(uintptr_t)&_start;
    uint64_t self_sp = (uint64_t)(uintptr_t)sp;
    uint64_t phdr_vaddr = 0;

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type == PT_INTERP || ph->p_type == PT_DYNAMIC) return;
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;
        if (ph->p_filesz > ph->p_memsz) return;
        if (ph->p_offset > len || ph->p_filesz > len - ph->p_offset) return;
        if (ph->p_vaddr > UINT64_MAX - ph->p_memsz) return;
        if (!mem_buf && (((off + ph->p_offset) & pmask) != (ph->p_vaddr & pmask))) return;

        uint64_t seg_lo = ph->p_vaddr & ~pmask;
        uint64_t seg_hi = (ph->p_vaddr + ph->p_memsz + pmask) & ~pmask;
        if (seg_hi <= seg_lo) return;
        if (overlaps_loader(seg_lo, seg_hi, self_pc, self_sp)) return;
        if (mem_buf) {
            uint64_t mb_lo = (uint64_t)(uintptr_t)mem_buf;
            uint64_t mb_hi = mb_lo + ((len + pmask) & ~pmask);
            if (!(seg_hi <= mb_lo || seg_lo >= mb_hi)) return;
        }
        if (eh.e_phoff >= ph->p_offset &&
            eh.e_phoff + (uint64_t)eh.e_phnum * sizeof(Elf64_Phdr) <= ph->p_offset + ph->p_filesz) {
            phdr_vaddr = ph->p_vaddr + (eh.e_phoff - ph->p_offset);
        }
    }

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) continue;

        int prot = 0;
        if (ph->p_flags & PF_R) prot |= PROT_READ;
        if (ph->p_flags & PF_W) prot |= PROT_WRITE;
        if (ph->p_flags & PF_X) prot |= PROT_EXEC;

        uint64_t map_start = ph->p_vaddr & ~pmask;
        uint64_t file_end = ph->p_vaddr + ph->p_filesz;
        uint64_t mem_end = ph->p_vaddr + ph->p_memsz;
        uint64_t file_map_end = (file_end + pmask) & ~pmask;
        uint64_t mem_map_end = (mem_end + pmask) & ~pmask;

        if (mem_buf) {
            long r = sys6(SYS_mmap, (long)map_start, (long)(mem_map_end - map_start),
                          PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0);
            if ((uint64_t)r != map_start) sys1(SYS_exit, 126);
            if (ph->p_filesz > 0) {
                memcpy((void *)(uintptr_t)ph->p_vaddr, mem_buf + ph->p_offset, (size_t)ph->p_filesz);
            }
            if (prot != (PROT_READ | PROT_WRITE)) {
                sys3(SYS_mprotect, (long)map_start, (long)(mem_map_end - map_start), prot);
            }
#if defined(__aarch64__) || defined(__arm64__)
            if (prot & PROT_EXEC) {
                goape_flush_icache_arm64((void *)(uintptr_t)map_start, (size_t)(mem_map_end - map_start));
            }
#endif
        } else {
            if (ph->p_filesz > 0) {
                uint64_t file_off = (off + ph->p_offset) & ~pmask;
                int need_zero = (ph->p_memsz > ph->p_filesz) && (file_end < file_map_end);
                int map_prot = need_zero ? (prot | PROT_WRITE) : prot;
                long r = sys6(SYS_mmap, (long)map_start, (long)(file_map_end - map_start),
                              map_prot, MAP_PRIVATE | MAP_FIXED, sfd, (long)file_off);
                if ((uint64_t)r != map_start) sys1(SYS_exit, 126);
                if (need_zero) {
                    uint64_t zend = mem_end < file_map_end ? mem_end : file_map_end;
                    memset((void *)(uintptr_t)file_end, 0, (size_t)(zend - file_end));
                    if (map_prot != prot) {
                        sys3(SYS_mprotect, (long)map_start, (long)(file_map_end - map_start), prot);
                    }
#if defined(__aarch64__) || defined(__arm64__)
                    if (prot & PROT_EXEC) {
                        goape_flush_icache_arm64((void *)(uintptr_t)map_start, (size_t)(file_map_end - map_start));
                    }
#endif
                }
            } else {
                file_map_end = map_start;
            }
            if (mem_map_end > file_map_end) {
                long r = sys6(SYS_mmap, (long)file_map_end, (long)(mem_map_end - file_map_end),
                              prot, MAP_PRIVATE | MAP_FIXED | MAP_ANON, -1, 0);
                if ((uint64_t)r != file_map_end) sys1(SYS_exit, 126);
            }
        }
    }

    if (mem_buf) sys2(SYS_munmap, (long)(uintptr_t)mem_buf, (long)len);
    sys1(SYS_close, sfd);

    long *aux_end = auxv;
    for (; aux_end[0] != AT_NULL; aux_end += 2) {
        if (aux_end[0] == AT_PHDR && phdr_vaddr) aux_end[1] = (long)phdr_vaddr;
        else if (aux_end[0] == AT_PHENT)         aux_end[1] = (long)sizeof(Elf64_Phdr);
        else if (aux_end[0] == AT_PHNUM)         aux_end[1] = (long)eh.e_phnum;
        else if (aux_end[0] == AT_ENTRY)         aux_end[1] = (long)eh.e_entry;
        else if (aux_end[0] == AT_EXECPATH)      aux_end[1] = (long)self_path;
    }
    aux_end += 2;

    build_goape_exe_env_fb(self_path);
    long *new_sp;
    if (g_goape_exe_env[0] != '\0' && (arg_shift == 4 || arg_shift == 1)) {
        new_sp = (arg_shift == 4) ? (sp + 2) : sp;
        new_sp[0] = argc - arg_shift;
        new_sp[1] = (long)orig_argv0;
        long *dst = new_sp + 2;
        long *src = sp + 1 + arg_shift + 1;
        while (src < envp) *dst++ = *src++;
        while (*src != 0) *dst++ = *src++;
        *dst++ = (long)g_goape_exe_env;
        *dst++ = 0;
        src++;
        if (dst != src) {
            while (src < aux_end) *dst++ = *src++;
        }
    } else if (arg_shift == 4) {
        new_sp = sp + 4;
        new_sp[0] = argc - 4;
        new_sp[1] = (long)orig_argv0;
    } else {
        new_sp = sp;
        new_sp[0] = argc - arg_shift;
        new_sp[1] = (long)orig_argv0;
        long *src = sp + 1 + arg_shift + 1;
        long *dst = new_sp + 2;
        while (src < aux_end) *dst++ = *src++;
    }

    jump_elf(eh.e_entry, new_sp);
}

static __attribute__((used, noinline)) void loader_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;

    if (argc < 2) sys1(SYS_exit, 125);

    if (goape_streq(argv[1], "--go-ape-assimilate")) {
        if (argc < 4) sys1(SYS_exit, 125);
        long sfd = sys4(SYS_openat, AT_FDCWD, (long)argv[2], O_RDONLY, 0);
        if (sfd < 0) sys1(SYS_exit, 125);
        char hdr[4096];
        long n = sys4(SYS_pread, sfd, (long)hdr, sizeof(hdr), 0);
        struct goape_entry e;
        if (n <= 0 || goape_parse_entry_key(hdr, (size_t)n, TARGET_KEY, &e) != 0) sys1(SYS_exit, 125);
        long fsz = sys3(SYS_lseek, sfd, 0, SEEK_END);
        if (fsz <= 0) sys1(SYS_exit, 125);

        uint8_t *decomp = 0;
        if (e.comp == GOAPE_ACTIVE_COMP) {
            decomp = decompress_zstd(sfd, (uint64_t)fsz, &e, hdr, (size_t)n);
            if (!decomp) sys1(SYS_exit, 125);
        } else if (e.comp != GOAPE_COMP_NONE) {
            sys1(SYS_exit, 125);
        }

        sys1(SYS_umask, 0);
        long dfd = sys4(SYS_openat, AT_FDCWD, (long)argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0755);
        if (dfd < 0) sys1(SYS_exit, 125);

        int ok = 0;
        if (decomp) {
            ok = (write_full(dfd, decomp, (size_t)e.raw) == 0);
            sys2(SYS_munmap, (long)(uintptr_t)decomp, (long)e.raw);
        } else {
            char buf[16384];
            uint64_t rem = e.len, cur = e.off;
            ok = 1;
            while (rem > 0) {
                size_t want = rem > sizeof(buf) ? sizeof(buf) : (size_t)rem;
                if (pread_full(sfd, buf, want, cur) != 0 || write_full(dfd, (const uint8_t *)buf, want) != 0) {
                    ok = 0;
                    break;
                }
                cur += want;
                rem -= want;
            }
        }
        sys1(SYS_close, dfd);
        sys1(SYS_close, sfd);
        if (!ok) {
            sys1(SYS_unlink, (long)argv[3]);
            sys1(SYS_exit, 125);
        }
        sys1(SYS_exit, 0);
    }

    const char *self_path;
    char *orig_argv0;
    const char *cache_dir = 0;
    int arg_shift;

    if (goape_streq(argv[1], "--go-ape-run")) {
        if (argc < 5) sys1(SYS_exit, 125);
        self_path = argv[2];
        orig_argv0 = argv[3];
        cache_dir = argv[4];
        arg_shift = 4;
    } else {
        self_path = argv[1];
        orig_argv0 = argv[1];
        arg_shift = 1;
    }

    long sfd = sys4(SYS_openat, AT_FDCWD, (long)self_path, O_RDONLY, 0);
    if (sfd < 0) sys1(SYS_exit, 125);

    char hdr[4096];
    long n = sys4(SYS_pread, sfd, (long)hdr, sizeof(hdr), 0);
    if (n <= 0) sys1(SYS_exit, 125);

    struct goape_entry e;
    if (goape_parse_entry_key(hdr, (size_t)n, TARGET_KEY, &e) != 0) sys1(SYS_exit, 125);

    if (e.comp == GOAPE_COMP_NONE) {
        try_exec_elf_in_memory(sfd, e.off, 0, e.len, sp, arg_shift, self_path, orig_argv0);
    } else if (e.comp == GOAPE_ACTIVE_COMP) {
        long fsz = sys3(SYS_lseek, sfd, 0, SEEK_END);
        if (fsz <= 0) sys1(SYS_exit, 125);
        uint8_t *decomp = decompress_zstd(sfd, (uint64_t)fsz, &e, hdr, (size_t)n);
        if (!decomp) sys1(SYS_exit, 125);
        try_exec_elf_in_memory(sfd, 0, decomp, e.raw, sp, arg_shift, self_path, orig_argv0);
        sys2(SYS_munmap, (long)(uintptr_t)decomp, (long)e.raw);
    } else if (e.comp == GOAPE_COMP_GZIP && cache_dir) {
        argv[arg_shift] = orig_argv0;
        char **child_argv = &argv[arg_shift];
        char dst[1024];
        size_t clen = goape_strlen(cache_dir);
        if (clen > 0 && clen + 1 + 16 + 1 < sizeof(dst)) {
            for (size_t i = 0; i < clen; i++) dst[i] = cache_dir[i];
            dst[clen] = '/';
            for (size_t i = 0; i < 17; i++) dst[clen + 1 + i] = e.hash[i];
            if (sys4(SYS_faccessat, AT_FDCWD, (long)dst, X_OK, 0) == 0) {
                sys1(SYS_close, sfd);
                sys3(SYS_execve, (long)dst, (long)child_argv, (long)envp);
            }
        }
    }

    sys1(SYS_close, sfd);
    sys1(SYS_exit, 125);
}

#if defined(__x86_64__)
__attribute__((naked)) void _start(void) {
    /* FreeBSD kernel passes pointer to [argc, argv...] in %rdi. */
    __asm__ volatile(
        "and $-16, %rsp\n"
        "call loader_main\n"
        "ud2\n"
    );
}
#elif defined(__aarch64__)
__attribute__((naked)) void _start(void) {
    /* FreeBSD kernel passes pointer to [argc, argv...] in x0. */
    __asm__ volatile(
        "mov x9, sp\n"
        "and sp, x9, #-16\n"
        "bl loader_main\n"
        "brk #0\n"
    );
}
#endif
