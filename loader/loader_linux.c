// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

/*
 * go-ape zero-libc native fast-loader for Linux (x86_64 & aarch64).
 *
 * Matches Cosmopolitan's ape/loader.c zero-copy execution architecture, extended
 * with built-in RFC 8878 Zstd + cross-OS dictionary delta decompression:
 *   - Uncompressed static ELF64 (comp=0, ET_EXEC, no PT_INTERP):
 *     demand-pages PT_LOAD segments directly from the APE file via zero-copy
 *     mmap(MAP_PRIVATE|MAP_FIXED, sfd, off+p_offset), patches auxv in-place,
 *     and jumps straight to e_entry (ZERO copies, ZERO disk writes, O(1) cold start!).
 *   - Zstd / Zstd+Delta static ELF64 (comp=2, ET_EXEC, no PT_INTERP):
 *     decompresses (optionally using the Windows PE or sibling arm64 base as a raw
 *     Zstd dictionary) directly into RAM, maps PT_LOAD segments into memory, frees
 *     temp buffers, patches auxv in-place, and jumps straight to e_entry!
 *       * ZERO disk writes, ZERO memfd_create, ZERO 2nd execve!
 *   - Dynamic / PIE ELF fallback (PT_INTERP or ET_DYN):
 *     executes directly from RAM via memfd_create + sendfile/write + execveat(AT_EMPTY_PATH).
 *   - Warm gzip binary (comp=1): execve()s cached binary directly if present.
 *
 * Invocation modes:
 *   Shell mode:      go-ape-ldr --go-ape-run <self_path> <orig_argv0> <cache_dir> [args...]
 *   Assimilate mode: go-ape-ldr --go-ape-assimilate <self_path> <dst_path>
 *   Direct / binfmt_misc mode: go-ape-ldr <self_path> [args...]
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

#define O_RDONLY       0
#define O_WRONLY       1
#define O_CREAT        0100
#define O_TRUNC        01000
#define SEEK_END       2
#define AT_FDCWD       (-100)
#define AT_EMPTY_PATH  0x1000
#define MFD_CLOEXEC    0x0001
#define X_OK           1

#define PROT_READ      0x1
#define PROT_WRITE     0x2
#define PROT_EXEC      0x4
#define MAP_PRIVATE    0x02
#define MAP_FIXED      0x10
#define MAP_ANONYMOUS  0x20
#define MREMAP_MAYMOVE 1
#define MREMAP_FIXED   2

#define CLONE_VM             0x00000100
#define CLONE_FS             0x00000200
#define CLONE_FILES          0x00000400
#define CLONE_SIGHAND        0x00000800
#define CLONE_THREAD         0x00010000
#define CLONE_CHILD_CLEARTID 0x00200000
#define CLONE_CHILD_SETTID   0x01000000
#define FUTEX_WAIT           0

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
#define AT_EXECFN      31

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
#define TARGET_KEY       "#z:lx "
#define HOST_EM          62
#define SYS_write        1
#define SYS_close        3
#define SYS_lseek        8
#define SYS_mmap         9
#define SYS_mprotect     10
#define SYS_munmap       11
#define SYS_pread64      17
#define SYS_mremap       25
#define SYS_getpid       39
#define SYS_sendfile     40
#define SYS_clone        56
#define SYS_execve       59
#define SYS_exit         60
#define SYS_getcwd       79
#define SYS_umask        95
#define SYS_futex        202
#define SYS_exit_group   231
#define SYS_openat       257
#define SYS_unlinkat     263
#define SYS_faccessat    269
#define SYS_memfd_create 319
#define SYS_execveat     322

static inline long sys0(long n) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n) : "rcx", "r11", "memory");
    return r;
}
static inline long sys1(long n, long a1) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
    return r;
}
static inline long sys2(long n, long a1, long a2) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return r;
}
static inline long sys3(long n, long a1, long a2, long a3) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}
static inline long sys4(long n, long a1, long a2, long a3, long a4) {
    long r;
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}
static inline long sys5(long n, long a1, long a2, long a3, long a4, long a5) {
    long r;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
    return r;
}
static inline long sys6(long n, long a1, long a2, long a3, long a4, long a5, long a6) {
    long r;
    register long r10 __asm__("r10") = a4;
    register long r8  __asm__("r8")  = a5;
    register long r9  __asm__("r9")  = a6;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}

__attribute__((noreturn))
static void jump_elf(uint64_t entry, long *new_sp) {
    __asm__ volatile(
        "mov %0, %%rsp\n"
        "xor %%rdx, %%rdx\n"
        "xor %%rbp, %%rbp\n"
        "jmp *%1\n"
        :
        : "S"(new_sp), "a"(entry)
        : "rdx", "memory"
    );
    __builtin_unreachable();
}

static long spawn_thread(void (*fn)(void *), void *arg, uint8_t *stack_top, int *ctid) {
    uint64_t *csp = (uint64_t *)((uintptr_t)stack_top & ~(uintptr_t)15);
    *--csp = (uint64_t)(uintptr_t)fn;
    *--csp = (uint64_t)(uintptr_t)arg;
    long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                 CLONE_THREAD | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    long r;
    register long r10 __asm__("r10") = (long)(uintptr_t)ctid;
    register long r8  __asm__("r8")  = 0;
    __asm__ volatile(
        "syscall\n"
        "test %%rax, %%rax\n"
        "jnz 1f\n"
        "pop %%rdi\n"
        "pop %%rax\n"
        "call *%%rax\n"
        "mov $60, %%eax\n"
        "xor %%edi, %%edi\n"
        "syscall\n"
        "1:\n"
        : "=a"(r)
        : "a"((long)SYS_clone), "D"(flags), "S"(csp), "d"((long)0), "r"(r10), "r"(r8)
        : "rcx", "r11", "memory"
    );
    return r;
}

#elif defined(__aarch64__)
#define TARGET_KEY       "#z:la "
#define HOST_EM          183
#define SYS_getcwd       17
#define SYS_unlinkat     35
#define SYS_faccessat    48
#define SYS_openat       56
#define SYS_close        57
#define SYS_lseek        62
#define SYS_write        64
#define SYS_pread64      67
#define SYS_sendfile     71
#define SYS_exit         93
#define SYS_exit_group   94
#define SYS_futex        98
#define SYS_umask        166
#define SYS_getpid       172
#define SYS_munmap       215
#define SYS_mremap       216
#define SYS_clone        220
#define SYS_execve       221
#define SYS_mmap         222
#define SYS_mprotect     226
#define SYS_memfd_create 279
#define SYS_execveat     281

static inline long sys0(long n) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0");
    __asm__ volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline long sys1(long n, long a1) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
    return x0;
}
static inline long sys2(long n, long a1, long a2) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
}
static inline long sys3(long n, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
    return x0;
}
static inline long sys4(long n, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
static inline long sys5(long n, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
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
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}

__attribute__((noreturn))
static void jump_elf(uint64_t entry, long *new_sp) {
    register uint64_t r_entry __asm__("x16") = entry;
    register long *r_sp __asm__("x17") = new_sp;
    __asm__ volatile(
        "mov sp, %0\n"
        "mov x0, #0\n"
        "mov x29, #0\n"
        "mov x30, #0\n"
        "br %1\n"
        :
        : "r"(r_sp), "r"(r_entry)
        : "x0", "x30", "memory"
    );
    __builtin_unreachable();
}

static long spawn_thread(void (*fn)(void *), void *arg, uint8_t *stack_top, int *ctid) {
    uint64_t *csp = (uint64_t *)((uintptr_t)stack_top & ~(uintptr_t)15);
    *--csp = (uint64_t)(uintptr_t)fn;
    *--csp = (uint64_t)(uintptr_t)arg;
    long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                 CLONE_THREAD | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
    register long x8 __asm__("x8") = SYS_clone;
    register long x0 __asm__("x0") = flags;
    register long x1 __asm__("x1") = (long)(uintptr_t)csp;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = (long)(uintptr_t)ctid;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldp x0, x1, [sp], #16\n"
        "blr x1\n"
        "mov x0, #0\n"
        "mov x8, #93\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
        : "memory"
    );
    return x0;
}
#else
#error "unsupported linux architecture"
#endif

void _start(void);

static int pread_full(long fd, void *buf, size_t n, uint64_t off) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        long r = sys4(SYS_pread64, fd, (long)p, (long)n, (long)off);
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

#ifdef GOAPE_USE_CAPE
#define MAX_ZSTD_THREADS 32
#define MAX_CAPE_WORKERS 16
/* CAPE decoder states are dynamically mmap'd per decode call to keep static BSS minimal. */
static uint8_t g_worker_stacks[MAX_CAPE_WORKERS - 1][16384] __attribute__((aligned(16)));
#else
#define MAX_ZSTD_THREADS 4
#ifdef GOAPE_USE_LZMA
static struct goape_lzma_state g_lzma_state[MAX_ZSTD_THREADS] __attribute__((aligned(64)));
#else
static uint8_t g_dctx_buf[MAX_ZSTD_THREADS][196608] __attribute__((aligned(64)));
#endif
static uint8_t g_worker_stacks[MAX_ZSTD_THREADS - 1][32768] __attribute__((aligned(16)));
#endif

static int overlaps_loader(uint64_t start, uint64_t end, uint64_t pc, uint64_t sp) {
    uint64_t pc_lo = (pc > 65536) ? pc - 65536 : 0;
    uint64_t pc_hi = pc + 2097152; /* covers loader code + ~900 KiB BSS */
    if (!(end <= pc_lo || start >= pc_hi)) return 1;
    uint64_t sp_lo = (sp > 65536) ? sp - 65536 : 0;
    uint64_t sp_hi = sp + 65536;
    if (!(end <= sp_lo || start >= sp_hi)) return 1;
    return 0;
}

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

static void zstd_frame_worker(void *arg) {
    struct zstd_frame_job *j = (struct zstd_frame_job *)arg;
#ifdef GOAPE_USE_LZMA
    if (goape_lzma1_decode(j->lzma_st, j->dst, j->dst_len, j->src, j->src_len, j->lzma_prop) != 0) {
        j->ok = 0;
        return;
    }
#elif defined(GOAPE_USE_CAPE)
    if (j->dst_len > 0) {
        const uint8_t *d = j->exdiff ? 0 : j->dict;
        size_t dl = j->exdiff ? 0 : j->dict_len;
        if (goape_cape_decode_frame(j->cape_st, d, dl, j->dst, j->dst_len, j->src, j->src_len) != 0) {
            j->ok = 0;
            return;
        }
    }
    if (j->exdiff && j->ex_fused) {
        if (j->dst_len < GOAPE_GXDF_HDR_SIZE ||
            goape_rd32_le(j->dst + 4) != j->ex_out_off ||
            goape_rd32_le(j->dst + 8) != j->ex_out_len) {
            j->ok = 0;
            return;
        }
        size_t w = 0;
        if (goape_exdiff_apply_chunk(j->final_out, j->final_out_len, j->dict, j->dict_len,
                                     j->dst, j->dst_len,
                                     j->bcj_arm64 ? GOAPE_BCJ_HOST : GOAPE_BCJ_NONE, &w) != 0 ||
            w != j->ex_out_len) {
            j->ok = 0;
            return;
        }
        j->written = w;
    }
#else
    ZSTD_DCtx *dctx = ZSTD_initStaticDCtx(j->dctx_buf, j->dctx_buf_sz);
    if (!dctx) {
        j->ok = 0;
        return;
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
        return;
    }
#endif
    if (!j->exdiff && j->bcj_arm64) {
        goape_bcj_decode_at(j->dst, j->dst_len, j->dst_off);
    }
    j->ok = 1;
}

#ifdef GOAPE_USE_CAPE
static struct goape_cape_state *g_cape_states = 0;
static size_t g_cape_states_bytes = 0;
static uint32_t g_cape_states_cap = 0;

struct linux_cape_pool {
    struct zstd_frame_job *jobs;
    const int             *indices;
    int                    count;
    int                    next_idx;
};

struct linux_cape_warg {
    struct linux_cape_pool  *pool;
    struct goape_cape_state *st;
};

static void linux_cape_pool_worker(void *arg) {
    struct linux_cape_warg *wa = (struct linux_cape_warg *)arg;
    struct linux_cape_pool *pool = wa->pool;
    for (;;) {
        int pos = __atomic_fetch_add(&pool->next_idx, 1, __ATOMIC_RELAXED);
        if (pos >= pool->count) break;
        int idx = pool->indices ? pool->indices[pos] : pos;
        pool->jobs[idx].cape_st = wa->st;
        zstd_frame_worker(&pool->jobs[idx]);
    }
}

static void run_cape_pool_linux(struct zstd_frame_job *jobs, const int *indices, int count, struct goape_cape_state *states) {
    int nworkers = (count < MAX_CAPE_WORKERS) ? count : MAX_CAPE_WORKERS;
    if (nworkers < 1) return;
    struct linux_cape_pool pool;
    pool.jobs = jobs;
    pool.indices = indices;
    pool.count = count;
    pool.next_idx = 0;
    struct linux_cape_warg wargs[MAX_CAPE_WORKERS];
    for (int i = 0; i < nworkers; i++) {
        wargs[i].pool = &pool;
        wargs[i].st = &states[i];
    }
    if (nworkers == 1) {
        linux_cape_pool_worker(&wargs[0]);
        return;
    }
    int ctids[MAX_CAPE_WORKERS];
    int spawned[MAX_CAPE_WORKERS];
    for (int i = 1; i < nworkers; i++) {
        ctids[i] = 1;
        long tid = spawn_thread(linux_cape_pool_worker, &wargs[i],
                                g_worker_stacks[i - 1] + sizeof(g_worker_stacks[0]), &ctids[i]);
        spawned[i] = (tid > 0) ? 1 : 0;
    }
    linux_cape_pool_worker(&wargs[0]);
    for (int i = 1; i < nworkers; i++) {
        if (spawned[i]) {
            int v;
            while ((v = __atomic_load_n(&ctids[i], __ATOMIC_ACQUIRE)) != 0) {
                sys4(SYS_futex, (long)(uintptr_t)&ctids[i], FUTEX_WAIT, v, 0);
            }
        }
    }
}
#endif

struct linux_pctab_job {
    uint8_t *buf;
    size_t   len;
    size_t   gidx;
    uint8_t *scratch;
    size_t   scratch_len;
};

static void linux_pctab_worker(void *arg) {
    struct linux_pctab_job *j = (struct linux_pctab_job *)arg;
    goape_gopcln_decode_pctab_at(j->buf, j->len, j->gidx, j->scratch, j->scratch_len);
}

static int decompress_zstd_buf(
    uint8_t *out, size_t out_len,
    const uint8_t *src, size_t src_len,
    const uint8_t *dict, size_t dict_len,
    int bcj_arm64, int exdiff
) {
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
        jobs[i].dst = 0;
        jobs[i].dst_len = rl;
        jobs[i].dst_off = dp;
        jobs[i].final_out = out;
        jobs[i].final_out_len = out_len;
        jobs[i].dict = dict;
        jobs[i].dict_len = dict_len;
        jobs[i].bcj_arm64 = bcj_arm64;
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
            if (!g_cape_states || g_cape_states_cap < 1) {
                size_t need1 = sizeof(struct goape_cape_state);
                long m = sys6(SYS_mmap, 0, (long)need1, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (!mmap_ok(m)) return -1;
                g_cape_states = (struct goape_cape_state *)(uintptr_t)m;
                g_cape_states_bytes = need1;
                g_cape_states_cap = 1;
            }
            long gm = sys6(SYS_mmap, 0, (long)gneed, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (!mmap_ok(gm)) return -1;
            int grc = goape_grlc_apply(&g_cape_states[0], &src, &src_len, (uint8_t *)(uintptr_t)dict, dict_len, (uint8_t *)(uintptr_t)gm, gneed);
            sys2(SYS_munmap, gm, (long)gneed);
            if (grc < 0) return -1;
        }
    }
    if (src_len < GOAPE_CAPE_HDR_SIZE || goape_rd32_le(src) != GOAPE_CAPE_MAGIC) return -1;
    uint32_t nf = goape_rd32_le(src + 4);
    if (nf == 0 || nf > MAX_ZSTD_THREADS) return -1;
    size_t data_off = GOAPE_CAPE_HDR_SIZE + (size_t)nf * GOAPE_CAPE_ENT_SIZE;
    if (data_off > src_len) return -1;
    uint32_t cap_need = (nf < MAX_CAPE_WORKERS) ? nf : MAX_CAPE_WORKERS;
    if (!g_cape_states || g_cape_states_cap < cap_need) {
        if (g_cape_states) {
            sys2(SYS_munmap, (long)(uintptr_t)g_cape_states, (long)g_cape_states_bytes);
            g_cape_states = 0;
            g_cape_states_bytes = 0;
            g_cape_states_cap = 0;
        }
        size_t need = (size_t)cap_need * sizeof(struct goape_cape_state);
        long m = sys6(SYS_mmap, 0, (long)need, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (!mmap_ok(m)) return -1;
        g_cape_states = (struct goape_cape_state *)(uintptr_t)m;
        g_cape_states_bytes = need;
        g_cape_states_cap = cap_need;
    }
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
        jobs[i].dst = 0;
        jobs[i].dst_len = rl;
        jobs[i].dst_off = dp;
        jobs[i].final_out = out;
        jobs[i].final_out_len = out_len;
        jobs[i].dict = dict;
        jobs[i].dict_len = dict_len;
        jobs[i].bcj_arm64 = bcj_arm64;
        jobs[i].exdiff = exdiff;
        jobs[i].cape_st = 0;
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
    if (has_wave2 && bcj_arm64) {
        for (int i = 0; i < nframes; i++) {
            if (jobs[i].wave_dict_end == 0) jobs[i].bcj_arm64 = 0;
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
        jobs[nframes].dst = 0;
        jobs[nframes].dst_len = (size_t)dcs;
        jobs[nframes].dst_off = dp;
        jobs[nframes].final_out = out;
        jobs[nframes].final_out_len = out_len;
        jobs[nframes].dict = dict;
        jobs[nframes].dict_len = dict_len;
        jobs[nframes].bcj_arm64 = bcj_arm64;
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
        long exbuf = sys6(SYS_mmap, 0, (long)dp, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (!mmap_ok(exbuf)) {
            return -1;
        }
        for (int i = 0; i < nframes; i++) {
            jobs[i].dst = (uint8_t *)(uintptr_t)exbuf + jobs[i].dst_off;
        }
#ifdef GOAPE_USE_CAPE
        run_cape_pool_linux(jobs, 0, nframes, cape_states);
        int all_ok = 1;
        for (int i = 0; i < nframes; i++) {
            if (!jobs[i].ok) all_ok = 0;
        }
#else
        int ctids[MAX_ZSTD_THREADS];
        int spawned[MAX_ZSTD_THREADS];
        for (int i = 1; i < nframes; i++) {
            ctids[i] = 1;
            long tid = spawn_thread(zstd_frame_worker, &jobs[i],
                                    g_worker_stacks[i - 1] + sizeof(g_worker_stacks[0]), &ctids[i]);
            if (tid > 0) {
                spawned[i] = 1;
            } else {
                spawned[i] = 0;
                zstd_frame_worker(&jobs[i]);
            }
        }
        zstd_frame_worker(&jobs[0]);
        int all_ok = jobs[0].ok;
        for (int i = 1; i < nframes; i++) {
            if (spawned[i]) {
                int v;
                while ((v = __atomic_load_n(&ctids[i], __ATOMIC_ACQUIRE)) != 0) {
                    sys4(SYS_futex, (long)(uintptr_t)&ctids[i], FUTEX_WAIT, v, 0);
                }
            }
            if (!jobs[i].ok) all_ok = 0;
        }
#endif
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
                                              (const uint8_t *)(uintptr_t)exbuf, dp,
                                              bcj_arm64 ? GOAPE_BCJ_HOST : GOAPE_BCJ_NONE);
            }
        }
        sys2(SYS_munmap, exbuf, (long)dp);
        return rc;
    }

    if (nframes >= 1 && sp == src_len && dp == out_len) {
        for (int i = 0; i < nframes; i++) {
            jobs[i].dst = out + jobs[i].dst_off;
        }
#ifdef GOAPE_USE_CAPE
        if (has_wave2) {
            int all_ok = 1;
            for (int wave = 0; wave < 2 && all_ok; wave++) {
                int wlist[MAX_ZSTD_THREADS];
                int wn = 0;
                for (int i = 0; i < nframes; i++) {
                    if ((wave == 0 && jobs[i].wave_dict_end == 0) || (wave == 1 && jobs[i].wave_dict_end > 0)) {
                        wlist[wn++] = i;
                    }
                }
                if (wn == 0) continue;
                run_cape_pool_linux(jobs, wlist, wn, cape_states);
                for (int k = 0; k < wn; k++) {
                    if (!jobs[wlist[k]].ok) all_ok = 0;
                }
            }
            if (all_ok && bcj_arm64) {
                for (int i = 0; i < nframes; i++) {
                    if (jobs[i].wave_dict_end == 0 && jobs[i].dst_len > 0) {
                        goape_bcj_decode_at(jobs[i].dst, jobs[i].dst_len, jobs[i].dst_off);
                    }
                }
            }
            return all_ok ? 0 : -1;
        }
        run_cape_pool_linux(jobs, 0, nframes, cape_states);
        int all_ok = 1;
        for (int i = 0; i < nframes; i++) {
            if (!jobs[i].ok) all_ok = 0;
        }
        return all_ok ? 0 : -1;
#else
        if (nframes == 1) {
            zstd_frame_worker(&jobs[0]);
            return jobs[0].ok ? 0 : -1;
        }
        int ctids[MAX_ZSTD_THREADS];
        int spawned[MAX_ZSTD_THREADS];
        for (int i = 1; i < nframes; i++) {
            ctids[i] = 1;
            long tid = spawn_thread(zstd_frame_worker, &jobs[i],
                                    g_worker_stacks[i - 1] + sizeof(g_worker_stacks[0]), &ctids[i]);
            if (tid > 0) {
                spawned[i] = 1;
            } else {
                spawned[i] = 0;
                zstd_frame_worker(&jobs[i]);
            }
        }
        zstd_frame_worker(&jobs[0]);
        int all_ok = jobs[0].ok;
        for (int i = 1; i < nframes; i++) {
            if (spawned[i]) {
                int v;
                while ((v = __atomic_load_n(&ctids[i], __ATOMIC_ACQUIRE)) != 0) {
                    sys4(SYS_futex, (long)(uintptr_t)&ctids[i], FUTEX_WAIT, v, 0);
                }
            }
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
    if (bcj_arm64) {
        goape_bcj_decode_chunked_isa(out, out_len, GOAPE_BCJ_HOST);
    }
    return 0;
#endif
}

static uint8_t *decompress_zstd_rec(
    const uint8_t *fbytes, uint64_t file_size,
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
                uint8_t *dm = decompress_zstd_rec(fbytes, file_size, &sub, hdr, hdr_len, 0, depth + 1);
                if (!dm) return 0;
                dict_map = (long)(uintptr_t)dm;
                dict_map_len = (size_t)sub.raw;
            } else {
                dict_map = sys6(SYS_mmap, 0, (long)e->draw, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (!mmap_ok(dict_map)) return 0;
                if (decompress_zstd_buf((uint8_t *)(uintptr_t)dict_map, (size_t)e->draw, fbytes + e->doff, (size_t)e->dlen, 0, 0, 0, 0) != 0) {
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

    long out = sys6(SYS_mmap, 0, (long)e->raw, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (!mmap_ok(out)) {
        if (dict_map_len) sys2(SYS_munmap, dict_map, (long)dict_map_len);
        return 0;
    }

    int rc = decompress_zstd_buf((uint8_t *)(uintptr_t)out, (size_t)e->raw, fbytes + e->off, (size_t)e->len, dict_ptr, dict_len, bcj, exdiff);
    if (rc != 0) {
        if (dict_map_len) sys2(SYS_munmap, dict_map, (long)dict_map_len);
        sys2(SYS_munmap, out, (long)e->raw);
        return 0;
    }
    if (depth == 0 && (e->dflags & GOAPE_FILTER_GOPCLN)) {
        size_t gidx = goape_gopcln_find_magic((const uint8_t *)(uintptr_t)out, (size_t)e->raw);
        if (gidx != (size_t)-1) {
            size_t sc_len = goape_gopcln_scratch_len_at((const uint8_t *)(uintptr_t)out, (size_t)e->raw, gidx);
            uint8_t *sc = 0;
            long sc_map = -1;
#ifdef GOAPE_USE_CAPE
            if (sc_len > 0 && g_cape_states && g_cape_states_bytes >= sc_len) {
                sc = (uint8_t *)g_cape_states;
            }
#endif
            if (sc_len > 0 && !sc) {
                sc_map = sys6(SYS_mmap, 0, (long)sc_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (mmap_ok(sc_map)) sc = (uint8_t *)(uintptr_t)sc_map;
            }
            if (sc_len > 0 && sc) {
                goape_gopcln_decode_meta_at((uint8_t *)(uintptr_t)out, (size_t)e->raw, gidx, sc, sc_len);
                struct linux_pctab_job pjob = { (uint8_t *)(uintptr_t)out, (size_t)e->raw, gidx, sc, sc_len };
                int ctid = 1;
                long tid = spawn_thread(linux_pctab_worker, &pjob,
                                        g_worker_stacks[0] + sizeof(g_worker_stacks[0]), &ctid);
                if (dict_map_len) {
                    sys2(SYS_munmap, dict_map, (long)dict_map_len);
                    dict_map_len = 0;
                }
                if (tid > 0) {
                    int v;
                    while ((v = __atomic_load_n(&ctid, __ATOMIC_ACQUIRE)) != 0) {
                        sys4(SYS_futex, (long)(uintptr_t)&ctid, FUTEX_WAIT, v, 0);
                    }
                } else {
                    goape_gopcln_decode_pctab_at((uint8_t *)(uintptr_t)out, (size_t)e->raw, gidx, sc, sc_len);
                }
            }
            if (mmap_ok(sc_map)) sys2(SYS_munmap, sc_map, (long)sc_len);
        }
    }
    if (dict_map_len) sys2(SYS_munmap, dict_map, (long)dict_map_len);
    return (uint8_t *)(uintptr_t)out;
}

static uint8_t *decompress_zstd(long sfd, uint64_t file_size, const struct goape_entry *e, const char *hdr, size_t hdr_len) {
    long fmap = sys6(SYS_mmap, 0, (long)file_size, PROT_READ, MAP_PRIVATE, sfd, 0);
    if (!mmap_ok(fmap)) return 0;
    uint8_t *out = decompress_zstd_rec((const uint8_t *)(uintptr_t)fmap, file_size, e, hdr, hdr_len, 1, 0);
#ifdef GOAPE_USE_CAPE
    if (g_cape_states) {
        sys2(SYS_munmap, (long)(uintptr_t)g_cape_states, (long)g_cape_states_bytes);
        g_cape_states = 0;
        g_cape_states_bytes = 0;
        g_cape_states_cap = 0;
    }
#endif
    sys2(SYS_munmap, fmap, (long)file_size);
    return out;
}

/*
 * Static ELF64 in-memory loader.
 * If mem_buf != NULL, loads from [mem_buf, len) and munmaps mem_buf before jumping.
 * Otherwise maps PT_LOAD segments zero-copy directly from sfd at [off, off+len).
 * Never returns on success; returns cleanly without mapping if ELF requires kernel/ld.so.
 */
static char g_goape_exe_env[4200];

static void build_goape_exe_env(const char *self_path) {
    g_goape_exe_env[0] = '\0';
    if (!self_path || !self_path[0]) return;
    long pid = sys0(SYS_getpid);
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
        long cr = sys2(SYS_getcwd, (long)cwd, (long)sizeof(cwd));
        if (cr > 1 && cwd[0] == '/') {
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
            int remapped = 0;
            if (ph->p_filesz > 0 && ((ph->p_offset & pmask) == (ph->p_vaddr & pmask))) {
                uint64_t src_lo = ph->p_offset & ~pmask;
                uint64_t src_hi = (ph->p_offset + ph->p_filesz + pmask) & ~pmask;
                uint64_t buf_hi = (len + pmask) & ~pmask;
                uint64_t remap_len = src_hi - src_lo;
                if (src_hi <= buf_hi && remap_len == (file_map_end - map_start)) {
                    int overlap = 0;
                    for (uint16_t j = 0; j < eh.e_phnum; j++) {
                        if (j == i || phdrs[j].p_type != PT_LOAD || phdrs[j].p_filesz == 0) continue;
                        uint64_t o_lo = phdrs[j].p_offset & ~pmask;
                        uint64_t o_hi = (phdrs[j].p_offset + phdrs[j].p_filesz + pmask) & ~pmask;
                        if (!(src_hi <= o_lo || src_lo >= o_hi)) {
                            overlap = 1;
                            break;
                        }
                    }
                    if (!overlap) {
                        long r = sys5(SYS_mremap, (long)((uintptr_t)mem_buf + src_lo),
                                      (long)remap_len, (long)remap_len,
                                      MREMAP_MAYMOVE | MREMAP_FIXED, (long)map_start);
                        if ((uint64_t)r == map_start) {
                            if (ph->p_memsz > ph->p_filesz && file_end < file_map_end) {
                                uint64_t zend = mem_end < file_map_end ? mem_end : file_map_end;
                                memset((void *)(uintptr_t)file_end, 0, (size_t)(zend - file_end));
                            }
                            if (prot != (PROT_READ | PROT_WRITE)) {
                                sys3(SYS_mprotect, (long)map_start, (long)remap_len, prot);
                            }
                            if (mem_map_end > file_map_end) {
                                long bm = sys6(SYS_mmap, (long)file_map_end, (long)(mem_map_end - file_map_end),
                                               prot, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
                                if ((uint64_t)bm != file_map_end) sys1(SYS_exit_group, 126);
                            }
                            remapped = 1;
                        }
                    }
                }
            }
            if (!remapped) {
                long r = sys6(SYS_mmap, (long)map_start, (long)(mem_map_end - map_start),
                              PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
                if ((uint64_t)r != map_start) sys1(SYS_exit_group, 126);
                if (ph->p_filesz > 0) {
                    memcpy((void *)(uintptr_t)ph->p_vaddr, mem_buf + ph->p_offset, (size_t)ph->p_filesz);
                }
                if (prot != (PROT_READ | PROT_WRITE)) {
                    sys3(SYS_mprotect, (long)map_start, (long)(mem_map_end - map_start), prot);
                }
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
                if ((uint64_t)r != map_start) sys1(SYS_exit_group, 126);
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
                              prot, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
                if ((uint64_t)r != file_map_end) sys1(SYS_exit_group, 126);
            }
        }
    }

    if (mem_buf) sys2(SYS_munmap, (long)(uintptr_t)mem_buf, (long)len);
    sys1(SYS_close, sfd);

    /* Patch auxv in-place. */
    long *aux_end = auxv;
    for (; aux_end[0] != AT_NULL; aux_end += 2) {
        if (aux_end[0] == AT_PHDR && phdr_vaddr) aux_end[1] = (long)phdr_vaddr;
        else if (aux_end[0] == AT_PHENT)         aux_end[1] = (long)sizeof(Elf64_Phdr);
        else if (aux_end[0] == AT_PHNUM)         aux_end[1] = (long)eh.e_phnum;
        else if (aux_end[0] == AT_ENTRY)         aux_end[1] = (long)eh.e_entry;
        else if (aux_end[0] == AT_EXECFN)        aux_end[1] = (long)self_path;
    }
    aux_end += 2;

    build_goape_exe_env(self_path);
    long *new_sp;
    if (g_goape_exe_env[0] != '\0' && (arg_shift == 4 || arg_shift == 1)) {
        new_sp = (arg_shift == 4) ? (sp + 2) : sp;
        new_sp[0] = argc - arg_shift;
        new_sp[1] = (long)orig_argv0;
        long *dst = new_sp + 2;
        long *src = sp + 1 + arg_shift + 1;
        /* Copy remaining user argv + NULL */
        while (src < envp) *dst++ = *src++;
        /* Copy envp pointers (excluding terminating NULL) */
        while (*src != 0) *dst++ = *src++;
        *dst++ = (long)g_goape_exe_env;
        *dst++ = 0;
        src++; /* skip original envp NULL */
        /* Copy auxv if shifted (arg_shift == 4: dst == auxv - 1 < src) */
        if (dst != src) {
            while (src < aux_end) *dst++ = *src++;
        }
    } else if (arg_shift == 4) {
        /* Exact 32-byte shift: sp+4 is 16-byte aligned and user_args already sit at sp[6..]! */
        new_sp = sp + 4;
        new_sp[0] = argc - 4;
        new_sp[1] = (long)orig_argv0;
    } else {
        /* Direct / binfmt_misc mode (arg_shift == 1): keep 16-byte aligned sp, shift tail by 1 word. */
        new_sp = sp;
        new_sp[0] = argc - arg_shift;
        new_sp[1] = (long)orig_argv0;
        long *src = sp + 1 + arg_shift + 1;
        long *dst = new_sp + 2;
        while (src < aux_end) {
            *dst++ = *src++;
        }
    }

    jump_elf(eh.e_entry, new_sp);
}

static int env_has_key(char **envp, const char *key) {
    size_t klen = goape_strlen(key);
    for (char **e = envp; e && *e; e++) {
        if (goape_memeq(*e, key, klen) && (*e)[klen] == '=' && (*e)[klen + 1] != '\0') return 1;
    }
    return 0;
}

__attribute__((noreturn))
static void exec_via_sh(char **argv, char **envp) {
    /* Replace argv[0] (loader) with "/bin/sh"; argv[1] is already self_path, argv[2..] are user args. */
    argv[0] = (char *)"/bin/sh";
    sys3(SYS_execve, (long)"/bin/sh", (long)argv, (long)envp);
    sys1(SYS_exit_group, 125);
    __builtin_unreachable();
}

static __attribute__((used, noinline)) void loader_main(long *sp) {
    long argc = sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;

    if (argc < 2) sys1(SYS_exit_group, 125);

    /* Assimilate mode: go-ape-ldr --go-ape-assimilate <self_path> <dst_path> */
    if (goape_streq(argv[1], "--go-ape-assimilate")) {
        if (argc < 4) sys1(SYS_exit_group, 125);
        long sfd = sys4(SYS_openat, AT_FDCWD, (long)argv[2], O_RDONLY, 0);
        if (sfd < 0) sys1(SYS_exit_group, 125);
        char hdr[4096];
        long n = sys4(SYS_pread64, sfd, (long)hdr, sizeof(hdr), 0);
        struct goape_entry e;
        if (n <= 0 || goape_parse_entry_key(hdr, (size_t)n, TARGET_KEY, &e) != 0) sys1(SYS_exit_group, 125);

        long fsz = sys3(SYS_lseek, sfd, 0, SEEK_END);
        if (fsz <= 0) sys1(SYS_exit_group, 125);

        uint8_t *decomp = 0;
        if (e.comp == GOAPE_ACTIVE_COMP) {
            decomp = decompress_zstd(sfd, (uint64_t)fsz, &e, hdr, (size_t)n);
            if (!decomp) sys1(SYS_exit_group, 125);
        } else if (e.comp != GOAPE_COMP_NONE) {
            sys1(SYS_exit_group, 125);
        }

        sys1(SYS_umask, 0);
        long dfd = sys4(SYS_openat, AT_FDCWD, (long)argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0755);
        if (dfd < 0) sys1(SYS_exit_group, 125);

        int ok = 0;
        if (decomp) {
            ok = (write_full(dfd, decomp, (size_t)e.raw) == 0);
            sys2(SYS_munmap, (long)(uintptr_t)decomp, (long)e.raw);
        } else {
            int64_t cur = (int64_t)e.off;
            uint64_t rem = e.len;
            ok = 1;
            while (rem > 0) {
                size_t chunk = rem > 0x7ffff000ULL ? 0x7ffff000ULL : (size_t)rem;
                long sent = sys4(SYS_sendfile, dfd, sfd, (long)&cur, (long)chunk);
                if (sent > 0) { rem -= (uint64_t)sent; continue; }
                if (sent == -4) continue;
                ok = 0;
                break;
            }
        }
        sys1(SYS_close, dfd);
        sys1(SYS_close, sfd);
        if (!ok) {
            sys3(SYS_unlinkat, AT_FDCWD, (long)argv[3], 0);
            sys1(SYS_exit_group, 125);
        }
        sys1(SYS_exit_group, 0);
    }

    const char *self_path;
    char *orig_argv0;
    const char *cache_dir = 0;
    int arg_shift;

    if (goape_streq(argv[1], "--go-ape-run")) {
        if (argc < 5) sys1(SYS_exit_group, 125);
        self_path = argv[2];
        orig_argv0 = argv[3];
        cache_dir = argv[4];
        arg_shift = 4;
    } else {
        /* Direct or Linux binfmt_misc invocation: go-ape-ldr <self_path> [args...] */
        if (argc >= 3 && !env_has_key(envp, "GOAPE_PASSTHROUGH") &&
            (goape_streq(argv[2], "--go-ape-info") || goape_streq(argv[2], "--assimilate"))) {
            exec_via_sh(argv, envp);
        }
        self_path = argv[1];
        orig_argv0 = argv[1];
        arg_shift = 1;
    }

    long sfd = sys4(SYS_openat, AT_FDCWD, (long)self_path, O_RDONLY, 0);
    if (sfd < 0) sys1(SYS_exit_group, 125);

    char hdr[4096];
    long n = sys4(SYS_pread64, sfd, (long)hdr, sizeof(hdr), 0);
    if (n <= 0) sys1(SYS_exit_group, 125);

    if (arg_shift == 1 && goape_auto_assimilate(hdr, (size_t)n)) {
        sys1(SYS_close, sfd);
        exec_via_sh(argv, envp);
    }

    struct goape_entry e;
    if (goape_parse_entry_key(hdr, (size_t)n, TARGET_KEY, &e) != 0) {
        if (arg_shift == 1) {
            /* Direct / binfmt_misc invocation on a gzip binary: delegate cleanly to /bin/sh. */
            sys1(SYS_close, sfd);
            exec_via_sh(argv, envp);
        }
        sys1(SYS_exit_group, 125);
    }

    /* Fast path 1: uncompressed static ELF64 zero-copy mmap. */
    if (e.comp == GOAPE_COMP_NONE) {
        try_exec_elf_in_memory(sfd, e.off, 0, e.len, sp, arg_shift, self_path, orig_argv0);
    }

    /* Fast path 2: LZMA/Zstd (+Delta) -> RAM -> in-memory static ELF64. */
    uint8_t *decomp = 0;
    if (e.comp == GOAPE_ACTIVE_COMP) {
        long fsz = sys3(SYS_lseek, sfd, 0, SEEK_END);
        if (fsz <= 0) sys1(SYS_exit_group, 125);
        decomp = decompress_zstd(sfd, (uint64_t)fsz, &e, hdr, (size_t)n);
        if (!decomp) sys1(SYS_exit_group, 125);
        try_exec_elf_in_memory(sfd, 0, decomp, e.raw, sp, arg_shift, self_path, orig_argv0);
    }

    /* Build child_argv in-place for execve/execveat fallback paths. */
    argv[arg_shift] = orig_argv0;
    char **child_argv = &argv[arg_shift];

    /* Warm cache fast path for gzip binaries. */
    if (e.comp == GOAPE_COMP_GZIP) {
        if (cache_dir) {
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
        if (arg_shift == 1) {
            /* Direct / binfmt_misc invocation on a gzip binary: delegate cleanly to /bin/sh. */
            sys1(SYS_close, sfd);
            exec_via_sh(argv, envp);
        }
        sys1(SYS_exit_group, 125);
    }

    /* Delegate unsupported compression modes (e.g. Zstd APE under LZMA binfmt_misc) to /bin/sh. */
    if (e.comp != GOAPE_COMP_NONE && e.comp != GOAPE_ACTIVE_COMP) {
        if (arg_shift == 1) {
            sys1(SYS_close, sfd);
            exec_via_sh(argv, envp);
        }
        sys1(SYS_exit_group, 125);
    }

    /* Fallback for PIE / dynamic ELFs: zero-disk memfd_create + write/sendfile + execveat. */
    long mfd = sys2(SYS_memfd_create, (long)"go-ape", MFD_CLOEXEC);
    if (mfd < 0) sys1(SYS_exit_group, 125);

    if (decomp) {
        if (write_full(mfd, decomp, (size_t)e.raw) != 0) sys1(SYS_exit_group, 125);
        sys2(SYS_munmap, (long)(uintptr_t)decomp, (long)e.raw);
    } else {
        int64_t cur = (int64_t)e.off;
        uint64_t rem = e.len;
        while (rem > 0) {
            size_t chunk = rem > 0x7ffff000ULL ? 0x7ffff000ULL : (size_t)rem;
            long sent = sys4(SYS_sendfile, mfd, sfd, (long)&cur, (long)chunk);
            if (sent > 0) {
                rem -= (uint64_t)sent;
                continue;
            }
            if (sent == -4) continue;
            char buf[16384];
            while (rem > 0) {
                size_t want = rem > sizeof(buf) ? sizeof(buf) : (size_t)rem;
                long r = sys4(SYS_pread64, sfd, (long)buf, (long)want, (long)cur);
                if (r == -4) continue;
                if (r <= 0) sys1(SYS_exit_group, 125);
                if (write_full(mfd, (const uint8_t *)buf, (size_t)r) != 0) sys1(SYS_exit_group, 125);
                cur += r;
                rem -= (uint64_t)r;
            }
        }
    }
    sys1(SYS_close, sfd);

    build_goape_exe_env(self_path);
    char **exec_envp = envp;
    char *env_buf[512];
    if (g_goape_exe_env[0] != '\0') {
        size_t ec = 0;
        while (envp[ec] != 0) ec++;
        if (ec + 2 <= 512) {
            for (size_t i = 0; i < ec; i++) env_buf[i] = envp[i];
            env_buf[ec] = g_goape_exe_env;
            env_buf[ec + 1] = 0;
            exec_envp = env_buf;
        }
    }

    sys5(SYS_execveat, mfd, (long)"", (long)child_argv, (long)exec_envp, AT_EMPTY_PATH);
    sys1(SYS_exit_group, 125);
}

#if defined(__x86_64__)
__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "mov %rsp, %rdi\n"
        "and $-16, %rsp\n"
        "call loader_main\n"
        "ud2\n"
    );
}
#elif defined(__aarch64__)
__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "mov x0, sp\n"
        "and sp, x0, #-16\n"
        "bl loader_main\n"
        "brk #0\n"
    );
}
#endif
