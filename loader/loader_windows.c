// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

/*
 * go-ape zero-libc, zero-import native fast-loader for Windows (x86_64).
 *
 * Embedded directly at offset 0 of a compressed go-ape APE file (with the APE
 * POSIX polyglot stub in the DOS stub). On startup:
 *   1. Resolves kernel32.dll (LoadLibraryA + GetProcAddress) via PEB->Ldr walk
 *      (zero import libraries required for cross-compilation).
 *   2. Memory-maps the running APE executable via GetModuleFileNameW + CreateFileMappingW.
 *   3. Parses the #z:wx metadata line in the first 4 KiB.
 *   4. Decompresses the 4-frame Zstd + x86-64 BCJ Windows PE64 payload in parallel
 *      using CreateThread + SIMD zstddeclib.c directly into VirtualAlloc memory
 *      (ZERO disk writes, ZERO temp files!).
 *   5. Maps the PE64 sections in-memory, applies base relocations if needed,
 *      resolves imports (IAT), registers .pdata via RtlAddFunctionTable, sets
 *      per-section VirtualProtect, frees temp buffers, and jumps to AddressOfEntryPoint.
 */

#include <stddef.h>
#include <stdint.h>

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
#if defined(__aarch64__) || defined(_M_ARM64)
unsigned long _byteswap_ulong(unsigned long x) { return (unsigned long)__builtin_bswap32((uint32_t)x); }
unsigned __int64 _byteswap_uint64(unsigned __int64 x) { return (unsigned __int64)__builtin_bswap64((uint64_t)x); }
#else
#define _byteswap_ulong(x)  __builtin_bswap32((uint32_t)(x))
#define _byteswap_uint64(x) __builtin_bswap64((uint64_t)(x))
#endif

#define ZSTD_STATIC_LINKING_ONLY
#define ZSTD_NO_UNUSED_FUNCTIONS 1
#define ZSTD_LEGACY_SUPPORT 0
#define ZSTD_FORCE_DECOMPRESS_SEQUENCES_SHORT 1
#define ZSTD_DISABLE_ASM 1
#define NDEBUG 1
#include "third_party/zstddeclib.c"
#endif

#if defined(__aarch64__) || defined(_M_ARM64)
#define TARGET_KEY       "#z:wa "
#define HOST_PE_MACHINE  0xAA64u
#define HOST_BCJ_KIND    GOAPE_BCJ_ARM64
#define HOST_BCJ_FLAG    GOAPE_FILTER_BCJ_ARM64
#elif defined(__x86_64__) || defined(_M_X64)
#define TARGET_KEY       "#z:wx "
#define HOST_PE_MACHINE  0x8664u
#define HOST_BCJ_KIND    GOAPE_BCJ_X86
#define HOST_BCJ_FLAG    GOAPE_FILTER_BCJ_X86
#else
#error "unsupported windows architecture"
#endif

#define GENERIC_READ            0x80000000u
#define GENERIC_WRITE           0x40000000u
#define FILE_SHARE_READ         0x00000001u
#define FILE_SHARE_WRITE        0x00000002u
#define FILE_SHARE_DELETE       0x00000004u
#define CREATE_ALWAYS           2u
#define OPEN_EXISTING           3u
#define FILE_ATTRIBUTE_NORMAL   0x00000080u
#define INVALID_FILE_ATTRIBUTES 0xFFFFFFFFu
#define MOVEFILE_REPLACE_EXISTING 0x00000001u
#define FILE_MAP_READ           0x00000004u

#define PAGE_NOACCESS           0x01u
#define PAGE_READONLY           0x02u
#define PAGE_READWRITE          0x04u
#define PAGE_EXECUTE            0x10u
#define PAGE_EXECUTE_READ       0x20u
#define PAGE_EXECUTE_READWRITE  0x40u

#define MEM_COMMIT              0x00001000u
#define MEM_RESERVE             0x00002000u
#define MEM_RELEASE             0x00008000u
#define INFINITE                0xFFFFFFFFu

#define IMAGE_SCN_MEM_EXECUTE   0x20000000u
#define IMAGE_SCN_MEM_READ      0x40000000u
#define IMAGE_SCN_MEM_WRITE     0x80000000u

#define IMAGE_REL_BASED_ABSOLUTE 0u
#define IMAGE_REL_BASED_HIGHLOW  3u
#define IMAGE_REL_BASED_DIR64    10u

#define DLL_PROCESS_ATTACH      1u

typedef void *HANDLE;
typedef void *HMODULE;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef uint32_t DWORD;
typedef int32_t BOOL;
typedef uint16_t WCHAR;

typedef void *(*fn_GetProcAddress)(HMODULE, const char *);
typedef HMODULE (*fn_LoadLibraryA)(const char *);
typedef void (*fn_ExitProcess)(DWORD);
typedef DWORD (*fn_GetModuleFileNameW)(HMODULE, WCHAR *, DWORD);
typedef HANDLE (*fn_CreateFileW)(const WCHAR *, DWORD, DWORD, LPVOID, DWORD, DWORD, HANDLE);
typedef BOOL (*fn_GetFileSizeEx)(HANDLE, int64_t *);
typedef HANDLE (*fn_CreateFileMappingW)(HANDLE, LPVOID, DWORD, DWORD, DWORD, const WCHAR *);
typedef LPVOID (*fn_MapViewOfFile)(HANDLE, DWORD, DWORD, DWORD, size_t);
typedef BOOL (*fn_UnmapViewOfFile)(LPCVOID);
typedef BOOL (*fn_CloseHandle)(HANDLE);
typedef LPVOID (*fn_VirtualAlloc)(LPVOID, size_t, DWORD, DWORD);
typedef BOOL (*fn_VirtualFree)(LPVOID, size_t, DWORD);
typedef BOOL (*fn_VirtualProtect)(LPVOID, size_t, DWORD, DWORD *);
typedef HANDLE (*fn_CreateThread)(LPVOID, size_t, DWORD (*)(LPVOID), LPVOID, DWORD, DWORD *);
typedef DWORD (*fn_WaitForMultipleObjects)(DWORD, const HANDLE *, BOOL, DWORD);
typedef uint8_t (*fn_RtlAddFunctionTable)(LPVOID, DWORD, uint64_t);
typedef BOOL (*fn_FlushInstructionCache)(HANDLE, LPCVOID, size_t);
typedef DWORD (*fn_GetEnvironmentVariableW)(const WCHAR *, WCHAR *, DWORD);
typedef WCHAR *(*fn_GetCommandLineW)(void);
typedef BOOL (*fn_CreateProcessW)(const WCHAR *, WCHAR *, LPVOID, LPVOID, BOOL, DWORD, LPVOID, const WCHAR *, LPVOID, LPVOID);
typedef DWORD (*fn_WaitForSingleObject)(HANDLE, DWORD);
typedef BOOL (*fn_GetExitCodeProcess)(HANDLE, DWORD *);
typedef char *(*fn_wine_get_unix_file_name)(const WCHAR *);
#if defined(__x86_64__) || defined(_M_X64)
typedef BOOL (*fn_IsWow64Process2)(HANDLE, uint16_t *, uint16_t *);
typedef DWORD (*fn_GetTempPathW)(DWORD, WCHAR *);
typedef BOOL (*fn_CreateDirectoryW)(const WCHAR *, LPVOID);
typedef BOOL (*fn_WriteFile)(HANDLE, LPCVOID, DWORD, DWORD *, LPVOID);
typedef BOOL (*fn_MoveFileExW)(const WCHAR *, const WCHAR *, DWORD);
typedef BOOL (*fn_DeleteFileW)(const WCHAR *);
typedef DWORD (*fn_GetFileAttributesW)(const WCHAR *);
typedef DWORD (*fn_GetCurrentProcessId)(void);
#endif

struct win_api {
    fn_GetProcAddress         GetProcAddress;
    fn_LoadLibraryA           LoadLibraryA;
    fn_ExitProcess            ExitProcess;
    fn_GetModuleFileNameW     GetModuleFileNameW;
    fn_CreateFileW            CreateFileW;
    fn_GetFileSizeEx          GetFileSizeEx;
    fn_CreateFileMappingW     CreateFileMappingW;
    fn_MapViewOfFile          MapViewOfFile;
    fn_UnmapViewOfFile        UnmapViewOfFile;
    fn_CloseHandle            CloseHandle;
    fn_VirtualAlloc           VirtualAlloc;
    fn_VirtualFree            VirtualFree;
    fn_VirtualProtect         VirtualProtect;
    fn_CreateThread           CreateThread;
    fn_WaitForMultipleObjects WaitForMultipleObjects;
    fn_RtlAddFunctionTable    RtlAddFunctionTable;
    fn_FlushInstructionCache  FlushInstructionCache;
    fn_GetEnvironmentVariableW GetEnvironmentVariableW;
    fn_GetCommandLineW        GetCommandLineW;
    fn_CreateProcessW         CreateProcessW;
    fn_WaitForSingleObject    WaitForSingleObject;
    fn_GetExitCodeProcess     GetExitCodeProcess;
    fn_wine_get_unix_file_name wine_get_unix_file_name;
#if defined(__x86_64__) || defined(_M_X64)
    fn_IsWow64Process2        IsWow64Process2;
    fn_GetTempPathW           GetTempPathW;
    fn_CreateDirectoryW       CreateDirectoryW;
    fn_WriteFile              WriteFile;
    fn_MoveFileExW            MoveFileExW;
    fn_DeleteFileW            DeleteFileW;
    fn_GetFileAttributesW     GetFileAttributesW;
    fn_GetCurrentProcessId    GetCurrentProcessId;
#endif
};

static inline uint16_t rd16(const uint8_t *p) {
    uint16_t v;
    __builtin_memcpy(&v, p, 2);
    return v;
}
static inline uint32_t rd32(const uint8_t *p) {
    uint32_t v;
    __builtin_memcpy(&v, p, 4);
    return v;
}
static inline uint64_t rd64(const uint8_t *p) {
    uint64_t v;
    __builtin_memcpy(&v, p, 8);
    return v;
}

static int wname_eq_ci(const WCHAR *ws, uint16_t byte_len, const char *ascii) {
    size_t n = byte_len / 2;
    size_t alen = goape_strlen(ascii);
    if (n != alen) return 0;
    for (size_t i = 0; i < n; i++) {
        uint16_t c = ws[i];
        if (c >= 'A' && c <= 'Z') c += 32;
        uint16_t a = (uint8_t)ascii[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (c != a) return 0;
    }
    return 1;
}

static HMODULE find_kernel32(void) {
    uint8_t *peb;
#if defined(__aarch64__) || defined(_M_ARM64)
    uint8_t *teb;
    __asm__ volatile("mov %0, x18" : "=r"(teb));
    if (!teb) return NULL;
    peb = *(uint8_t **)(teb + 0x60);
#else
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
#endif
    if (!peb) return NULL;
    uint8_t *ldr = *(uint8_t **)(peb + 0x18);
    if (!ldr) return NULL;
    uint8_t *head = ldr + 0x20; /* InMemoryOrderModuleList */
    uint8_t *cur = *(uint8_t **)head;
    while (cur && cur != head) {
        uint8_t *entry = cur - 0x10;
        HMODULE base = *(HMODULE *)(entry + 0x30);
        uint16_t len = *(uint16_t *)(entry + 0x58);
        const WCHAR *buf = *(const WCHAR **)(entry + 0x60);
        if (base && buf && wname_eq_ci(buf, len, "kernel32.dll")) {
            return base;
        }
        cur = *(uint8_t **)cur;
    }
    return NULL;
}

static void *find_export(HMODULE mod, const char *name) {
    const uint8_t *base = (const uint8_t *)mod;
    if (rd16(base) != 0x5A4Du) return NULL;
    uint32_t lfanew = rd32(base + 0x3C);
    const uint8_t *nt = base + lfanew;
    if (rd32(nt) != 0x00004550u) return NULL;
    uint32_t exp_rva = rd32(nt + 0x18 + 0x70);
    if (exp_rva == 0) return NULL;
    const uint8_t *exp = base + exp_rva;
    uint32_t num_names = rd32(exp + 0x18);
    const uint32_t *funcs = (const uint32_t *)(base + rd32(exp + 0x1C));
    const uint32_t *names = (const uint32_t *)(base + rd32(exp + 0x20));
    const uint16_t *ords  = (const uint16_t *)(base + rd32(exp + 0x24));
    for (uint32_t i = 0; i < num_names; i++) {
        const char *en = (const char *)(base + names[i]);
        if (goape_streq(en, name)) {
            uint16_t ord = ords[i];
            return (void *)(base + funcs[ord]);
        }
    }
    return NULL;
}

static int init_win_api(struct win_api *api) {
    HMODULE k32 = find_kernel32();
    if (!k32) return -1;
    api->GetProcAddress = (fn_GetProcAddress)find_export(k32, "GetProcAddress");
    api->LoadLibraryA   = (fn_LoadLibraryA)find_export(k32, "LoadLibraryA");
    if (!api->GetProcAddress || !api->LoadLibraryA) return -1;

    api->ExitProcess            = (fn_ExitProcess)api->GetProcAddress(k32, "ExitProcess");
    api->GetModuleFileNameW     = (fn_GetModuleFileNameW)api->GetProcAddress(k32, "GetModuleFileNameW");
    api->CreateFileW            = (fn_CreateFileW)api->GetProcAddress(k32, "CreateFileW");
    api->GetFileSizeEx          = (fn_GetFileSizeEx)api->GetProcAddress(k32, "GetFileSizeEx");
    api->CreateFileMappingW     = (fn_CreateFileMappingW)api->GetProcAddress(k32, "CreateFileMappingW");
    api->MapViewOfFile          = (fn_MapViewOfFile)api->GetProcAddress(k32, "MapViewOfFile");
    api->UnmapViewOfFile        = (fn_UnmapViewOfFile)api->GetProcAddress(k32, "UnmapViewOfFile");
    api->CloseHandle            = (fn_CloseHandle)api->GetProcAddress(k32, "CloseHandle");
    api->VirtualAlloc           = (fn_VirtualAlloc)api->GetProcAddress(k32, "VirtualAlloc");
    api->VirtualFree            = (fn_VirtualFree)api->GetProcAddress(k32, "VirtualFree");
    api->VirtualProtect         = (fn_VirtualProtect)api->GetProcAddress(k32, "VirtualProtect");
    api->CreateThread           = (fn_CreateThread)api->GetProcAddress(k32, "CreateThread");
    api->WaitForMultipleObjects = (fn_WaitForMultipleObjects)api->GetProcAddress(k32, "WaitForMultipleObjects");
    api->RtlAddFunctionTable    = (fn_RtlAddFunctionTable)api->GetProcAddress(k32, "RtlAddFunctionTable");
    api->FlushInstructionCache  = (fn_FlushInstructionCache)api->GetProcAddress(k32, "FlushInstructionCache");
    api->GetEnvironmentVariableW = (fn_GetEnvironmentVariableW)api->GetProcAddress(k32, "GetEnvironmentVariableW");
    api->GetCommandLineW        = (fn_GetCommandLineW)api->GetProcAddress(k32, "GetCommandLineW");
    api->CreateProcessW         = (fn_CreateProcessW)api->GetProcAddress(k32, "CreateProcessW");
    api->WaitForSingleObject    = (fn_WaitForSingleObject)api->GetProcAddress(k32, "WaitForSingleObject");
    api->GetExitCodeProcess     = (fn_GetExitCodeProcess)api->GetProcAddress(k32, "GetExitCodeProcess");
    api->wine_get_unix_file_name = (fn_wine_get_unix_file_name)api->GetProcAddress(k32, "wine_get_unix_file_name");
#if defined(__x86_64__) || defined(_M_X64)
    api->IsWow64Process2        = (fn_IsWow64Process2)api->GetProcAddress(k32, "IsWow64Process2");
    api->GetTempPathW           = (fn_GetTempPathW)api->GetProcAddress(k32, "GetTempPathW");
    api->CreateDirectoryW       = (fn_CreateDirectoryW)api->GetProcAddress(k32, "CreateDirectoryW");
    api->WriteFile              = (fn_WriteFile)api->GetProcAddress(k32, "WriteFile");
    api->MoveFileExW            = (fn_MoveFileExW)api->GetProcAddress(k32, "MoveFileExW");
    api->DeleteFileW            = (fn_DeleteFileW)api->GetProcAddress(k32, "DeleteFileW");
    api->GetFileAttributesW     = (fn_GetFileAttributesW)api->GetProcAddress(k32, "GetFileAttributesW");
    api->GetCurrentProcessId    = (fn_GetCurrentProcessId)api->GetProcAddress(k32, "GetCurrentProcessId");
#endif

    if (!api->ExitProcess || !api->GetModuleFileNameW || !api->CreateFileW ||
        !api->GetFileSizeEx || !api->CreateFileMappingW || !api->MapViewOfFile ||
        !api->UnmapViewOfFile || !api->CloseHandle || !api->VirtualAlloc ||
        !api->VirtualFree || !api->VirtualProtect) {
        return -1;
    }
    return 0;
}

#ifdef GOAPE_USE_CAPE
#define MAX_ZSTD_THREADS 32
#define MAX_CAPE_WORKERS 16
#else
#define MAX_ZSTD_THREADS 4
#endif
#ifdef GOAPE_USE_LZMA
static struct goape_lzma_state g_lzma_state[MAX_ZSTD_THREADS] __attribute__((aligned(64)));
#elif defined(GOAPE_USE_CAPE)
/* CAPE decoder states are dynamically VirtualAlloc'd per decode call to keep PE BSS minimal. */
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
    int            bcj_kind;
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

static DWORD zstd_frame_worker(LPVOID arg) {
    struct zstd_frame_job *j = (struct zstd_frame_job *)arg;
#ifdef GOAPE_USE_LZMA
    if (goape_lzma1_decode(j->lzma_st, j->dst, j->dst_len, j->src, j->src_len, j->lzma_prop) != 0) {
        j->ok = 0;
        return 1;
    }
#elif defined(GOAPE_USE_CAPE)
    if (j->dst_len > 0) {
        const uint8_t *d = j->exdiff ? NULL : j->dict;
        size_t dl = j->exdiff ? 0 : j->dict_len;
        if (goape_cape_decode_frame(j->cape_st, d, dl, j->dst, j->dst_len, j->src, j->src_len) != 0) {
            j->ok = 0;
            return 1;
        }
    }
    if (j->exdiff && j->ex_fused) {
        if (j->dst_len < GOAPE_GXDF_HDR_SIZE ||
            goape_rd32_le(j->dst + 4) != j->ex_out_off ||
            goape_rd32_le(j->dst + 8) != j->ex_out_len) {
            j->ok = 0;
            return 1;
        }
        size_t w = 0;
        if (goape_exdiff_apply_chunk(j->final_out, j->final_out_len, j->dict, j->dict_len,
                                     j->dst, j->dst_len, j->bcj_kind, &w) != 0 ||
            w != j->ex_out_len) {
            j->ok = 0;
            return 1;
        }
        j->written = w;
    }
#else
    ZSTD_DCtx *dctx = ZSTD_initStaticDCtx(j->dctx_buf, j->dctx_buf_sz);
    if (!dctx) {
        j->ok = 0;
        return 1;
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
        return 1;
    }
#endif
    if (!j->exdiff && j->bcj_kind != GOAPE_BCJ_NONE) {
        goape_bcj_decode_isa_at(j->dst, j->dst_len, j->dst_off, j->bcj_kind);
    }
    j->ok = 1;
    return 0;
}

#ifdef GOAPE_USE_CAPE
struct win_cape_pool {
    struct zstd_frame_job *jobs;
    const int             *indices;
    int                    count;
    int                    next_idx;
};

struct win_cape_warg {
    struct win_cape_pool    *pool;
    struct goape_cape_state *st;
};

static DWORD win_cape_pool_worker(LPVOID arg) {
    struct win_cape_warg *wa = (struct win_cape_warg *)arg;
    struct win_cape_pool *pool = wa->pool;
    for (;;) {
        int pos = __atomic_fetch_add(&pool->next_idx, 1, __ATOMIC_RELAXED);
        if (pos >= pool->count) break;
        int idx = pool->indices ? pool->indices[pos] : pos;
        pool->jobs[idx].cape_st = wa->st;
        zstd_frame_worker(&pool->jobs[idx]);
    }
    return 0;
}

static void run_cape_pool_win(
    const struct win_api *api,
    struct zstd_frame_job *jobs, const int *indices, int count,
    struct goape_cape_state *states
) {
    int nworkers = (count < MAX_CAPE_WORKERS) ? count : MAX_CAPE_WORKERS;
    if (nworkers < 1) return;
    struct win_cape_pool pool;
    pool.jobs = jobs;
    pool.indices = indices;
    pool.count = count;
    pool.next_idx = 0;
    struct win_cape_warg wargs[MAX_CAPE_WORKERS];
    for (int i = 0; i < nworkers; i++) {
        wargs[i].pool = &pool;
        wargs[i].st = &states[i];
    }
    if (nworkers == 1 || !api->CreateThread || !api->WaitForMultipleObjects) {
        win_cape_pool_worker(&wargs[0]);
        return;
    }
    HANDLE threads[MAX_CAPE_WORKERS];
    DWORD nthreads = 0;
    for (int i = 1; i < nworkers; i++) {
        HANDLE h = api->CreateThread(NULL, 65536, win_cape_pool_worker, &wargs[i], 0, NULL);
        if (h) threads[nthreads++] = h;
    }
    win_cape_pool_worker(&wargs[0]);
    if (nthreads > 0) {
        api->WaitForMultipleObjects(nthreads, threads, 1, INFINITE);
        for (DWORD i = 0; i < nthreads; i++) api->CloseHandle(threads[i]);
    }
}
#endif

static int decompress_zstd_win(
    const struct win_api *api,
    uint8_t *out, size_t out_len,
    const uint8_t *src, size_t src_len,
    const uint8_t *dict, size_t dict_len,
    int bcj_kind, int exdiff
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
        jobs[i].dst = NULL;
        jobs[i].dst_len = rl;
        jobs[i].dst_off = dp;
        jobs[i].final_out = out;
        jobs[i].final_out_len = out_len;
        jobs[i].dict = dict;
        jobs[i].dict_len = dict_len;
        jobs[i].bcj_kind = bcj_kind;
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
            struct goape_cape_state *gst = (struct goape_cape_state *)api->VirtualAlloc(
                NULL, sizeof(struct goape_cape_state), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            uint8_t *gsc = gst ? (uint8_t *)api->VirtualAlloc(NULL, gneed, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) : NULL;
            if (!gst || !gsc) {
                if (gsc) api->VirtualFree(gsc, 0, MEM_RELEASE);
                if (gst) api->VirtualFree(gst, 0, MEM_RELEASE);
                return -1;
            }
            int grc = goape_grlc_apply(gst, &src, &src_len, (uint8_t *)(uintptr_t)dict, dict_len, gsc, gneed);
            api->VirtualFree(gsc, 0, MEM_RELEASE);
            api->VirtualFree(gst, 0, MEM_RELEASE);
            if (grc < 0) return -1;
        }
    }
    if (src_len < GOAPE_CAPE_HDR_SIZE || goape_rd32_le(src) != GOAPE_CAPE_MAGIC) return -1;
    uint32_t nf = goape_rd32_le(src + 4);
    if (nf == 0 || nf > MAX_ZSTD_THREADS) return -1;
    size_t data_off = GOAPE_CAPE_HDR_SIZE + (size_t)nf * GOAPE_CAPE_ENT_SIZE;
    if (data_off > src_len) return -1;
    uint32_t cap_need = (nf < MAX_CAPE_WORKERS) ? nf : MAX_CAPE_WORKERS;
    struct goape_cape_state *cape_states = (struct goape_cape_state *)api->VirtualAlloc(
        NULL, (size_t)cap_need * sizeof(struct goape_cape_state), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE
    );
    if (!cape_states) return -1;
    int has_wave2 = 0;
    sp = data_off;
    for (uint32_t i = 0; i < nf; i++) {
        const uint8_t *ent = src + GOAPE_CAPE_HDR_SIZE + (size_t)i * GOAPE_CAPE_ENT_SIZE;
        size_t cl = goape_rd32_le(ent + 0);
        size_t rl = goape_rd32_le(ent + 4);
        uint32_t aux = goape_rd32_le(ent + 8);
        size_t cap = exdiff ? max_exdiff : out_len;
        if (cl > src_len - sp || rl > cap - dp || (rl > 0 && cl == 0)) {
            api->VirtualFree(cape_states, 0, MEM_RELEASE);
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
        jobs[i].bcj_kind = bcj_kind;
        jobs[i].exdiff = exdiff;
        jobs[i].cape_st = NULL;
        jobs[i].ex_out_off = aux;
        jobs[i].ex_out_len = 0;
        jobs[i].ex_fused = 0;
        jobs[i].wave_dict_end = 0;
        if (!exdiff && (aux & GOAPE_CAPE_WAVE_DICT_FLAG)) {
            size_t wde = (size_t)(aux & ~GOAPE_CAPE_WAVE_DICT_FLAG);
            if (wde > dp) {
                api->VirtualFree(cape_states, 0, MEM_RELEASE);
                return -1;
            }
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
        api->VirtualFree(cape_states, 0, MEM_RELEASE);
        return -1;
    }
    if (has_wave2 && bcj_kind != GOAPE_BCJ_NONE) {
        for (int i = 0; i < nframes; i++) {
            if (jobs[i].wave_dict_end == 0) jobs[i].bcj_kind = GOAPE_BCJ_NONE;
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
        jobs[nframes].bcj_kind = bcj_kind;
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
#ifdef GOAPE_USE_CAPE
            api->VirtualFree(cape_states, 0, MEM_RELEASE);
#endif
            return -1;
        }
        uint8_t *exbuf = (uint8_t *)api->VirtualAlloc(NULL, dp, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!exbuf) {
#ifdef GOAPE_USE_CAPE
            api->VirtualFree(cape_states, 0, MEM_RELEASE);
#endif
            return -1;
        }
        for (int i = 0; i < nframes; i++) {
            jobs[i].dst = exbuf + jobs[i].dst_off;
        }
#ifdef GOAPE_USE_CAPE
        run_cape_pool_win(api, jobs, NULL, nframes, cape_states);
#else
        if (nframes == 1 || !api->CreateThread || !api->WaitForMultipleObjects) {
            for (int i = 0; i < nframes; i++) zstd_frame_worker(&jobs[i]);
        } else {
            HANDLE threads[MAX_ZSTD_THREADS];
            DWORD nthreads = 0;
            for (int i = 1; i < nframes; i++) {
                HANDLE h = api->CreateThread(NULL, 65536, zstd_frame_worker, &jobs[i], 0, NULL);
                if (h) threads[nthreads++] = h;
                else zstd_frame_worker(&jobs[i]);
            }
            zstd_frame_worker(&jobs[0]);
            if (nthreads > 0) {
                api->WaitForMultipleObjects(nthreads, threads, 1, INFINITE);
                for (DWORD i = 0; i < nthreads; i++) api->CloseHandle(threads[i]);
            }
        }
#endif
        int all_ok = 1;
        for (int i = 0; i < nframes; i++) {
            if (!jobs[i].ok) { all_ok = 0; break; }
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
                rc = goape_exdiff_apply_stream(out, out_len, dict, dict_len, exbuf, dp, bcj_kind);
            }
        }
        api->VirtualFree(exbuf, 0, MEM_RELEASE);
#ifdef GOAPE_USE_CAPE
        api->VirtualFree(cape_states, 0, MEM_RELEASE);
#endif
        return rc;
    }

    if (nframes >= 1 && sp == src_len && dp == out_len) {
        for (int i = 0; i < nframes; i++) {
            jobs[i].dst = out + jobs[i].dst_off;
        }
#ifdef GOAPE_USE_CAPE
        if (has_wave2) {
            int ok = 1;
            for (int wave = 0; wave < 2 && ok; wave++) {
                int wlist[MAX_ZSTD_THREADS];
                int wn = 0;
                for (int i = 0; i < nframes; i++) {
                    if ((wave == 0 && jobs[i].wave_dict_end == 0) || (wave == 1 && jobs[i].wave_dict_end > 0)) {
                        wlist[wn++] = i;
                    }
                }
                if (wn == 0) continue;
                run_cape_pool_win(api, jobs, wlist, wn, cape_states);
                for (int k = 0; k < wn; k++) {
                    if (!jobs[wlist[k]].ok) { ok = 0; break; }
                }
            }
            if (ok && bcj_kind != GOAPE_BCJ_NONE) {
                for (int i = 0; i < nframes; i++) {
                    if (jobs[i].wave_dict_end == 0 && jobs[i].dst_len > 0) {
                        goape_bcj_decode_isa_at(jobs[i].dst, jobs[i].dst_len, jobs[i].dst_off, bcj_kind);
                    }
                }
            }
            api->VirtualFree(cape_states, 0, MEM_RELEASE);
            return ok ? 0 : -1;
        }
        run_cape_pool_win(api, jobs, NULL, nframes, cape_states);
        int ok = 1;
        for (int i = 0; i < nframes; i++) {
            if (!jobs[i].ok) { ok = 0; break; }
        }
        api->VirtualFree(cape_states, 0, MEM_RELEASE);
        return ok ? 0 : -1;
#else
        if (nframes == 1 || !api->CreateThread || !api->WaitForMultipleObjects) {
            int ok = 1;
            for (int i = 0; i < nframes; i++) {
                zstd_frame_worker(&jobs[i]);
                if (!jobs[i].ok) { ok = 0; break; }
            }
            return ok ? 0 : -1;
        }
        HANDLE threads[MAX_ZSTD_THREADS];
        DWORD nthreads = 0;
        for (int i = 1; i < nframes; i++) {
            HANDLE h = api->CreateThread(NULL, 65536, zstd_frame_worker, &jobs[i], 0, NULL);
            if (h) {
                threads[nthreads++] = h;
            } else {
                zstd_frame_worker(&jobs[i]);
            }
        }
        zstd_frame_worker(&jobs[0]);
        if (nthreads > 0) {
            api->WaitForMultipleObjects(nthreads, threads, 1, INFINITE);
            for (DWORD i = 0; i < nthreads; i++) {
                api->CloseHandle(threads[i]);
            }
        }
        int ok = 1;
        for (int i = 0; i < nframes; i++) {
            if (!jobs[i].ok) { ok = 0; break; }
        }
        return ok ? 0 : -1;
#endif
    }

#ifdef GOAPE_USE_CAPE
    api->VirtualFree(cape_states, 0, MEM_RELEASE);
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

static uint8_t *decompress_zstd_win_rec(
    const struct win_api *api,
    const uint8_t *view, uint64_t fsz,
    const struct goape_entry *e, const char *hdr, size_t hdr_len,
    int target_bcj_kind, int depth
) {
    if (depth > 6) return NULL;
    if (e->comp != GOAPE_ACTIVE_COMP || e->raw == 0 || e->len == 0 ||
        e->off > fsz || e->len > fsz - e->off) return NULL;
    if (e->dlen > 0 && (e->doff > fsz || e->dlen > fsz - e->doff)) return NULL;

    const uint8_t *dict_ptr = NULL;
    size_t dict_len = 0;
    uint8_t *dict_alloc = NULL;
    int dict_mode = e->dflags & GOAPE_DICT_ZSTD;
    int bcj_kind = ((e->dflags & HOST_BCJ_FLAG) != 0) ? target_bcj_kind : GOAPE_BCJ_NONE;
    int exdiff = (e->dflags & GOAPE_FILTER_EXDIFF) != 0;

    if (e->dlen > 0) {
        if (dict_mode == GOAPE_DICT_RAW) {
            dict_ptr = view + e->doff;
            dict_len = (size_t)e->dlen;
        } else if (dict_mode == GOAPE_DICT_ZSTD && e->draw > 0) {
            struct goape_entry sub;
            if (hdr && goape_find_entry_by_off(hdr, hdr_len, e->doff, &sub)) {
                if (sub.comp != GOAPE_ACTIVE_COMP || sub.len != e->dlen || sub.raw != e->draw) return NULL;
                dict_alloc = decompress_zstd_win_rec(api, view, fsz, &sub, hdr, hdr_len, GOAPE_BCJ_NONE, depth + 1);
                if (!dict_alloc) return NULL;
            } else {
                dict_alloc = (uint8_t *)api->VirtualAlloc(NULL, (size_t)e->draw, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                if (!dict_alloc) return NULL;
                if (decompress_zstd_win(api, dict_alloc, (size_t)e->draw, view + e->doff, (size_t)e->dlen, NULL, 0, GOAPE_BCJ_NONE, 0) != 0) {
                    api->VirtualFree(dict_alloc, 0, MEM_RELEASE);
                    return NULL;
                }
            }
            dict_ptr = dict_alloc;
            dict_len = (size_t)e->draw;
        } else {
            return NULL;
        }
    }

    uint8_t *out = (uint8_t *)api->VirtualAlloc(NULL, (size_t)e->raw, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!out) {
        if (dict_alloc) api->VirtualFree(dict_alloc, 0, MEM_RELEASE);
        return NULL;
    }

    int rc = decompress_zstd_win(api, out, (size_t)e->raw, view + e->off, (size_t)e->len, dict_ptr, dict_len, bcj_kind, exdiff);
    if (dict_alloc) api->VirtualFree(dict_alloc, 0, MEM_RELEASE);
    if (rc != 0) {
        api->VirtualFree(out, 0, MEM_RELEASE);
        return NULL;
    }
    if (depth == 0 && (e->dflags & GOAPE_FILTER_GOPCLN)) {
        size_t gidx = goape_gopcln_find_magic(out, (size_t)e->raw);
        if (gidx != (size_t)-1) {
            size_t sc_len = goape_gopcln_scratch_len_at(out, (size_t)e->raw, gidx);
            uint8_t *sc = sc_len ? (uint8_t *)api->VirtualAlloc(NULL, sc_len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) : NULL;
            goape_gopcln_decode_at(out, (size_t)e->raw, gidx, sc, sc ? sc_len : 0);
            if (sc) api->VirtualFree(sc, 0, MEM_RELEASE);
        }
    }
    return out;
}

static DWORD section_prot(uint32_t ch) {
    int r = (ch & IMAGE_SCN_MEM_READ) != 0;
    int w = (ch & IMAGE_SCN_MEM_WRITE) != 0;
    int x = (ch & IMAGE_SCN_MEM_EXECUTE) != 0;
    if (x) {
        if (w) return PAGE_EXECUTE_READWRITE;
        if (r) return PAGE_EXECUTE_READ;
        return PAGE_EXECUTE;
    }
    if (w) return PAGE_READWRITE;
    if (r) return PAGE_READONLY;
    return PAGE_NOACCESS;
}

static int rva_cstr_ok(const uint8_t *base, size_t img_size, uint64_t rva) {
    if (rva >= img_size) return 0;
    for (size_t i = (size_t)rva; i < img_size; i++) {
        if (base[i] == 0) return 1;
    }
    return 0;
}

static int exec_pe_in_memory(
    const struct win_api *api,
    uint8_t *pe, size_t pe_len,
    void *file_view, HANDLE hmap, HANDLE hfile
) {
    if (pe_len < 0x108 || rd16(pe) != 0x5A4Du) return -1;
    uint32_t lfanew = rd32(pe + 0x3C);
    if ((uint64_t)lfanew > pe_len - 0x108) return -1;
    const uint8_t *nt = pe + lfanew;
    if (rd32(nt) != 0x00004550u) return -1;

    uint16_t machine = rd16(nt + 4);
    uint16_t num_secs = rd16(nt + 6);
    uint16_t opt_size = rd16(nt + 20);
    if (machine != HOST_PE_MACHINE || opt_size < 0x70) return -1;
    if ((uint64_t)lfanew + 24ULL + (uint64_t)opt_size > pe_len) return -1;

    const uint8_t *opt = nt + 24;
    if (rd16(opt) != 0x020Bu) return -1; /* PE32+ */

    uint32_t entry_rva  = rd32(opt + 0x10);
    uint64_t pref_base  = rd64(opt + 0x18);
    uint32_t img_size   = rd32(opt + 0x38);
    uint32_t hdr_size   = rd32(opt + 0x3C);
    uint32_t num_dd     = rd32(opt + 0x6C);
    uint32_t max_dd     = (uint32_t)(opt_size - 0x70) / 8u;
    if (num_dd > max_dd) num_dd = max_dd;
    if (img_size == 0 || entry_rva >= img_size || hdr_size > pe_len || hdr_size > img_size) return -1;

    uint64_t secs_off = (uint64_t)lfanew + 24ULL + (uint64_t)opt_size;
    if (secs_off > pe_len || (uint64_t)num_secs * 40ULL > pe_len - secs_off) return -1;
    const uint8_t *secs = pe + (size_t)secs_off;

    /* Try preferred ImageBase first, fall back to any address. */
    uint8_t *base = (uint8_t *)api->VirtualAlloc((LPVOID)(uintptr_t)pref_base, img_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) {
        base = (uint8_t *)api->VirtualAlloc(NULL, img_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    if (!base) return -1;

    /* Copy headers and all sections. */
    memcpy(base, pe, hdr_size);
    for (uint16_t i = 0; i < num_secs; i++) {
        const uint8_t *sh = secs + (size_t)i * 40;
        uint32_t va   = rd32(sh + 0x0C);
        uint32_t rsz  = rd32(sh + 0x10);
        uint32_t roff = rd32(sh + 0x14);
        if (rsz > 0) {
            if ((uint64_t)roff > pe_len || rsz > pe_len - roff ||
                (uint64_t)va > img_size || rsz > img_size - va) return -1;
            memcpy(base + va, pe + roff, rsz);
        }
    }

    /* Apply base relocations if loaded away from preferred ImageBase. */
    int64_t delta = (int64_t)(uintptr_t)base - (int64_t)pref_base;
    if (delta != 0) {
        if (num_dd <= 5) return -1;
        uint32_t rel_rva = rd32(opt + 0x70 + 5 * 8);
        uint32_t rel_sz  = rd32(opt + 0x70 + 5 * 8 + 4);
        if (rel_rva == 0 || rel_sz == 0 || (uint64_t)rel_rva > img_size || rel_sz > img_size - rel_rva) {
            return -1;
        }
        size_t pos = 0;
        while (pos < rel_sz) {
            if (rel_sz - pos < 8) return -1;
            const uint8_t *blk = base + rel_rva + pos;
            uint32_t page_rva = rd32(blk);
            uint32_t blk_sz   = rd32(blk + 4);
            if (blk_sz < 8 || blk_sz > rel_sz - pos) return -1;
            uint32_t count = (blk_sz - 8) / 2;
            for (uint32_t j = 0; j < count; j++) {
                uint16_t ent = rd16(blk + 8 + (size_t)j * 2);
                uint16_t typ = ent >> 12;
                uint16_t off = ent & 0x0FFFu;
                uint64_t target_rva = (uint64_t)page_rva + off;
                if (typ == IMAGE_REL_BASED_DIR64) {
                    if (target_rva > img_size || img_size - target_rva < 8) return -1;
                    uint64_t v = rd64(base + target_rva) + (uint64_t)delta;
                    __builtin_memcpy(base + target_rva, &v, 8);
                } else if (typ == IMAGE_REL_BASED_HIGHLOW) {
                    if (target_rva > img_size || img_size - target_rva < 4) return -1;
                    uint32_t v = rd32(base + target_rva) + (uint32_t)delta;
                    __builtin_memcpy(base + target_rva, &v, 4);
                }
            }
            pos += blk_sz;
        }
    }

    /* Resolve Import Address Table (IAT). */
    if (num_dd > 1) {
        uint32_t imp_rva = rd32(opt + 0x70 + 1 * 8);
        uint32_t imp_sz  = rd32(opt + 0x70 + 1 * 8 + 4);
        if (imp_rva > 0 && imp_sz > 0) {
            if ((uint64_t)imp_rva > img_size || imp_sz > img_size - imp_rva) return -1;
            for (size_t off = 0; off + 20 <= imp_sz; off += 20) {
                const uint8_t *desc = base + imp_rva + off;
                uint32_t orig_ft = rd32(desc + 0);
                uint32_t name_rva = rd32(desc + 12);
                uint32_t ft_rva  = rd32(desc + 16);
                if (name_rva == 0 && ft_rva == 0) break;
                if (!rva_cstr_ok(base, img_size, name_rva)) return -1;
                HMODULE dll = api->LoadLibraryA((const char *)(base + name_rva));
                if (!dll) return -1;
                uint32_t ilt_rva = orig_ft ? orig_ft : ft_rva;
                for (size_t k = 0; ; k++) {
                    uint64_t ilt_off = (uint64_t)ilt_rva + (uint64_t)k * 8ULL;
                    uint64_t iat_off = (uint64_t)ft_rva  + (uint64_t)k * 8ULL;
                    if (ilt_off > img_size || img_size - ilt_off < 8) return -1;
                    if (iat_off > img_size || img_size - iat_off < 8) return -1;
                    uint64_t thunk = rd64(base + ilt_off);
                    if (thunk == 0) break;
                    void *fn;
                    if (thunk & (1ULL << 63)) {
                        fn = api->GetProcAddress(dll, (const char *)(uintptr_t)(thunk & 0xFFFFu));
                    } else {
                        uint64_t hn_rva = (thunk & 0x7FFFFFFFu) + 2ULL;
                        if (!rva_cstr_ok(base, img_size, hn_rva)) return -1;
                        fn = api->GetProcAddress(dll, (const char *)(base + hn_rva));
                    }
                    if (!fn) return -1;
                    uint64_t fn_addr = (uint64_t)(uintptr_t)fn;
                    __builtin_memcpy(base + iat_off, &fn_addr, 8);
                }
            }
        }
    }

    /* Register x64 exception unwinding table (.pdata) so Go SEH/VEH/panics work natively. */
    if (num_dd > 3 && api->RtlAddFunctionTable) {
        uint32_t exc_rva = rd32(opt + 0x70 + 3 * 8);
        uint32_t exc_sz  = rd32(opt + 0x70 + 3 * 8 + 4);
        if (exc_rva > 0 && exc_sz >= 12 && (uint64_t)exc_rva <= img_size && exc_sz <= img_size - exc_rva) {
            api->RtlAddFunctionTable(base + exc_rva, exc_sz / 12, (uint64_t)(uintptr_t)base);
        }
    }

    /* Capture TLS directory bounds before freeing temp PE buffer. */
    uint32_t tls_rva = 0, tls_sz = 0;
    if (num_dd > 9) {
        tls_rva = rd32(opt + 0x70 + 9 * 8);
        tls_sz  = rd32(opt + 0x70 + 9 * 8 + 4);
    }

    /* Apply final per-section memory protections. */
    DWORD old_prot = 0;
    api->VirtualProtect(base, hdr_size, PAGE_READONLY, &old_prot);
    for (uint16_t i = 0; i < num_secs; i++) {
        const uint8_t *sh = secs + (size_t)i * 40;
        uint32_t vsz = rd32(sh + 0x08);
        uint32_t va  = rd32(sh + 0x0C);
        uint32_t rsz = rd32(sh + 0x10);
        uint32_t ch  = rd32(sh + 0x24);
        uint32_t sz  = vsz > rsz ? vsz : rsz;
        if (sz > 0 && (uint64_t)va <= img_size && sz <= img_size - va) {
            DWORD prot = section_prot(ch);
            api->VirtualProtect(base + va, sz, prot, &old_prot);
#if defined(__aarch64__) || defined(_M_ARM64)
            if (ch & IMAGE_SCN_MEM_EXECUTE) {
                if (api->FlushInstructionCache) {
                    api->FlushInstructionCache((HANDLE)(intptr_t)-1, base + va, sz);
                } else {
                    goape_flush_icache_arm64(base + va, sz);
                }
            }
#endif
        }
    }

    /* Free temp decompression buffer and unmap APE file before running TLS callbacks or entry. */
    api->VirtualFree(pe, 0, MEM_RELEASE);
    api->UnmapViewOfFile(file_view);
    api->CloseHandle(hmap);
    api->CloseHandle(hfile);

    /* Invoke static TLS callbacks if present and within image bounds. */
    if (tls_rva > 0 && tls_sz >= 40 && (uint64_t)tls_rva <= img_size && tls_sz <= img_size - tls_rva) {
        uint64_t cb_va = rd64(base + tls_rva + 24);
        uintptr_t base_u = (uintptr_t)base;
        if (cb_va >= base_u && cb_va < base_u + img_size) {
            typedef void (*tls_cb_fn)(LPVOID, DWORD, LPVOID);
            for (uint64_t p = cb_va; p + 8 <= (uint64_t)base_u + img_size; p += 8) {
                uint64_t fn_va = rd64((const uint8_t *)(uintptr_t)p);
                if (fn_va == 0) break;
                if (fn_va < base_u || fn_va >= base_u + img_size) break;
                ((tls_cb_fn)(uintptr_t)fn_va)(base, DLL_PROCESS_ATTACH, NULL);
            }
        }
    }

    typedef DWORD (*entry_fn)(void);
    DWORD rc = ((entry_fn)(base + entry_rva))();
    api->ExitProcess(rc);
    return 0;
}

static WCHAR g_path_buf[32768];

struct win_startupinfo_w {
    DWORD cb;
    WCHAR *lpReserved;
    WCHAR *lpDesktop;
    WCHAR *lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    uint16_t wShowWindow, cbReserved2;
    uint8_t *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
};

struct win_procinfo {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD dwProcessId;
    DWORD dwThreadId;
};

static size_t wappend_ascii(WCHAR *dst, size_t pos, size_t cap, const char *s) {
    while (*s && pos + 1 < cap) {
        dst[pos++] = (WCHAR)(uint8_t)*s++;
    }
    dst[pos] = 0;
    return pos;
}

static int try_escape_wine(
    const struct win_api *api,
    const uint8_t *view, size_t hdr_len,
    HANDLE hmap, HANDLE hfile
) {
    if (!goape_wine_escape((const char *)view, hdr_len)) return -1;
    if (!api->CreateProcessW || !api->WaitForSingleObject || !api->GetExitCodeProcess || !api->GetCommandLineW) {
        return -1;
    }
    if (api->GetEnvironmentVariableW) {
        const WCHAR kNoEscape[] = {'G','O','A','P','E','_','N','O','_','W','I','N','E','_','E','S','C','A','P','E',0};
        WCHAR ev[8];
        if (api->GetEnvironmentVariableW(kNoEscape, ev, 8) == 1 && ev[0] == '1') {
            return -1;
        }
    }
    HMODULE ntdll = api->LoadLibraryA("ntdll.dll");
    if (!ntdll || !api->GetProcAddress(ntdll, "wine_get_version")) {
        return -1;
    }

    /* Wine sets PATH to Windows paths (C:\windows\system32;...), which breaks
     * POSIX stub commands (uname/dd/gzip) on cold hosts without a pre-warmed
     * fast-loader. Restore standard Unix PATH if /bin and /usr/bin are absent. */
    static WCHAR sh_cmd[32768];
    size_t pos = 0;
    pos = wappend_ascii(sh_cmd, pos, 32768,
        "/bin/sh -c \"case :$PATH: in *:/bin:*|*:/usr/bin:*);;*)PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin;export PATH;;esac;exec /bin/sh \\\"$@\\\"\" -- \"");
    if (api->wine_get_unix_file_name) {
        const char *upath = api->wine_get_unix_file_name(g_path_buf);
        if (!upath || !upath[0]) return -1;
        pos = wappend_ascii(sh_cmd, pos, 32768, upath);
    } else if ((g_path_buf[0] == 'Z' || g_path_buf[0] == 'z') && g_path_buf[1] == ':') {
        for (size_t i = 2; g_path_buf[i] && pos + 1 < 32768; i++) {
            sh_cmd[pos++] = (g_path_buf[i] == '\\') ? '/' : g_path_buf[i];
        }
        sh_cmd[pos] = 0;
    } else {
        return -1;
    }
    pos = wappend_ascii(sh_cmd, pos, 32768, "\"");

    /* Skip argv[0] in GetCommandLineW() and forward all remaining arguments verbatim. */
    const WCHAR *cl = api->GetCommandLineW();
    if (cl) {
        if (*cl == '"') {
            cl++;
            while (*cl && *cl != '"') cl++;
            if (*cl == '"') cl++;
        } else {
            while (*cl && *cl != ' ' && *cl != '\t') cl++;
        }
        while (*cl && pos + 1 < 32768) {
            sh_cmd[pos++] = *cl++;
        }
        sh_cmd[pos] = 0;
    }

    const WCHAR kBinSh[] = {'Z',':','\\','b','i','n','\\','s','h',0};
    struct win_startupinfo_w si;
    struct win_procinfo pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = (DWORD)sizeof(si);

    if (!api->CreateProcessW(kBinSh, sh_cmd, NULL, NULL, 1, 0, NULL, NULL, &si, &pi)) {
        return -1;
    }
    api->UnmapViewOfFile(view);
    api->CloseHandle(hmap);
    api->CloseHandle(hfile);

    api->WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD rc = 0;
    api->GetExitCodeProcess(pi.hProcess, &rc);
    api->CloseHandle(pi.hThread);
    api->CloseHandle(pi.hProcess);
    api->ExitProcess(rc);
    return 0;
}

#if defined(__x86_64__) || defined(_M_X64)
static size_t wappend_u32(WCHAR *dst, size_t pos, size_t cap, uint32_t v) {
    char tmp[16];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    else {
        while (v > 0 && n < 15) {
            tmp[n++] = (char)('0' + (v % 10));
            v /= 10;
        }
    }
    while (n > 0 && pos + 1 < cap) {
        dst[pos++] = (WCHAR)(uint8_t)tmp[--n];
    }
    dst[pos] = 0;
    return pos;
}

static int try_exec_arm64_child(
    const struct win_api *api,
    const uint8_t *view, uint64_t fsz, size_t hdr_len,
    HANDLE hmap, HANDLE hfile
) {
    if (!api->IsWow64Process2 || !api->CreateProcessW || !api->WaitForSingleObject ||
        !api->GetExitCodeProcess || !api->GetFileAttributesW || !api->WriteFile ||
        !api->MoveFileExW || !api->CreateDirectoryW || !api->GetCommandLineW) {
        return -1;
    }
    uint16_t proc_mach = 0, native_mach = 0;
    if (!api->IsWow64Process2((HANDLE)(intptr_t)-1, &proc_mach, &native_mach) || native_mach != 0xAA64u) {
        return -1;
    }
    struct goape_entry e_wa;
    if (goape_parse_entry_key((const char *)view, hdr_len, "#z:wa ", &e_wa) != 0) {
        return -1;
    }

    static WCHAR dir_buf[4096];
    static WCHAR cache_path[4096];
    static WCHAR tmp_path[4096];
    const WCHAR kLocalAppData[] = {'L','O','C','A','L','A','P','P','D','A','T','A',0};
    DWORD n = 0;
    if (api->GetEnvironmentVariableW) {
        n = api->GetEnvironmentVariableW(kLocalAppData, dir_buf, 3800);
    }
    if (n == 0 || n >= 3800) {
        if (!api->GetTempPathW) return -1;
        n = api->GetTempPathW(3800, dir_buf);
        if (n == 0 || n >= 3800) return -1;
    }
    size_t dpos = (size_t)n;
    if (dpos > 0 && dir_buf[dpos - 1] != '\\' && dir_buf[dpos - 1] != '/') {
        dir_buf[dpos++] = '\\';
    }
    dpos = wappend_ascii(dir_buf, dpos, 4096, "go-ape");
    api->CreateDirectoryW(dir_buf, NULL);

    size_t cpos = 0;
    for (size_t i = 0; i < dpos && cpos + 1 < 4096; i++) cache_path[cpos++] = dir_buf[i];
    cpos = wappend_ascii(cache_path, cpos, 4096, "\\wa-");
    cpos = wappend_ascii(cache_path, cpos, 4096, e_wa.hash);
    cpos = wappend_ascii(cache_path, cpos, 4096, ".exe");

    if (api->GetFileAttributesW(cache_path) == INVALID_FILE_ATTRIBUTES) {
        uint8_t *arm_pe = decompress_zstd_win_rec(api, view, fsz, &e_wa, (const char *)view, hdr_len, GOAPE_BCJ_ARM64, 0);
        if (!arm_pe) return -1;

        size_t tpos = 0;
        for (size_t i = 0; i < cpos && tpos + 1 < 4096; i++) tmp_path[tpos++] = cache_path[i];
        tpos = wappend_ascii(tmp_path, tpos, 4096, ".");
        tpos = wappend_u32(tmp_path, tpos, 4096, api->GetCurrentProcessId ? api->GetCurrentProcessId() : 1u);
        tpos = wappend_ascii(tmp_path, tpos, 4096, ".tmp");

        HANDLE hf = api->CreateFileW(tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == (HANDLE)(intptr_t)-1) {
            api->VirtualFree(arm_pe, 0, MEM_RELEASE);
            return -1;
        }
        size_t off = 0;
        int write_ok = 1;
        while (off < (size_t)e_wa.raw) {
            DWORD chunk = (e_wa.raw - off > 0x40000000ULL) ? 0x40000000u : (DWORD)(e_wa.raw - off);
            DWORD wr = 0;
            if (!api->WriteFile(hf, arm_pe + off, chunk, &wr, NULL) || wr == 0) {
                write_ok = 0;
                break;
            }
            off += wr;
        }
        api->CloseHandle(hf);
        api->VirtualFree(arm_pe, 0, MEM_RELEASE);
        if (!write_ok) {
            if (api->DeleteFileW) api->DeleteFileW(tmp_path);
            return -1;
        }
        if (!api->MoveFileExW(tmp_path, cache_path, MOVEFILE_REPLACE_EXISTING)) {
            if (api->DeleteFileW) api->DeleteFileW(tmp_path);
            if (api->GetFileAttributesW(cache_path) == INVALID_FILE_ATTRIBUTES) {
                return -1;
            }
        }
    }

    api->UnmapViewOfFile(view);
    api->CloseHandle(hmap);
    api->CloseHandle(hfile);

    struct win_startupinfo_w si;
    struct win_procinfo pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = (DWORD)sizeof(si);

    WCHAR *cmdline = api->GetCommandLineW();
    if (!api->CreateProcessW(cache_path, cmdline, NULL, NULL, 1, 0, NULL, NULL, &si, &pi)) {
        api->ExitProcess(126);
    }
    api->WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD rc = 0;
    api->GetExitCodeProcess(pi.hProcess, &rc);
    api->CloseHandle(pi.hThread);
    api->CloseHandle(pi.hProcess);
    api->ExitProcess(rc);
    return 0;
}
#endif

DWORD goape_win_entry(void) {
    struct win_api api;
    if (init_win_api(&api) != 0) return 125;

    DWORD plen = api.GetModuleFileNameW(NULL, g_path_buf, 32768);
    if (plen == 0 || plen >= 32768) api.ExitProcess(125);

    HANDLE hfile = api.CreateFileW(
        g_path_buf, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (hfile == (HANDLE)(intptr_t)-1) api.ExitProcess(125);

    int64_t fsz = 0;
    if (!api.GetFileSizeEx(hfile, &fsz) || fsz <= 0) {
        api.CloseHandle(hfile);
        api.ExitProcess(125);
    }

    HANDLE hmap = api.CreateFileMappingW(hfile, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!hmap) {
        api.CloseHandle(hfile);
        api.ExitProcess(125);
    }

    const uint8_t *view = (const uint8_t *)api.MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 0);
    if (!view) {
        api.CloseHandle(hmap);
        api.CloseHandle(hfile);
        api.ExitProcess(125);
    }

    size_t hdr_len = (size_t)(fsz < 4096 ? fsz : 4096);
    /* Optional --wine-escape (#w:1): if accidentally launched via Linux Wine binfmt_misc,
     * hand execution back to host /bin/sh so the native Linux ELF runs instead. */
    try_escape_wine(&api, view, hdr_len, hmap, hfile);
#if defined(__x86_64__) || defined(_M_X64)
    /* On Windows ARM64 hosts, if a native windows/arm64 payload (#z:wa) is bundled
     * alongside windows/amd64, extract/cache it and run natively instead of under Prism. */
    try_exec_arm64_child(&api, view, (uint64_t)fsz, hdr_len, hmap, hfile);
#endif
    struct goape_entry e;
    if (goape_parse_entry_key((const char *)view, hdr_len, TARGET_KEY, &e) != 0) {
        api.UnmapViewOfFile(view);
        api.CloseHandle(hmap);
        api.CloseHandle(hfile);
        api.ExitProcess(125);
    }

    uint8_t *decomp = decompress_zstd_win_rec(&api, view, (uint64_t)fsz, &e, (const char *)view, hdr_len, HOST_BCJ_KIND, 0);
    if (!decomp) {
        api.UnmapViewOfFile(view);
        api.CloseHandle(hmap);
        api.CloseHandle(hfile);
        api.ExitProcess(125);
    }

    exec_pe_in_memory(&api, decomp, (size_t)e.raw, (void *)view, hmap, hfile);
    api.ExitProcess(126);
    return 126;
}
