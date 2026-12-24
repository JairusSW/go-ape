# go-ape Binary Format Specification (`go-ape-v1`, CAPE v4)

This document specifies the on-disk polyglot layout, embedded metadata, manifest schema, and CAPE v4 / EXDiff / GRLC / `gopcln4` / BCJ wire formats produced by `go-ape`.

---

## 1. High-Level Polyglot File Layout

A `go-ape` `.com` file is simultaneously up to four valid executable/archive formats:

```text
Offset 0
┌──────────────────────────────────────────────────────────────────────┐
│ DOS MZ Header + POSIX /bin/sh Polyglot Stub (+ optional BIOS MBR)   │
│   - Offset 0x00..0x01: "MZ" (0x4D 0x5A) when Windows PE is present, │
│     or "#!/bin/sh\n" for Unix-only builds (no Windows target).      │
│   - Offset 0x3C..0x3F: e_lfanew -> PE32+ header (Windows targets).  │
│   - Offset 0x1FE..0x1FF: 0x55 0xAA boot signature (when --bios).    │
│   - Embedded #z: metadata table (fixed-width hex offsets for C ldr) │
│   - Embedded #w:1 Wine-escape flag (when Windows + Unix bundled)    │
├──────────────────────────────────────────────────────────────────────┤
│ Windows PE32+ Image (when Windows target is present)                 │
│   - Default: ~12-35 KiB self-extracting native PE64 loader          │
│   - --fast-windows: uncompressed Windows PE32+ binary (0 ms start)  │
├──────────────────────────────────────────────────────────────────────┤
│ PKZIP Overlay (stored uncompressed entries; ZipFS-compatible)        │
│   - .go-ape/manifest.json                                            │
│   - .go-ape/bin/<os>-<arch>[.exe]   (compressed or raw payloads)     │
│   - .go-ape/ldr/<loader>.bin.gz     (optional native fast-loaders)   │
│   - <user assets...>                (readable via zipfs.Open())      │
│   - PKZIP Central Directory + EOCD                                   │
└──────────────────────────────────────────────────────────────────────┘
```

All PKZIP payload entries are stored with ZIP method `0` (STORE) so native C loaders can `mmap()` the `.com` file directly and read payloads at exact file offsets without parsing ZIP headers.

---

## 2. Stub `#z:` Metadata Table

Native C loaders parse `#z:` lines inside the leading stub (before the PE/ZIP overlay) in O(1) without JSON parsing:

```text
#z:<os>/<arch>:<off_hex16>:<len_hex16>:<raw_hex16>:<comp>:<doff_hex16>:<dlen_hex16>:<draw_hex16>:<dflags_hex2>:<hash16>
```

| Field | Format | Description |
|---|---|---|
| `os`/`arch` | string | Target `GOOS`/`GOARCH` (e.g. `darwin/arm64`, `windows/amd64`) |
| `off`, `len`, `raw` | 16-digit hex | File offset, stored byte length, uncompressed byte length |
| `comp` | char | `n` (none), `g` (gzip), `z` (zstd), `l` (lzma), `c` (cape) |
| `doff`, `dlen`, `draw` | 16-digit hex | Base dictionary entry file offset, stored length, raw length (`0` if standalone) |
| `dflags` | 2-digit hex | Bitmask: `1` = dict is compressed, `2` = BCJ filter, `4` = EXDiff, `8` = `gopcln4` |
| `hash16` | 16-digit hex | First 8 bytes of payload SHA-256 (used for cache key & verification) |

When more targets are bundled than fit in the primary stub (e.g. all 27 OS/arch + BIOS), `go-ape` automatically emits a two-stage overflow stub storing the extended `#z:` table in the PKZIP overlay.

---

## 3. Embedded Manifest (`.go-ape/manifest.json`)

```json
{
  "format": "go-ape-v1",
  "cape_version": 4,
  "has_windows_pe": true,
  "has_bios": false,
  "pe_offset": 4096,
  "pe_file_checksum": true,
  "pe_size": 24576,
  "compression": "cape",
  "control_flags": true,
  "auto_assimilate": false,
  "entries": [
    {
      "os": "darwin",
      "arch": "arm64",
      "role": "unix",
      "zip_path": ".go-ape/bin/darwin-arm64",
      "offset": 24634,
      "compressed_size": 1960000,
      "uncompressed_size": 6217458,
      "compression": "cape",
      "filter": "bcj-arm64+gopcln4",
      "sha256": "<64-hex>"
    }
  ],
  "metadata": {}
}
```

### Versioning & Compatibility Guarantees (1.x)
- `format`: Always `"go-ape-v1"` for the 1.x container layout.
- `cape_version`: Integer codec version (`4` for CAPE v4). Readers MUST reject any `cape_version` greater than their supported maximum with an upgrade diagnostic.
- Every entry carries the full SHA-256 of its raw, untransformed native executable; `go-ape verify` checks every target bit-for-bit.

---

## 4. CAPE v4 Compression Container (`"CAPE"`)

All multi-byte integers are little-endian.

```text
Header (8 bytes):
  [0..4]  magic   = 0x45504143 ("CAPE")
  [4..8]  nframes = uint32 (1..16)

Frame Table (nframes * 12 bytes):
  [0..4]  comp_len = uint32 (compressed frame bytes, incl. 8-byte zero tail pad)
  [4..8]  raw_len  = uint32 (uncompressed frame bytes)
  [8..12] aux      = uint32:
            - For EXDiff streams: target output offset of this GXDF chunk
            - For non-EXDiff streams:
                bit 31 == 0: Wave 1 frame (uses external dict if present)
                bit 31 == 1: Wave 2 frame; bits 0..30 = wave_dict_end (uses dst[0:wave_dict_end] as read-only dict)

Frame Data:
  Concatenated frame payloads (each padded with 8 trailing zero bytes for branchless 64-bit loads).
```

### Frame & Block Format
Each frame is a sequence of blocks until `raw_len` bytes are produced, followed by 8 zero pad bytes:
- `btype == 0`: Raw block `[0][uvarint blen][blen raw bytes]`
- `btype == 1`: RLE block `[1][uvarint blen][1 fill byte]`
- `btype == 2` / `btype == 3`: LZ77 + 4-stream canonical 11-bit LUT Huffman block (`btype == 3` uses 4-lane `pos&3` token contexts):
  - Header varints: `blen`, `nSeqs`, `nLits`, `nOffs`, `nAl`, `nExt`
  - `flags` byte: bits `0..2` = `litMode` (`0..2` O0 raw/sub/xor, `3..5` 4-lane `pos&3` raw/sub/xor, `6..7` hybrid first-sub/xor + rest-raw); bits `3..7` = `Repeat_Mode` LUT reuse flags for `lit`, `tok`, `off`, `al`, `ext`
  - Length-prefixed streams: `lit`, `tok`, `off` (4 match-length contexts), `al` (low 4 offset bits, 8-bit Huffman), `ext` (extra length varints), `offBits` (raw LSB-first extra offset bits)
  - Token byte: `(ll3 << 5) | (ml3 << 2) | mode` (`mode` 0/1/2 = `rep[0..2]`, `mode` 3 = new offset or `rep[3]` at slot 63).

---

## 5. `GRLC` Go Symbol Relocation Prefix (CAPE v4 EXDiff)

For same-architecture Go OS deltas (`linux/arm64` & `windows/arm64` vs `darwin/arm64`; `darwin/amd64` & `windows/amd64` vs `linux/amd64`), an optional self-describing `GRLC` prefix precedes the `"CAPE"` EXDiff stream:

```text
Header (24 bytes):
  [0..4]   magic      = 0x434C5247 ("GRLC")
  [4..8]   flags      = 0 (ARM64 BL imm26) | 1 (x86-64 E8 CALL / E9 JMP)
  [8..12]  textStart  = uint32 start byte offset in base dictionary
  [12..16] textEnd    = uint32 end byte offset in base dictionary
  [16..20] nEntries   = uint32 number of (baseAddr -> targetAddr) pairs
  [20..24] payloadLen = uint32 byte length of 1-frame CAPE-compressed reloc stream

Payload (payloadLen bytes):
  1-frame CAPE container decoding to:
    - nEntries uvarints: strictly ascending baseAddr deltas
    - nEntries zigzag uvarints: deltas of shift[i] = targetAddr[i] - baseAddr[i]
```

Decoders apply the relocation map in-place to the BCJ-encoded base dictionary before applying `GXDF` chunks.

---

## 6. `GXDF` Executable Delta Chunks (`exdiff`)

```text
Header (24 bytes):
  [0..4]   magic    = 0x46445847 ("GXDF")
  [4..8]   outOff   = uint32 destination byte offset
  [8..12]  outLen   = uint32 destination byte length
  [12..16] nCtrl    = uint32 number of bsdiff control triples
  [16..20] diffLen  = uint32 byte length of diffBuf
  [20..24] extraLen = uint32 byte length of extraBuf

Body:
  addLen[nCtrl]    (uint32 array)
  extraLen[nCtrl]  (uint32 array)
  seekDelta[nCtrl] (int32 array)
  diffBuf[diffLen] (byte-wise modular addition against base)
  extraBuf[extraLen]
```

---

## 7. Bijective Executable Pre-Filters

Filters are applied in order during encoding and reversed in opposite order during decoding:

1. **`gopcln4`** (Go 1.20+ `gopclntab`, magic `0xFFFFFFF1 0x00 0x00`, `ptrSize == 8`):
   - **Self-describing `pctab` kind-split:** Using Go's exact `if uvdelta == 0 && !first { break }` terminator rule, separates `pctab` into forward streams `uv[1..4]`, `pd[1..4]`, `unref` (`1=pcsp`, `2=pcfile`, `3=pcln`, `4=pcdata`) in-place with zero extra bytes.
   - **Columnar `_func`:** Transposes the 11 fixed `uint32` fields of every `_func` into 11 contiguous columns with zero-preserving mod-$(2^{32}-1)$ deltas on `entryOff`, `nameOff`, `pcsp`, `pcfile`, `pcln`, and `cuOffset`, plus zero-preserving deltas on `pcdata[]` and `funcdata[]`.
   - **`ftab` delta:** Encodes monotonic `(entryOff, funcOff)` pairs as forward differences.
2. **`bcj-arm64`**: In-place relative-to-absolute transform on 4-byte-aligned ARM64 `BL` (`0x94000000/0xFC000000`) and `ADRP` (`0x90000000/0x9F000000`) instructions.
3. **`bcj-x86`**: Per-frame-chunk XZ/LZMA2 `E8`/`E9` CALL/JMP filter followed by RIP-relative `disp32` normalization (`LEA`/`MOV`/`CMP`/`TEST`/SSE/`FF 15`/`FF 25`).
