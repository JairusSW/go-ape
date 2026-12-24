// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestCapeRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	cases := []struct {
		name  string
		data  []byte
		dict  []byte
		arm64 bool
	}{
		{"empty", nil, nil, false},
		{"tiny", []byte("hello go-ape!"), nil, false},
		{"rle_zeros", make([]byte, 100000), nil, false},
		{"rle_plus_tail", append(make([]byte, 65536), []byte("tail data 12345")...), nil, false},
		{"incompressible", func() []byte { b := make([]byte, 40000); rng.Read(b); return b }(), nil, false},
		{"structured_arm64_like", func() []byte {
			b := make([]byte, 90000)
			for i := 0; i+4 <= len(b); i += 4 {
				b[i] = byte((i / 4) & 31)
				b[i+1] = byte((i / 16) & 63)
				b[i+2] = 0x00
				b[i+3] = 0x94
			}
			return b
		}(), nil, true},
		{"with_dict", func() []byte {
			var b bytes.Buffer
			for i := 0; i < 4000; i++ {
				b.WriteString("github.com/JairusSW/go-ape/runtime.func")
				b.WriteByte(byte('0' + (i % 10)))
				b.WriteByte(0)
			}
			return b.Bytes()
		}(), []byte("github.com/JairusSW/go-ape/runtime.func0\x00github.com/JairusSW/go-ape/runtime.func1\x00"), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			comp, err := capeBytes(tc.data, tc.dict, tc.arm64)
			if err != nil {
				t.Fatalf("capeBytes: %v", err)
			}
			dec, err := capeDecompress(comp, tc.dict)
			if err != nil {
				t.Fatalf("capeDecompress: %v", err)
			}
			if !bytes.Equal(dec, tc.data) {
				t.Fatalf("round-trip mismatch (got %d bytes, want %d bytes)", len(dec), len(tc.data))
			}
		})
	}
}

func TestCapeTruncatedAndCorrupt(t *testing.T) {
	src := bytes.Repeat([]byte("go-ape cape hardening test payload!\n"), 2000)
	comp, err := capeBytes(src, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	// Every truncation prefix must fail cleanly without panicking.
	for _, cut := range []int{0, 1, 4, 8, 12, 19, 25, len(comp) / 2, len(comp) - 1} {
		if _, err := capeDecompress(comp[:cut], nil); err == nil {
			t.Fatalf("expected error on truncated CAPE (len=%d)", cut)
		}
	}

	// Deterministic bit-flips across header, frame table, and payload must never panic or OOM.
	for i := 0; i < 120; i++ {
		mut := append([]byte(nil), comp...)
		pos := (i * 97) % len(mut)
		mut[pos] ^= byte(1 << uint(i%8))
		_, _ = capeDecompress(mut, nil)
	}
}

func TestCapeTortureAndMultiFrame(t *testing.T) {
	rng := rand.New(rand.NewSource(1337))

	// Exact boundary sizes (single-frame through 16-frame parallel split).
	for _, sz := range []int{1, 2, 3, 4, 7, 8, 15, 16, 17, 63, 64, 65, 255, 256, 1024, 4095, 4096, 4097, 65535, 65536, 65537, 300000, 1100000} {
		buf := make([]byte, sz)
		for i := range buf {
			switch {
			case i%997 < 120:
				buf[i] = byte(rng.Intn(256)) // incompressible island
			case i%997 < 240:
				buf[i] = 0xAA // offset-1 RLE
			case i%997 < 360:
				buf[i] = byte(i % 3) // offset-3 overlap
			default:
				buf[i] = byte((i / 4) ^ (i * 7)) // structured
			}
		}
		comp, err := capeBytes(buf, nil, sz >= 65536)
		if err != nil {
			t.Fatalf("size %d: capeBytes: %v", sz, err)
		}
		dec, err := capeDecompress(comp, nil)
		if err != nil {
			t.Fatalf("size %d: capeDecompress: %v", sz, err)
		}
		if !bytes.Equal(dec, buf) {
			t.Fatalf("size %d: round-trip mismatch", sz)
		}
	}

	// Large cross-binary dictionary with matches across start, middle, and end.
	dict := make([]byte, 512*1024)
	for i := range dict {
		dict[i] = byte((i*31 + i/257) & 0xFF)
	}
	var src bytes.Buffer
	src.Write(dict[:32768])
	src.Write(bytes.Repeat([]byte("PATCHED_SECTION_"), 1024))
	src.Write(dict[len(dict)/2 : len(dict)/2+65536])
	randTail := make([]byte, 16384)
	rng.Read(randTail)
	src.Write(randTail)
	src.Write(dict[len(dict)-49152:])

	comp, err := capeBytes(src.Bytes(), dict, false)
	if err != nil {
		t.Fatalf("large dict capeBytes: %v", err)
	}
	dec, err := capeDecompress(comp, dict)
	if err != nil {
		t.Fatalf("large dict capeDecompress: %v", err)
	}
	if !bytes.Equal(dec, src.Bytes()) {
		t.Fatalf("large dict round-trip mismatch")
	}
}

func TestCapeIsDefaultCompression(t *testing.T) {
	for _, in := range []string{"", "auto", "cape", "CAPE"} {
		got, err := ParseCompression(in)
		if err != nil || got != CompressionCape {
			t.Fatalf("ParseCompression(%q) = (%q, %v), want (%q, nil)", in, got, err, CompressionCape)
		}
	}
}

func TestCapeV4TwoWaveAndGRLC(t *testing.T) {
	// 1. 2-wave cross-frame dictionary round-trip (level=3, >= 1 MiB triggers 8+ frames)
	src := make([]byte, 1200000)
	for i := range src {
		src[i] = byte(((i / 4) * 31) ^ (i / 4096))
	}
	copy(src[600000:], src[:300000]) // strong Wave-2 match against Wave-1 prefix

	comp, err := capeBytesLevel(src, nil, true, 3)
	if err != nil {
		t.Fatalf("capeBytesLevel(3): %v", err)
	}
	dec, err := capeDecompress(comp, nil)
	if err != nil {
		t.Fatalf("capeDecompress 2-wave: %v", err)
	}
	if !bytes.Equal(dec, src) {
		t.Fatalf("2-wave round-trip mismatch")
	}

	// 2. 2-wave with external dict (per-frame best-of)
	dict := append([]byte(nil), src[:200000]...)
	compD, err := capeBytesLevel(src, dict, false, 3)
	if err != nil {
		t.Fatalf("capeBytesLevel(3, dict): %v", err)
	}
	decD, err := capeDecompress(compD, dict)
	if err != nil {
		t.Fatalf("capeDecompress 2-wave+dict: %v", err)
	}
	if !bytes.Equal(decD, src) {
		t.Fatalf("2-wave+dict round-trip mismatch")
	}

	// 3. applyGoReloc on non-GRLC stream is a no-op; truncated/corrupt GRLC fails cleanly.
	rem, rd, err := applyGoReloc(comp, dict)
	if err != nil || !bytes.Equal(rem, comp) || !bytes.Equal(rd, dict) {
		t.Fatalf("non-GRLC applyGoReloc failed: err=%v", err)
	}
	bad := []byte{'G', 'R', 'L', 'C', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 99, 0, 0, 0}
	if _, _, err := applyGoReloc(bad, dict); err == nil {
		t.Fatalf("expected error on truncated GRLC payload")
	}
}
