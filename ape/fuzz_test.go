// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"bytes"
	"testing"
)

func FuzzCapeDecompress(f *testing.F) {
	if c, err := capeBytes([]byte("hello go-ape cape v4 fuzz seed"), nil, false); err == nil {
		f.Add(c)
	}
	if c, err := capeBytes(bytes.Repeat([]byte{0x94, 0x00, 0x00, 0x01}, 4096), nil, true); err == nil {
		f.Add(c)
	}
	f.Add([]byte("CAPE\x01\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		_, _ = capeDecompress(data, nil)
	})
}

func FuzzGoPclnDecode(f *testing.F) {
	seed := make([]byte, 256)
	copy(seed, []byte{0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x04, 0x08})
	f.Add(seed)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		buf := append([]byte(nil), data...)
		goPclnDecode(buf)
	})
}

func FuzzApplyGoReloc(f *testing.F) {
	f.Add([]byte("GRLC\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00"), make([]byte, 32))
	f.Fuzz(func(t *testing.T, src, dict []byte) {
		if len(src) > 64<<10 || len(dict) > 64<<10 {
			return
		}
		_, _, _ = applyGoReloc(src, dict)
	})
}

func FuzzApplyEXDiffStream(f *testing.F) {
	f.Add([]byte("GXDF\x00\x00\x00\x00\x04\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00"), make([]byte, 16))
	f.Fuzz(func(t *testing.T, stream, old []byte) {
		if len(stream) > 64<<10 || len(old) > 64<<10 {
			return
		}
		_, _ = applyEXDiffStream(stream, old, 4096)
	})
}

func FuzzInspectReader(f *testing.F) {
	f.Add([]byte("MZ\x90\x00PK\x05\x06"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		_, _ = InspectReader(bytes.NewReader(data), int64(len(data)))
	})
}
