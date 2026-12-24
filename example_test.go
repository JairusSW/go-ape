// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package goape_test

import (
	"context"
	"fmt"
	"io/fs"

	"github.com/JairusSW/go-ape"
)

func ExampleBuild() {
	res, err := goape.Build(context.Background(), "./cmd/myapp", "myapp.com",
		goape.WithOS("windows,darwin,linux,freebsd,bios"),
		goape.WithArch("amd64,arm64"),
		goape.WithReproducible(),
		goape.WithAsset("assets/banner.txt", []byte("hello")),
	)
	if err != nil {
		panic(err)
	}
	fmt.Printf("built %s (%d bytes, %d targets)\n", res.Output, res.Size, len(res.Manifest.Entries))
}

func ExampleVerify() {
	m, err := goape.Verify("myapp.com")
	if err != nil {
		panic(err)
	}
	fmt.Printf("verified %s (%d targets, compression=%s)\n", m.Format, len(m.Entries), m.Compression)
}

func ExampleInspect() {
	m, err := goape.Inspect("myapp.com")
	if err != nil {
		panic(err)
	}
	for _, e := range m.Entries {
		fmt.Printf("%s/%s: %d -> %d bytes (%s)\n", e.OS, e.Arch, e.UncompressedSize, e.CompressedSize, e.Filter)
	}
}

func ExampleOpenZip() {
	zfs, err := goape.OpenZip()
	if err != nil {
		panic(err)
	}
	defer zfs.Close()

	data, err := fs.ReadFile(zfs, "assets/banner.txt")
	if err != nil {
		panic(err)
	}
	fmt.Println(string(data))
}
