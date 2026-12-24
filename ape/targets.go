// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

// Package ape validates supported OS/Arch targets for go-ape's APE container format.
package ape

import "fmt"

// ValidateTarget checks whether target is supported by go-ape's APE format.
func ValidateTarget(t Target) error {
	switch t.OS {
	case "windows":
		if t.Arch == "amd64" || t.Arch == "arm64" {
			return nil
		}
	case "linux":
		switch t.Arch {
		case "amd64", "arm64", "riscv64", "386", "arm", "ppc64le", "ppc64", "s390x", "loong64":
			return nil
		}
	case "darwin":
		if t.Arch == "amd64" || t.Arch == "arm64" {
			return nil
		}
	case "freebsd":
		switch t.Arch {
		case "amd64", "arm64", "riscv64", "386", "arm":
			return nil
		}
	case "openbsd":
		switch t.Arch {
		case "amd64", "arm64", "riscv64", "386", "arm":
			return nil
		}
	case "netbsd":
		switch t.Arch {
		case "amd64", "arm64", "386", "arm":
			return nil
		}
	}
	return fmt.Errorf("unsupported APE target %s", t)
}
