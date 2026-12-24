// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

//go:build !linux

package ape

import (
	"fmt"
	"runtime"
)

// InstallBinfmt registers go-ape's native loader with Linux binfmt_misc.
// On non-Linux hosts, returns an informative error.
func InstallBinfmt(loaderPath string) (string, error) {
	return "", fmt.Errorf("ape: binfmt_misc is only supported on Linux (host is %s/%s); use 'go-ape install-loader' instead", runtime.GOOS, runtime.GOARCH)
}

// UninstallBinfmt unregisters go-ape's binfmt_misc handler on Linux.
func UninstallBinfmt() error {
	return fmt.Errorf("ape: binfmt_misc is only supported on Linux (host is %s/%s)", runtime.GOOS, runtime.GOARCH)
}

// DetectLinuxBinfmtMZConflict is a no-op on non-Linux hosts.
func DetectLinuxBinfmtMZConflict() (string, bool) {
	return "", false
}
