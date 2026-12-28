// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package ape

import (
	"bytes"
	"fmt"
	"strings"
)

const (
	decimalFieldWidth = 9 // up to 999,999,999 bytes (~1 GiB)
	loaderLenWidth    = 6 // up to 999,999 bytes (~1 MiB)
)

type stubEntry struct {
	os             string
	arch           string
	offset         int64
	length         int64
	rawLength      int64
	compression    Compression
	filter         string
	hash16         string
	hasLoader      bool
	loaderOffset   int64
	loaderSize     int64
	dictOffset     int64
	dictSize       int64
	dictRawSize    int64
	dictCompressed bool
}

type stubConfig struct {
	heredocTag     string
	hasWindowsPE   bool
	windowsArch    string
	enableBIOS     bool
	biosCode       []byte
	biosMessage    string
	controlFlags   bool
	autoAssimilate bool
	wineEscape     bool
	preserveAssets bool
	loaderVersion  string
	assetOffset    int64
	assetLength    int64
	overflowMode   bool
	overflowOffset int64
	overflowBlocks int64
	entries        []stubEntry
}

func makeStubEntries(prepared []preparedUnixPayload) []stubEntry {
	entries := make([]stubEntry, len(prepared))
	for i, p := range prepared {
		h := p.rawSHA256
		if len(h) > 16 {
			h = h[:16]
		}
		entries[i] = stubEntry{
			os:             p.os,
			arch:           p.arch,
			offset:         p.fileOffset,
			length:         int64(len(p.storedData)),
			rawLength:      p.uncompressedSize,
			compression:    p.compression,
			filter:         p.filter,
			hash16:         h,
			hasLoader:      p.hasLoader,
			loaderOffset:   p.loaderOffset,
			loaderSize:     p.loaderSize,
			dictOffset:     p.dictOffset,
			dictSize:       p.dictSize,
			dictRawSize:    p.dictRawSize,
			dictCompressed: p.dictCompressed,
		}
	}
	return entries
}

// formatFixedDecimalW formats n right-padded with spaces to width bytes.
// Right-padding avoids leading zeros, which POSIX $((...)) interprets as octal.
func formatFixedDecimalW(n int64, width int) (string, error) {
	s := fmt.Sprintf("%d", n)
	if len(s) > width {
		return "", fmt.Errorf("value %d exceeds %d-digit stub field width", n, width)
	}
	return s + strings.Repeat(" ", width-len(s)), nil
}

func compCode(c Compression) int {
	switch c {
	case CompressionNone, "":
		return 0
	case CompressionGzip:
		return 1
	case CompressionZstd:
		return 2
	case CompressionLZMA:
		return 3
	case CompressionCape:
		return 4
	default:
		return 1
	}
}

func loaderTargetCode(osName, arch string) string {
	switch osName + "/" + arch {
	case "darwin/arm64":
		return "da"
	case "darwin/amd64":
		return "dx"
	case "linux/arm64":
		return "la"
	case "linux/amd64":
		return "lx"
	case "freebsd/arm64":
		return "fa"
	case "freebsd/amd64":
		return "fx"
	case "windows/amd64":
		return "wx"
	case "windows/arm64":
		return "wa"
	default:
		return ""
	}
}

func unamePattern(osName, arch string, darwinRosettaFallback bool) string {
	switch osName {
	case "darwin":
		switch arch {
		case "arm64":
			return `Darwin?arm64*`
		case "amd64":
			if darwinRosettaFallback {
				return `Darwin?x86_64|Darwin?arm64*`
			}
			return `Darwin?x86_64`
		}
	case "linux":
		switch arch {
		case "amd64":
			return `Linux?x86_64|Linux?amd64`
		case "arm64":
			return `Linux?aarch64|Linux?arm64`
		case "riscv64":
			return `Linux?riscv64`
		case "386":
			return `Linux?i686|Linux?i386`
		case "arm":
			return `Linux?arm|Linux?armv*`
		case "ppc64le":
			return `Linux?ppc64le`
		case "ppc64":
			return `Linux?ppc64`
		case "s390x":
			return `Linux?s390x`
		case "loong64":
			return `Linux?loongarch64`
		}
	case "freebsd":
		switch arch {
		case "amd64":
			return `FreeBSD?amd64|FreeBSD?x86_64`
		case "arm64":
			return `FreeBSD?arm64|FreeBSD?aarch64`
		case "riscv64":
			return `FreeBSD?riscv64`
		case "386":
			return `FreeBSD?i386`
		case "arm":
			return `FreeBSD?arm|FreeBSD?armv*`
		}
	case "openbsd":
		switch arch {
		case "amd64":
			return `OpenBSD?amd64`
		case "arm64":
			return `OpenBSD?arm64`
		case "riscv64":
			return `OpenBSD?riscv64`
		case "386":
			return `OpenBSD?i386`
		case "arm":
			return `OpenBSD?arm|OpenBSD?armv*`
		}
	case "netbsd":
		switch arch {
		case "amd64":
			return `NetBSD?amd64`
		case "arm64":
			return `NetBSD?evbarm|NetBSD?arm64`
		case "386":
			return `NetBSD?i386`
		case "arm":
			return `NetBSD?arm|NetBSD?earm*`
		}
	}
	return fmt.Sprintf("%q", osName+" "+arch)
}

// renderStub builds the polyglot DOS header + optional BIOS MBR + POSIX /bin/sh APE bootstrapper.
//
// Byte layout:
//
//	0x00..0x3B (60 bytes): printable ASCII with zero NULs:
//	  MZqHpF='Go Actually Portable' <<'<heredocTag>'\n
//	0x3C..0x3F (4 bytes): e_lfanew placeholder (safely inside heredoc)
//	0x40..0x1FF (optional, when BIOS enabled): 16-bit x86 real-mode MBR + 0x55 0xAA
//	<after DOS/MBR>: \n<heredocTag>\n#'"\n + #z: native loader table + minimal-fork POSIX bootstrapper
//
// Compactness matters because peOffset + NT headers + section headers must stay
// within SizeOfHeaders <= 0x1000 (first PE section VirtualAddress).
func renderStub(cfg stubConfig) ([]byte, error) {
	var prefixBuf bytes.Buffer

	var b bytes.Buffer
	unixOnly := !cfg.hasWindowsPE && !cfg.enableBIOS
	if unixOnly {
		// Unix-only polyglot: drop the Windows MZ DOS header/heredoc completely and
		// start with a real #! shebang so execve() works directly without ENOEXEC.
		// macOS-only builds use /bin/dash (~1.5 ms faster than macOS /bin/sh bash 3.2).
		allDarwin := len(cfg.entries) > 0
		for _, e := range cfg.entries {
			if e.os != "darwin" {
				allDarwin = false
				break
			}
		}
		if allDarwin {
			b.WriteString("#!/bin/dash\n")
		} else {
			b.WriteString("#!/bin/sh\n")
		}
	} else {
		// 1. Exact 60-byte prefix (0x00..0x3B) with ZERO NUL bytes.
		prefix := "MZqHpF='"
		suffix := "' <<'" + cfg.heredocTag + "'\n"
		padLen := 60 - len(prefix) - len(suffix)
		if padLen < 0 {
			return nil, fmt.Errorf("heredoc tag %q too long for DOS header", cfg.heredocTag)
		}
		banner := "Go Actually Portable"
		if len(banner) > padLen {
			banner = banner[:padLen]
		}
		prefixBuf.WriteString(prefix)
		prefixBuf.WriteString(banner)
		prefixBuf.WriteString(strings.Repeat(" ", padLen-len(banner)))
		prefixBuf.WriteString(suffix)
		if prefixBuf.Len() != 60 {
			return nil, fmt.Errorf("internal error: DOS prefix length = %d, want 60", prefixBuf.Len())
		}

		if cfg.enableBIOS {
			msg := cfg.biosMessage
			if msg == "" {
				msg = formatDefaultBIOSMessage(cfg)
			}
			sector, err := buildBIOSSector(prefixBuf.Bytes(), cfg.heredocTag, cfg.biosCode, msg)
			if err != nil {
				return nil, err
			}
			b.Write(sector)
		} else {
			b.Write(prefixBuf.Bytes())
			b.Write([]byte{0, 0, 0, 0})
		}

		// 2. Close heredoc + classic APE MZ stub terminator.
		b.WriteString("\n" + cfg.heredocTag + "\n#'\"\n")
	}

	if cfg.autoAssimilate {
		b.WriteString("#a:1\n")
	}
	if cfg.wineEscape {
		b.WriteString("#w:1\n")
	}
	// 3. Compact fixed-width #z: metadata table scanned in O(1) by native fast-loaders (ignored by /bin/sh).
	// Format: #z:<2char> <off:8x><len:8x><raw:8x><comp:1d><doff:8x><dlen:8x><draw:8x><df:1d><hash16>
	for _, e := range cfg.entries {
		code := loaderTargetCode(e.os, e.arch)
		if code == "" || !e.hasLoader {
			continue
		}
		if e.offset > 0xFFFFFFFF || e.length > 0xFFFFFFFF || e.rawLength > 0xFFFFFFFF ||
			e.dictOffset > 0xFFFFFFFF || e.dictSize > 0xFFFFFFFF || e.dictRawSize > 0xFFFFFFFF {
			return nil, fmt.Errorf("ape: entry %s/%s exceeds 4 GiB header field limit", e.os, e.arch)
		}
		df := 0
		if e.dictCompressed {
			df |= 1
		}
		if filterHasBCJ(e.filter) {
			df |= 2
		}
		if filterHasEXDiff(e.filter) {
			df |= 4
		}
		if filterHasGoPcln(e.filter) {
			df |= 8
		}
		fmt.Fprintf(&b, "#z:%s %08x%08x%08x%d%08x%08x%08x%x%s\n",
			code, e.offset, e.length, e.rawLength, compCode(e.compression),
			e.dictOffset, e.dictSize, e.dictRawSize, df, e.hash16)
	}

	// 4. Zero-fork fast path: resolve self path ($s) & cache dir ($c) and immediately exec
	// the shared native fast-loader ($L = $c/.go-ape-ldr-4c) without even forking `uname`.
	// Omitted for pure gzip builds so cold gzip binaries never hit exec-then-125 when a
	// shared loader is already installed on the host.
	b.WriteString("s=$0;case $s in */*);;*)s=$(command -v -- \"$s\" 2>/dev/null)||s=./$s;;esac\n")
	b.WriteString("c=${GOAPE_CACHE_DIR:-${XDG_CACHE_HOME:+$XDG_CACHE_HOME/go-ape}};c=${c:-${HOME:+$HOME/.cache/go-ape}}\n")
	if cfg.controlFlags {
		b.WriteString("f=${GOAPE_PASSTHROUGH:+x}${1:-}\n")
	}
	hasUnix := false
	allUseLoader := true
	for _, e := range cfg.entries {
		if e.os == "windows" {
			continue
		}
		hasUnix = true
		allUseLoader = allUseLoader && e.hasLoader
	}
	allUseLoader = allUseLoader && hasUnix
	ldrVer := cfg.loaderVersion
	if ldrVer == "" {
		ldrVer = LoaderVersion
	}
	if allUseLoader {
		fmt.Fprintf(&b, "L=$c/.go-ape-ldr-%s\n", ldrVer)
		guard := ""
		if cfg.autoAssimilate {
			guard = `&&{ [ "${GOAPE_NO_ASSIMILATE:-}" ]||[ ! -w "$s" ];}`
		}
		if cfg.controlFlags {
			fmt.Fprintf(&b, "if [ \"$c\" ]&&[ -x \"$L\" ]%s;then case $f in --assimilate|--go-ape-info);;*)exec \"$L\" --go-ape-run \"$s\" \"$0\" \"$c\" \"$@\";;esac;fi\n", guard)
		} else {
			fmt.Fprintf(&b, "[ \"$c\" ]&&[ -x \"$L\" ]%s&&exec \"$L\" --go-ape-run \"$s\" \"$0\" \"$c\" \"$@\"\n", guard)
		}
	}

	if cfg.overflowMode {
		skipStr, err := formatFixedDecimalW(cfg.overflowOffset/zipLoaderAlign, decimalFieldWidth)
		if err != nil {
			return nil, err
		}
		cntStr, err := formatFixedDecimalW(cfg.overflowBlocks, loaderLenWidth)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "eval \"$(dd if=\"$s\" bs=%d skip=$((%s)) count=$((%s)) 2>/dev/null)\"\nexit 126\n", zipLoaderAlign, skipStr, cntStr)
		return b.Bytes(), nil
	}

	body, err := renderStubBody(cfg, unixOnly, ldrVer)
	if err != nil {
		return nil, err
	}
	b.Write(body)
	return b.Bytes(), nil
}

// renderStubOverflowBody renders the deferred POSIX shell body stored in .go-ape/stub.sh
// when the full stub exceeds the Windows PE SizeOfHeaders <= 0x1000 budget, padded to an
// exact multiple of zipLoaderAlign (512 bytes) for single-call POSIX dd loading.
func renderStubOverflowBody(cfg stubConfig) ([]byte, error) {
	unixOnly := !cfg.hasWindowsPE && !cfg.enableBIOS
	ldrVer := cfg.loaderVersion
	if ldrVer == "" {
		ldrVer = LoaderVersion
	}
	body, err := renderStubBody(cfg, unixOnly, ldrVer)
	if err != nil {
		return nil, err
	}
	rem := len(body) % zipLoaderAlign
	if rem != 0 {
		pad := zipLoaderAlign - rem
		padded := make([]byte, len(body)+pad)
		copy(padded, body)
		for i := len(body); i < len(padded)-1; i++ {
			padded[i] = ' '
		}
		padded[len(padded)-1] = '\n'
		body = padded
	}
	return body, nil
}

func renderStubBody(cfg stubConfig, unixOnly bool, ldrVer string) ([]byte, error) {
	var b bytes.Buffer

	hasDarwinAMD64 := false
	hasDarwinARM64 := false
	darwinBothZstd := false
	hasAnyLoader := false
	hasNonZstd := false
	var darwinAMD64Zstd, darwinARM64Zstd bool
	for _, e := range cfg.entries {
		if e.os == "windows" {
			continue
		}
		if e.os == "darwin" && e.arch == "amd64" {
			hasDarwinAMD64 = true
			darwinAMD64Zstd = (isNativeComp(e.compression) && e.hasLoader)
		}
		if e.os == "darwin" && e.arch == "arm64" {
			hasDarwinARM64 = true
			darwinARM64Zstd = (isNativeComp(e.compression) && e.hasLoader)
		}
		if e.hasLoader {
			hasAnyLoader = true
		}
		if !(isNativeComp(e.compression) && e.hasLoader) {
			hasNonZstd = true
		}
	}
	darwinBothZstd = darwinAMD64Zstd && darwinARM64Zstd

	// Fast zero-fork warm path for --no-loader / gzip builds (omitted when --auto-assimilate
	// replaces self on first run or when BIOS MBR leaves tight PE SizeOfHeaders <= 0x1000 budget).
	fastShellWarm := hasNonZstd && !cfg.autoAssimilate && !cfg.enableBIOS

	// 5. Host detection: zero-fork on warm --no-loader/gzip starts (MACHTYPE on macOS,
	// private per-host cache on Linux), falling back to a single `uname -sm` fork.
	if fastShellWarm {
		b.WriteString("um=;hn=\ncase ${MACHTYPE:-} in arm64*darwin*)um='Darwin arm64';;x86_64*darwin*)um='Darwin x86_64';;esac\n")
		b.WriteString("[ \"$um\" ]||! [ -r /proc/sys/kernel/hostname ]||{ read hn</proc/sys/kernel/hostname&&[ \"$c\" ]&&[ -r \"$c/.u-$hn\" ]&&read um<\"$c/.u-$hn\";}\n")
		b.WriteString("[ \"$um\" ]||um=$(uname -sm)\n")
	} else {
		b.WriteString("um=$(uname -sm)\n")
	}
	if cfg.controlFlags {
		list := stubTargetList(cfg)
		fmt.Fprintf(&b, "[ \"x$f\" = x--go-ape-info ]&&{ echo \"format=%s host=$um targets=%s\";exit;}\n", FormatVersion, strings.Join(list, ","))
	}

	b.WriteString("o=;lo=;h=;cz=0\ncase $um in\n")
	emittedDarwinCombined := false
	for _, e := range cfg.entries {
		if e.os == "windows" {
			continue
		}
		if e.os == "darwin" && darwinBothZstd {
			if emittedDarwinCombined {
				continue
			}
			emittedDarwinCombined = true
			lOffStr, err := formatFixedDecimalW(e.loaderOffset, decimalFieldWidth)
			if err != nil {
				return nil, err
			}
			lLenStr, err := formatFixedDecimalW(e.loaderSize, loaderLenWidth)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&b, "Darwin?arm64*|Darwin?x86_64)lo=%s;ll=%s;cz=2;;\n", lOffStr, lLenStr)
			continue
		}

		pat := unamePattern(e.os, e.arch, e.os == "darwin" && e.arch == "amd64" && hasDarwinAMD64 && !hasDarwinARM64)
		if isNativeComp(e.compression) && e.hasLoader {
			lOffStr, err := formatFixedDecimalW(e.loaderOffset, decimalFieldWidth)
			if err != nil {
				return nil, err
			}
			lLenStr, err := formatFixedDecimalW(e.loaderSize, loaderLenWidth)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&b, "%s)lo=%s;ll=%s;cz=2;;\n", pat, lOffStr, lLenStr)
			continue
		}

		offStr, err := formatFixedDecimalW(e.offset, decimalFieldWidth)
		if err != nil {
			return nil, err
		}
		lenStr, err := formatFixedDecimalW(e.length, decimalFieldWidth)
		if err != nil {
			return nil, err
		}
		cc := compCode(e.compression)
		czPart := ""
		if cc != 0 {
			czPart = fmt.Sprintf(";cz=%d", cc)
		}
		if e.hasLoader {
			lOffStr, err := formatFixedDecimalW(e.loaderOffset, decimalFieldWidth)
			if err != nil {
				return nil, err
			}
			lLenStr, err := formatFixedDecimalW(e.loaderSize, loaderLenWidth)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&b, "%s)o=%s;l=%s;h=%s%s;lo=%s;ll=%s;;\n", pat, offStr, lenStr, e.hash16, czPart, lOffStr, lLenStr)
		} else {
			fmt.Fprintf(&b, "%s)o=%s;l=%s;h=%s%s;;\n", pat, offStr, lenStr, e.hash16, czPart)
		}
	}
	b.WriteString("esac\n")
	b.WriteString("[ \"$o$lo\" ]||{ echo \"$0: unsupported $um\">&2;exit 126;}\n")

	if fastShellWarm {
		if cfg.controlFlags {
			b.WriteString("if [ \"$h\" ]&&[ \"$c\" ];then t=$c/p-$h/${s##*/};if [ -x \"$t\" ];then case $f in --assimilate|--go-ape-info);;*)export GOAPE_SOURCE=\"$s\" GOAPE_PAYLOAD=\"$t\";[ \"${BASH_VERSION:-}${ZSH_VERSION:-}${KSH_VERSION:-}\" ]&&exec -a \"$0\" \"$t\" \"$@\";exec \"$t\" \"$@\";;esac;fi;fi\n")
		} else {
			b.WriteString("if [ \"$h\" ]&&[ \"$c\" ];then t=$c/p-$h/${s##*/};[ -x \"$t\" ]&&{ export GOAPE_SOURCE=\"$s\" GOAPE_PAYLOAD=\"$t\";[ \"${BASH_VERSION:-}${ZSH_VERSION:-}${KSH_VERSION:-}\" ]&&exec -a \"$0\" \"$t\" \"$@\";exec \"$t\" \"$@\";};fi\n")
		}
	}

	// Fast 3-stage block-aligned slice reader _d <off> <len> -> stdout
	// (4096B/512B bulk + 64B medium + <=63B tail; 2.2x faster than bs=4096+bs=1).
	source := "$s"
	if cfg.autoAssimilate {
		source = "$S"
	}
	if cfg.enableBIOS {
		fmt.Fprintf(&b, "_d(){ b=4096;[ $(($1%%4096)) = 0 ]||b=512;q=$(($2/b));r=$(($2%%b));[ $q = 0 ]||dd if=\"%s\" bs=$b skip=$(($1/b)) count=$q||return;[ $r = 0 ]||dd if=\"%s\" bs=1 skip=$(($1+q*b)) count=$r;} 2>/dev/null\n", source, source)
	} else {
		fmt.Fprintf(&b, "_d(){ b=4096;[ $(($1%%4096)) = 0 ]||b=512;q=$(($2/b));r=$(($2%%b));[ $q = 0 ]||dd if=\"%s\" bs=$b skip=$(($1/b)) count=$q||return;p=$(($1+q*b));q=$((r/64));r=$((r%%64));[ $q = 0 ]||dd if=\"%s\" bs=64 skip=$((p/64)) count=$q||return;[ $r = 0 ]||dd if=\"%s\" bs=1 skip=$((p+q*64)) count=$r;} 2>/dev/null\n", source, source, source)
	}
	if cfg.autoAssimilate {
		// A private hard link pins the source inode while another launch may replace
		// the public path. Only create it for invocations that will assimilate.
		b.WriteString("S=$s;k=$s.go-ape-src.$$;_u(){ rm -f -- \"$k\";}\n")
		condition := ""
		if cfg.controlFlags {
			condition = "[ \"x$f\" = x--assimilate ]"
		}
		if condition != "" {
			condition += "||"
		}
		condition += "{ [ -z \"${GOAPE_NO_ASSIMILATE:-}\" ]&&[ -w \"$s\" ];}"
		magic2 := "MZ"
		if unixOnly {
			magic2 = "#!"
		}
		fmt.Fprintf(&b, "%s&&{ { ln -L -- \"$s\" \"$k\"||ln -- \"$s\" \"$k\";} 2>/dev/null&&{ S=$k;trap _u 0;trap '_u;exit 130' INT;trap '_u;exit 143' TERM;};[ \"$(_d 0 2)\" = '%s' ]||{ _u;exec \"$s\" \"$@\";};}\n", condition, magic2)
	}

	if hasNonZstd {
		b.WriteString("_x(){ if [ \"$cz\" = 1 ];then _d $o $l|gzip -dc;else _d $o $l;fi>\"$1\"&&chmod -- 755 \"$1\";}\n")
	}

	// Ensure writable cache dir lazily.
	b.WriteString("_m(){ [ -d \"$1\" ]||(umask 077&&mkdir -p -- \"$1\")2>/dev/null;[ -w \"$1\" ];}\n")
	b.WriteString("[ \"$c\" ]&&_m \"$c\"||{ c=${TMPDIR:-/tmp}/.go-ape-$(id -u 2>/dev/null||echo 0);_m \"$c\";}||{ echo \"$0: no cache\">&2;exit 126;}\n")
	if fastShellWarm {
		b.WriteString("[ \"$hn\" ]&&[ ! -f \"$c/.u-$hn\" ]&&{ printf '%s\\n' \"$um\">\"$c/.u-$hn.$$\"&&mv -f -- \"$c/.u-$hn.$$\" \"$c/.u-$hn\";} 2>/dev/null\n")
	}
	fmt.Fprintf(&b, "L=$c/.go-ape-ldr-%s\n", ldrVer)

	// Bootstrap the gzip-compressed shared native fast-loader once per host.
	if hasAnyLoader {
		b.WriteString("[ \"$lo\" ]&&[ ! -x \"$L\" ]&&{ lp=$c/.l.$$;_d $lo $ll|gzip -dc>\"$lp\"&&chmod -- 755 \"$lp\"&&mv -f -- \"$lp\" \"$L\"||rm -f -- \"$lp\";}\n")
	}

	// Optional --assimilate and/or --auto-assimilate: replace self in-place with native executable.
	if (cfg.controlFlags || cfg.autoAssimilate) && (hasAnyLoader || hasNonZstd) {
		b.WriteString("_a(){ a=$s.go-ape.$$;")
		if hasAnyLoader && hasNonZstd {
			fmt.Fprintf(&b, "case $cz in 2)\"$L\" --go-ape-assimilate \"%s\" \"$a\";;*)_x \"$a\";;esac", source)
		} else if hasAnyLoader {
			fmt.Fprintf(&b, "\"$L\" --go-ape-assimilate \"%s\" \"$a\"", source)
		} else {
			b.WriteString("_x \"$a\"")
		}
		if cfg.preserveAssets {
			off, err := formatFixedDecimalW(cfg.assetOffset, decimalFieldWidth)
			if err != nil {
				return nil, err
			}
			size, err := formatFixedDecimalW(cfg.assetLength, decimalFieldWidth)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&b, "&&_d %s %s>>\"$a\"", off, size)
		}
		b.WriteString("&&mv -f -- \"$a\" \"$s\"&&return;rm -f -- \"$a\";return 1;}\n")
		if cfg.controlFlags {
			b.WriteString("[ \"x$f\" = x--assimilate ]&&{ _a&&exit||exit 1;}\n")
		}
		if cfg.autoAssimilate {
			b.WriteString("[ \"$S\" = \"$s\" ]||{ _a 2>/dev/null&&{ _u;exec \"$s\" \"$@\";};_u;S=$s;}\n")
		}
	}

	if hasAnyLoader {
		b.WriteString("[ \"$lo\" ]&&[ -x \"$L\" ]&&exec \"$L\" --go-ape-run \"$s\" \"$0\" \"$c\" \"$@\"\n")
	}

	// Pure POSIX shell fallback (only emitted when non-Zstd targets exist).
	if hasNonZstd {
		b.WriteString("t=$c/p-$h/${s##*/};[ -x \"$t\" ]||{ mkdir -p -- \"${t%/*}\"&&_x \"$t.$$\"&&mv -f -- \"$t.$$\" \"$t\"||{ rm -f -- \"$t.$$\";exit 126;};}\n")
		b.WriteString("case $s in /*)gp=$s;;*)gp=$PWD/$s;;esac;export GOAPE_SOURCE=\"$s\" GOAPE_PAYLOAD=\"$t\" GOAPE_EXE=\"$$:$gp\"\n")
		b.WriteString("[ \"${BASH_VERSION:-}${ZSH_VERSION:-}${KSH_VERSION:-}\" ]&&exec -a \"$0\" \"$t\" \"$@\";exec \"$t\" \"$@\"\n")
	}
	b.WriteString("exit 127\n")

	return b.Bytes(), nil
}

func stubTargetList(cfg stubConfig) []string {
	var list []string
	if cfg.hasWindowsPE {
		arch := cfg.windowsArch
		if arch == "" {
			arch = "amd64"
		}
		list = append(list, "windows/"+arch)
	}
	for _, e := range cfg.entries {
		if cfg.hasWindowsPE && e.os == "windows" && e.arch == cfg.windowsArch {
			continue
		}
		list = append(list, e.os+"/"+e.arch)
	}
	if cfg.enableBIOS {
		list = append(list, "bios/x86")
	}
	return list
}

func formatDefaultBIOSMessage(cfg stubConfig) string {
	targets := stubTargetList(cfg)
	return fmt.Sprintf("Go Actually Portable (%s)\r\nTargets: %s\r\n", FormatVersion, strings.Join(targets, ", "))
}
