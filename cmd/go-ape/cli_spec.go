// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/JairusSW/go-ape/ape"
	"github.com/JairusSW/go-ape/builder"
)

type cliFlagSpec struct {
	Flag        string `json:"flag"`
	Arg         string `json:"arg"`
	Default     string `json:"default"`
	Description string `json:"description"`
}

type cliCommandSpec struct {
	Name        string        `json:"name"`
	Usage       string        `json:"usage"`
	Description string        `json:"description"`
	Flags       []cliFlagSpec `json:"flags"`
}

type cliEnvSpec struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type cliDocument struct {
	Name          string           `json:"name"`
	Version       string           `json:"version"`
	Format        string           `json:"format"`
	CapeVersion   int              `json:"cape_version"`
	Commands      []cliCommandSpec `json:"commands"`
	RuntimeFlags  []cliFlagSpec    `json:"runtime_flags"`
	RuntimeEnvVar []cliEnvSpec     `json:"runtime_env"`
}

func buildCLIDocument() cliDocument {
	return cliDocument{
		Name:        "go-ape",
		Version:     goapeVersion(),
		Format:      ape.FormatVersion,
		CapeVersion: ape.CapeVersion,
		Commands: []cliCommandSpec{
			{
				Name:        "build",
				Usage:       "go-ape build [flags] [packages]",
				Description: "Compile Go or TinyGo packages for multiple platforms in parallel and pack into one APE (.com) binary. Standard go build flags (-tags, -ldflags, -gcflags, -trimpath, -C, etc.) are forwarded.",
				Flags: []cliFlagSpec{
					{Flag: "-o, --output", Arg: "<file>", Default: "<package>.com", Description: "Output APE file path"},
					{Flag: "--os", Arg: "<list>", Default: "default", Description: "Comma-separated OSes (windows, darwin, linux, freebsd, netbsd, openbsd, bios) or presets (default, unix, all)"},
					{Flag: "--arch", Arg: "<list>", Default: "default", Description: "Comma-separated arches (amd64, arm64, riscv64, 386, arm, ppc64le, ppc64, s390x, loong64) or presets (default, all)"},
					{Flag: "--targets", Arg: "<list>", Default: "default (6 targets)", Description: "Explicit comma-separated os/arch pairs or presets (default, unix, all, max). Mutually exclusive with --os/--arch"},
					{Flag: "--compress", Arg: "<mode>", Default: "cape", Description: "Compression mode: cape, zstd, lzma, gzip, or none"},
					{Flag: "--fast", Arg: "", Default: "false", Description: "Faster dev builds (~3x quicker CAPE compression)"},
					{Flag: "--low-memory", Arg: "", Default: "false", Description: "Minimize peak RAM during compilation & compression (160 MiB limit, 1 target / 2 CAPE workers)"},
					{Flag: "--reproducible", Arg: "", Default: "false", Description: "Enforce byte-for-byte reproducible builds (-trimpath, -buildid=, fixed ZIP timestamps)"},
					{Flag: "--json", Arg: "", Default: "false", Description: "Output build summary (path, size, targets, SHA-256 digests) as formatted JSON"},
					{Flag: "--asset", Arg: "<[zip=]file>", Default: "", Description: "Bundle an extra file into the PKZIP overlay (repeatable; readable via zipfs)"},
					{Flag: "--asset-dir", Arg: "<[zip=]dir>", Default: "", Description: "Recursively bundle all regular files from a directory into the PKZIP overlay (repeatable)"},
					{Flag: "--metadata", Arg: "<k=v>", Default: "", Description: "Attach metadata key=value to .go-ape/manifest.json (repeatable)"},
					{Flag: "--tinygo", Arg: "", Default: "false", Description: "Use TinyGo instead of standard Go"},
					{Flag: "--cgo", Arg: "", Default: "false", Description: "Enable CGO_ENABLED=1 (automatically uses zig cc for Linux/Windows cross-targets)"},
					{Flag: "--fast-windows", Arg: "", Default: "false", Description: "Embed Windows PE uncompressed at offset 0 for 0ms startup (larger file)"},
					{Flag: "--no-wine-escape", Arg: "", Default: "false", Description: "Disable automatic Wine-to-/bin/sh handoff in the Windows PE64 loader (enabled by default when Unix targets are bundled; also overridable via GOAPE_NO_WINE_ESCAPE=1)"},
					{Flag: "--auto-assimilate", Arg: "", Default: "false", Description: "Atomically replace APE with native executable on first writable Unix run"},
					{Flag: "--no-loader", Arg: "", Default: "false", Description: "Do not embed native fast-loaders; use portable POSIX sh extraction into cache"},
					{Flag: "--no-control-flags", Arg: "", Default: "false", Description: "Disable --assimilate and --go-ape-info runtime flags"},
					{Flag: "--keep-symbols", Arg: "", Default: "false", Description: "Do not automatically strip debug symbols (-s -w / -no-debug)"},
					{Flag: "--bios", Arg: "", Default: "false", Description: "Include 16-bit x86 BIOS MBR in sector 0 (0x55AA)"},
					{Flag: "--bios-message", Arg: "<text>", Default: "", Description: "Custom message printed by the built-in BIOS stub (implies --bios)"},
					{Flag: "--bios-code", Arg: "<file>", Default: "", Description: "Custom 16-bit x86 real-mode BIOS boot payload (implies --bios)"},
					{Flag: "-j, --jobs", Arg: "<n>", Default: "auto", Description: "Parallel target builds"},
					{Flag: "-v, --verbose", Arg: "", Default: "false", Description: "Verbose compiler output"},
				},
			},
			{
				Name:        "run",
				Usage:       "go-ape run [build-flags] [package] [-- <args...>]",
				Description: "Build a fast host APE (with --asset/--asset-dir support) into a temporary file and execute it immediately.",
				Flags:       []cliFlagSpec{},
			},
			{
				Name:        "pack",
				Usage:       "go-ape pack -o <file> [flags] (--target os/arch=path | --<os>-<arch> path)...",
				Description: "Pack pre-built native executables from any compiler (Go, CGO, TinyGo, Rust, Zig, C) into a single APE binary.",
				Flags: []cliFlagSpec{
					{Flag: "-o, --output", Arg: "<file>", Default: "(required)", Description: "Output APE file path"},
					{Flag: "-t, --target", Arg: "<os/arch=path>", Default: "", Description: "Add a pre-built binary for os/arch (repeatable). Shorthand --<os>-<arch> <path> also supported"},
					{Flag: "--compress", Arg: "<mode>", Default: "cape", Description: "Compression mode: cape, zstd, lzma, gzip, or none"},
					{Flag: "--fast", Arg: "", Default: "false", Description: "Faster dev builds (~3x quicker CAPE compression)"},
					{Flag: "--low-memory", Arg: "", Default: "false", Description: "Minimize peak RAM during compilation & compression (160 MiB limit, 1 target / 2 CAPE workers)"},
					{Flag: "--asset", Arg: "<[zip=]file>", Default: "", Description: "Bundle extra file into PKZIP overlay (repeatable)"},
					{Flag: "--metadata", Arg: "<k=v>", Default: "", Description: "Attach metadata key=value (repeatable)"},
					{Flag: "--fast-windows", Arg: "", Default: "false", Description: "Embed Windows PE uncompressed at offset 0"},
					{Flag: "--no-wine-escape", Arg: "", Default: "false", Description: "Disable automatic Wine-to-/bin/sh handoff in the Windows PE64 loader"},
					{Flag: "--auto-assimilate", Arg: "", Default: "false", Description: "Replace with native binary on first writable Unix run"},
					{Flag: "--no-loader", Arg: "", Default: "false", Description: "Use portable POSIX shell extraction"},
					{Flag: "--no-control-flags", Arg: "", Default: "false", Description: "Disable --assimilate and --go-ape-info"},
					{Flag: "--bios, --bios-message, --bios-code", Arg: "", Default: "", Description: "Embed 16-bit x86 BIOS MBR"},
				},
			},
			{
				Name:        "inspect",
				Usage:       "go-ape inspect [--tree|--json] <file>",
				Description: "Display format, targets, sizes, filters, and metadata of an APE binary.",
				Flags: []cliFlagSpec{
					{Flag: "--tree", Arg: "", Default: "false", Description: "Show delta dependency tree, compression ratios, and total savings"},
					{Flag: "--json", Arg: "", Default: "false", Description: "Output the embedded .go-ape/manifest.json as formatted JSON"},
				},
			},
			{
				Name:        "diff",
				Usage:       "go-ape diff [--json] <old.com> <new.com>",
				Description: "Compare total size, per-target compressed sizes, and bundled assets between two APE binaries.",
				Flags: []cliFlagSpec{
					{Flag: "--json", Arg: "", Default: "false", Description: "Output diff report as formatted JSON"},
				},
			},
			{
				Name:        "verify",
				Usage:       "go-ape verify [--pubkey <file|hex>] <file>",
				Description: "Verify PE headers, BIOS MBR (if present), PKZIP integrity, offsets, SHA-256 digests, and optional Ed25519 signature.",
				Flags: []cliFlagSpec{
					{Flag: "--pubkey, -k", Arg: "<file|hex>", Default: "", Description: "Verify embedded .go-ape/signature.sig against this Ed25519 public key"},
				},
			},
			{
				Name:        "keygen",
				Usage:       "go-ape keygen [-o <file>]",
				Description: "Generate an Ed25519 keypair (<file> private key + <file>.pub public key) for signing APE binaries.",
				Flags: []cliFlagSpec{
					{Flag: "-o, --output", Arg: "<file>", Default: "go-ape.key", Description: "Output private key path"},
				},
			},
			{
				Name:        "sign",
				Usage:       "go-ape sign --key <priv-file> <file>",
				Description: "Verify and sign an APE binary in-place by appending an Ed25519 .go-ape/signature.sig entry.",
				Flags: []cliFlagSpec{
					{Flag: "--key, -k", Arg: "<priv-file>", Default: "(required)", Description: "Path to Ed25519 private key file"},
				},
			},
			{
				Name:        "sbom",
				Usage:       "go-ape sbom [--format cyclonedx|spdx] [-o <file>] <file>",
				Description: "Generate a CycloneDX 1.5 or SPDX 2.3 JSON SBOM from the embedded Go binary's debug/buildinfo.",
				Flags: []cliFlagSpec{
					{Flag: "--format, -f", Arg: "<cyclonedx|spdx>", Default: "cyclonedx", Description: "SBOM output format"},
					{Flag: "-o, --output", Arg: "<file>", Default: "stdout", Description: "Write SBOM JSON to file"},
				},
			},
			{
				Name:        "doctor",
				Usage:       "go-ape doctor [--json]",
				Description: "Diagnose host Go/TinyGo/Zig toolchains, Wine & Linux binfmt_misc MZ conflicts, Rosetta 2, and cache directory executability.",
				Flags: []cliFlagSpec{
					{Flag: "--json", Arg: "", Default: "false", Description: "Output diagnostic checks as formatted JSON"},
				},
			},
			{
				Name:        "completion",
				Usage:       "go-ape completion <bash|zsh|fish|powershell>",
				Description: "Generate shell tab-completion script for go-ape.",
				Flags:       []cliFlagSpec{},
			},
			{
				Name:        "extract",
				Usage:       "go-ape extract <file> <os/arch> [-o <output>]",
				Description: "Extract a single native executable from an APE file.",
				Flags: []cliFlagSpec{
					{Flag: "-o, --output", Arg: "<file>", Default: "<base>-<os>-<arch>[.exe]", Description: "Output file path"},
				},
			},
			{
				Name:        "bench",
				Usage:       "go-ape bench [-n <runs>] [--warmup <n>] <file> [-- <args...>]",
				Description: "Benchmark warm startup latency of an APE against its extracted native binary on the current host.",
				Flags: []cliFlagSpec{
					{Flag: "-n, --runs", Arg: "<n>", Default: "10", Description: "Number of timed runs"},
					{Flag: "--warmup", Arg: "<n>", Default: "2", Description: "Number of untimed warmup runs"},
				},
			},
			{
				Name:        "install",
				Usage:       "go-ape install [--dir <path>] [--no-path]",
				Description: "Install go-ape into ~/.go-ape/bin (or %USERPROFILE%\\.go-ape\\bin), add it to PATH, and pre-warm the host fast-loader.",
				Flags: []cliFlagSpec{
					{Flag: "--dir, --install-dir", Arg: "<path>", Default: "~/.go-ape/bin", Description: "Target install directory"},
					{Flag: "--no-path", Arg: "", Default: "false", Description: "Skip modifying shell rc / Windows User PATH"},
				},
			},
			{
				Name:        "update",
				Usage:       "go-ape update [--version <vX.Y.Z>] [--dir <path>] [--check]",
				Description: "Update go-ape from GitHub Releases with SHA-256 verification.",
				Flags: []cliFlagSpec{
					{Flag: "--version, -v", Arg: "<tag>", Default: "latest", Description: "Target release tag"},
					{Flag: "--dir, --install-dir", Arg: "<path>", Default: "auto", Description: "Target install directory"},
					{Flag: "--check", Arg: "", Default: "false", Description: "Check for updates without installing"},
				},
			},
			{
				Name:        "uninstall",
				Usage:       "go-ape uninstall [--dir <path>] [--keep-cache]",
				Description: "Remove go-ape, clean its PATH entry, and clear the cached fast-loader.",
				Flags: []cliFlagSpec{
					{Flag: "--dir, --install-dir", Arg: "<path>", Default: "~/.go-ape/bin", Description: "Install directory to remove from"},
					{Flag: "--keep-cache", Arg: "", Default: "false", Description: "Keep ~/.cache/go-ape fast-loader cache"},
				},
			},
			{
				Name:        "install-loader",
				Usage:       "go-ape install-loader [cache-dir]",
				Description: "Pre-install the shared native fast-loader on the current host for zero-fork cold starts.",
				Flags:       []cliFlagSpec{},
			},
			{
				Name:        "install-binfmt",
				Usage:       "go-ape install-binfmt [loader-path]",
				Description: "Register the native loader with Linux binfmt_misc (and persist /etc/binfmt.d/zz-go-ape.conf) to eliminate /bin/sh overhead and Wine MZ hijacking (requires root).",
				Flags:       []cliFlagSpec{},
			},
			{
				Name:        "uninstall-binfmt",
				Usage:       "go-ape uninstall-binfmt",
				Description: "Unregister go-ape from Linux binfmt_misc (requires root).",
				Flags:       []cliFlagSpec{},
			},
			{
				Name:        "version",
				Usage:       "go-ape version",
				Description: "Show go-ape version and container format.",
				Flags:       []cliFlagSpec{},
			},
			{
				Name:        "help",
				Usage:       "go-ape help [<command> | --json | --platforms-json]",
				Description: "Show global or per-command help, or emit machine-readable CLI/platform JSON metadata.",
				Flags: []cliFlagSpec{
					{Flag: "--json", Arg: "", Default: "false", Description: "Output machine-readable CLI command and flag specification as JSON"},
					{Flag: "--platforms-json", Arg: "", Default: "false", Description: "Output machine-readable supported platform matrix as JSON"},
				},
			},
		},
		RuntimeFlags: []cliFlagSpec{
			{Flag: "--assimilate", Description: "Atomically replace the APE file in-place with the host's native executable (unless built with --no-control-flags)"},
			{Flag: "--go-ape-info", Description: "Print embedded .go-ape/manifest.json and exit (unless built with --no-control-flags)"},
		},
		RuntimeEnvVar: []cliEnvSpec{
			{Name: "GOAPE_CACHE_DIR", Description: "Override cache directory for fast-loaders and extracted fallback binaries (default: ~/.cache/go-ape or %LOCALAPPDATA%\\go-ape)"},
			{Name: "GOAPE_NO_ASSIMILATE", Description: "Disable --auto-assimilate on first run when set"},
			{Name: "GOAPE_NO_WINE_ESCAPE", Description: "Keep running the Windows payload under Wine instead of handing off to host /bin/sh when set"},
			{Name: "GOAPE_NO_SIMD", Description: "Force scalar fallback paths in native C loaders"},
		},
	}
}

type platformPresetSpec struct {
	Count       int      `json:"count"`
	BIOS        bool     `json:"bios"`
	Description string   `json:"description"`
	Targets     []string `json:"targets,omitempty"`
}

type platformTargetSpec struct {
	Target            string `json:"target"`
	OS                string `json:"os"`
	Arch              string `json:"arch"`
	Default           bool   `json:"default"`
	NativeLoader      bool   `json:"native_loader"`
	PayloadDiskWrites bool   `json:"payload_disk_writes"`
	Notes             string `json:"notes"`
}

type platformsDocument struct {
	Version            string                        `json:"version"`
	Format             string                        `json:"format"`
	CapeVersion        int                           `json:"cape_version"`
	DefaultCompression string                        `json:"default_compression"`
	CompressionModes   []string                      `json:"compression_modes"`
	DefaultTargets     []string                      `json:"default_targets"`
	Presets            map[string]platformPresetSpec `json:"presets"`
	Targets            []platformTargetSpec          `json:"targets"`
}

func targetStrings(ts []ape.Target) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.String()
	}
	return out
}

func buildPlatformsDocument() platformsDocument {
	defTargets := builder.DefaultTargets()
	defSet := make(map[string]bool, len(defTargets))
	for _, t := range defTargets {
		defSet[t.String()] = true
	}
	selUnix, _ := builder.ResolveTargets("", "", "unix")
	selAll, _ := builder.ResolveTargets("", "", "all")
	allList := append(targetStrings(selAll.Targets), "bios/x86")
	maxTargets := builder.MaxTargets()

	notesMap := map[string]struct {
		loader bool
		disk   bool
		notes  string
	}{
		"windows/amd64": {true, false, "PE64 in-RAM loader at offset 0; --fast-windows embeds raw PE for 0ms start"},
		"windows/arm64": {true, false, "In-RAM PE64 loader when windows/arm64 is sole Windows target; caches to %LOCALAPPDATA%\\go-ape when paired with windows/amd64"},
		"darwin/arm64":  {true, false, "Universal Mach-O in-RAM loader (depth-0 root in default CAPE tree)"},
		"darwin/amd64":  {true, false, "Universal Mach-O in-RAM loader; also runs under Rosetta 2"},
		"linux/amd64":   {true, false, "Freestanding ELF64 in-RAM loader; memfd_create/execveat fallback for dynamic/PIE ELFs; optional binfmt_misc"},
		"linux/arm64":   {true, false, "Freestanding ELF64 in-RAM loader; memfd_create/execveat fallback for dynamic/PIE ELFs; optional binfmt_misc"},
		"freebsd/amd64": {true, false, "Freestanding ELF64 in-RAM loader"},
		"freebsd/arm64": {true, false, "Freestanding ELF64 in-RAM loader"},
	}

	targets := make([]platformTargetSpec, 0, len(maxTargets)+1)
	for _, t := range maxTargets {
		key := t.String()
		info, ok := notesMap[key]
		if !ok {
			info = struct {
				loader bool
				disk   bool
				notes  string
			}{false, true, "POSIX sh + gzip fallback cached in $GOAPE_CACHE_DIR"}
		}
		targets = append(targets, platformTargetSpec{
			Target:            key,
			OS:                t.OS,
			Arch:              t.Arch,
			Default:           defSet[key],
			NativeLoader:      info.loader,
			PayloadDiskWrites: info.disk,
			Notes:             info.notes,
		})
	}
	targets = append(targets, platformTargetSpec{
		Target:            "bios/x86",
		OS:                "bios",
		Arch:              "x86",
		Default:           false,
		NativeLoader:      false,
		PayloadDiskWrites: false,
		Notes:             "16-bit x86 real-mode Master Boot Record in sector 0 (0x55AA); prints custom message or runs custom --bios-code",
	})

	return platformsDocument{
		Version:            goapeVersion(),
		Format:             ape.FormatVersion,
		CapeVersion:        ape.CapeVersion,
		DefaultCompression: string(ape.CompressionCape),
		CompressionModes:   []string{"cape", "zstd", "lzma", "gzip", "none"},
		DefaultTargets:     targetStrings(defTargets),
		Presets: map[string]platformPresetSpec{
			"default": {
				Count:       len(defTargets),
				BIOS:        false,
				Description: "Default targets when --os, --arch, and --targets are omitted",
				Targets:     targetStrings(defTargets),
			},
			"unix": {
				Count:       len(selUnix.Targets),
				BIOS:        false,
				Description: "--targets unix (MZ-free #!/bin/sh polyglot)",
				Targets:     targetStrings(selUnix.Targets),
			},
			"all": {
				Count:       len(allList),
				BIOS:        true,
				Description: "--targets all (6 defaults + linux/riscv64 + freebsd/openbsd/netbsd amd64/arm64 + bios)",
				Targets:     allList,
			},
			"max": {
				Count:       len(maxTargets) + 1,
				BIOS:        true,
				Description: "--targets max (all 27 OS/arch targets + IBM PC BIOS via automatic two-stage overflow stub)",
			},
		},
		Targets: targets,
	}
}

func renderCLIJSON() ([]byte, error) {
	b, err := json.MarshalIndent(buildCLIDocument(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func renderPlatformsJSON() ([]byte, error) {
	b, err := json.MarshalIndent(buildPlatformsDocument(), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func printCommandHelp(w io.Writer, cmdName string) bool {
	doc := buildCLIDocument()
	ui := newUI(w)
	for _, c := range doc.Commands {
		if c.Name == cmdName {
			fmt.Fprintf(w, "%s %s\n\n%s\n", ui.bold("Usage:"), ui.boldCyan(c.Usage), c.Description)
			if len(c.Flags) > 0 {
				fmt.Fprintf(w, "\n%s\n", ui.bold("Flags:"))
				for _, f := range c.Flags {
					lhs := f.Flag
					if f.Arg != "" {
						lhs += " " + f.Arg
					}
					def := ""
					if f.Default != "" && f.Default != "false" {
						def = ui.dim(fmt.Sprintf(" (default: %s)", f.Default))
					}
					fmt.Fprintf(w, "  %s %s%s\n", ui.cyan(fmt.Sprintf("%-34s", lhs)), f.Description, def)
				}
			}
			return true
		}
	}
	return false
}

func suggestCommand(arg string) (string, bool) {
	doc := buildCLIDocument()
	best := ""
	bestDist := 3
	for _, c := range doc.Commands {
		if c.Name == arg {
			return "", false
		}
		d := editDistance(arg, c.Name)
		if d < bestDist {
			bestDist = d
			best = c.Name
		}
	}
	return best, best != "" && bestDist <= 2
}

func runHelp(args []string) error {
	if len(args) == 0 {
		printUsage(os.Stdout)
		return nil
	}
	switch args[0] {
	case "--json":
		b, err := renderCLIJSON()
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	case "--platforms-json":
		b, err := renderPlatformsJSON()
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(b)
		return err
	default:
		if !printCommandHelp(os.Stdout, args[0]) {
			return fmt.Errorf("unknown command %q (run 'go-ape help' for usage)", args[0])
		}
		return nil
	}
}

var knownGoApeBuildFlags = []string{
	"--output", "--os", "--arch", "--targets", "--compress",
	"--fast", "--low-memory", "--reproducible", "--json", "--asset", "--asset-dir", "--metadata",
	"--tinygo", "--cgo", "--fast-windows", "--no-wine-escape", "--auto-assimilate",
	"--no-loader", "--no-control-flags", "--keep-symbols",
	"--bios", "--bios-message", "--bios-code", "--jobs", "--verbose",
}

// suggestBuildFlag detects likely typos of go-ape build flags (e.g. --compres)
// so they produce a clear error instead of being silently forwarded to `go build`.
func suggestBuildFlag(arg string) (string, bool) {
	if !strings.HasPrefix(arg, "--") {
		return "", false
	}
	name := arg
	if eq := strings.IndexByte(name, '='); eq >= 0 {
		name = name[:eq]
	}
	best := ""
	bestDist := 3
	for _, k := range knownGoApeBuildFlags {
		if k == name {
			return "", false
		}
		d := editDistance(name, k)
		if d < bestDist {
			bestDist = d
			best = k
		}
	}
	if best != "" && bestDist <= 2 {
		return best, true
	}
	return "", false
}

func editDistance(a, b string) int {
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	curr := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			m := prev[j] + 1
			if curr[j-1]+1 < m {
				m = curr[j-1] + 1
			}
			if prev[j-1]+cost < m {
				m = prev[j-1] + cost
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}
