// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/JairusSW/go-ape/ape"
	"github.com/JairusSW/go-ape/builder"
)

// --- go-ape keygen & sign ---

func runKeygen(args []string) error {
	outPath := "go-ape.key"
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-h" || args[i] == "--help":
			printCommandHelp(os.Stdout, "keygen")
			return nil
		case args[i] == "-o" || args[i] == "--output":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires a file path", args[i])
			}
			i++
			outPath = args[i]
		case strings.HasPrefix(args[i], "-o="):
			outPath = strings.TrimPrefix(args[i], "-o=")
		case strings.HasPrefix(args[i], "--output="):
			outPath = strings.TrimPrefix(args[i], "--output=")
		default:
			return fmt.Errorf("unexpected argument %q", args[i])
		}
	}
	pub, priv, err := ape.GenerateSigningKey()
	if err != nil {
		return err
	}
	pubPath := outPath + ".pub"
	if err := os.WriteFile(outPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}
	ui := newUI(os.Stdout)
	fmt.Printf("%s Generated Ed25519 keypair:\n  %s %s %s\n  %s %s\n  %s %s\n",
		ui.green("✓"),
		ui.dim("private:"), ui.bold(outPath), ui.yellow("(keep secret, chmod 600)"),
		ui.dim("public: "), ui.bold(pubPath),
		ui.dim("pubkey: "), ui.cyan(hex.EncodeToString(pub)))
	return nil
}

func runSign(args []string) error {
	var keyPath, filePath string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-h" || args[i] == "--help":
			printCommandHelp(os.Stdout, "sign")
			return nil
		case args[i] == "--key" || args[i] == "-k":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires a private key file", args[i])
			}
			i++
			keyPath = args[i]
		case strings.HasPrefix(args[i], "--key="):
			keyPath = strings.TrimPrefix(args[i], "--key=")
		case strings.HasPrefix(args[i], "-k="):
			keyPath = strings.TrimPrefix(args[i], "-k=")
		case strings.HasPrefix(args[i], "-"):
			return fmt.Errorf("unknown flag %q", args[i])
		default:
			if filePath != "" {
				return fmt.Errorf("unexpected argument %q", args[i])
			}
			filePath = args[i]
		}
	}
	if keyPath == "" || filePath == "" {
		return errors.New("usage: go-ape sign --key <priv-file> <file.com>")
	}
	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return fmt.Errorf("read private key: %w", err)
	}
	priv, err := ape.ParsePrivateKey(string(keyBytes))
	if err != nil {
		return err
	}
	if err := ape.SignFile(filePath, priv); err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	ui := newUI(os.Stdout)
	fmt.Printf("%s Signed %s %s\n", ui.green("✓"), ui.bold(filePath), ui.dim("(ed25519 pubkey "+hex.EncodeToString(pub)[:16]+"...)"))
	return nil
}

func loadPublicKeyArg(spec string) (ed25519.PublicKey, error) {
	if data, err := os.ReadFile(spec); err == nil {
		return ape.ParsePublicKey(string(data))
	}
	return ape.ParsePublicKey(spec)
}

// --- go-ape doctor (with Wine + binfmt_misc + noexec + toolchain checks) ---

type doctorCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // "ok", "warn", "info"
	Details string `json:"details"`
	Hint    string `json:"hint,omitempty"`
}

func runDoctor(args []string) error {
	asJSON := false
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			printCommandHelp(os.Stdout, "doctor")
			return nil
		case "--json":
			asJSON = true
		default:
			return fmt.Errorf("unknown argument %q", arg)
		}
	}

	var checks []doctorCheck
	add := func(name, status, details, hint string) {
		checks = append(checks, doctorCheck{Name: name, Status: status, Details: details, Hint: hint})
	}

	add("host", "ok", fmt.Sprintf("%s/%s (go-ape %s, %s, CAPE v%d)", runtime.GOOS, runtime.GOARCH, goapeVersion(), ape.FormatVersion, ape.CapeVersion), "")

	// 1. Go toolchain
	if p, err := exec.LookPath("go"); err == nil {
		out, _ := exec.Command(p, "version").CombinedOutput()
		add("go", "ok", strings.TrimSpace(string(out)), "")
	} else {
		add("go", "warn", "not found on PATH", "Install Go 1.22+ from https://go.dev/dl/")
	}

	// 2. TinyGo (optional)
	if p, err := exec.LookPath("tinygo"); err == nil {
		out, _ := exec.Command(p, "version").CombinedOutput()
		add("tinygo", "ok", strings.TrimSpace(string(out)), "")
	} else {
		add("tinygo", "info", "not installed (optional; only needed for --tinygo)", "")
	}

	// 3. Zig (optional, enables --cgo cross-compilation)
	if p, err := exec.LookPath("zig"); err == nil {
		out, _ := exec.Command(p, "version").CombinedOutput()
		add("zig", "ok", fmt.Sprintf("zig %s (auto-CGO cross-build via --cgo ready)", strings.TrimSpace(string(out))), "")
	} else {
		add("zig", "info", "not installed (optional; enables `go-ape build --cgo` cross-compilation)", "")
	}

	// 4. Wine & Linux binfmt_misc MZ conflict check!
	winePath := ""
	for _, bin := range []string{"wine", "wine64"} {
		if p, err := exec.LookPath(bin); err == nil {
			winePath = p
			break
		}
	}
	if runtime.GOOS == "linux" {
		if handler, conflict := ape.DetectLinuxBinfmtMZConflict(); conflict {
			add("wine/binfmt_misc", "warn",
				fmt.Sprintf("Linux binfmt_misc handler %q intercepts MZ headers (Wine/WSL). Direct ./app.com will enter Wine first; go-ape's default Wine-escape hands back to /bin/sh automatically, but native execution has extra latency or fails if built with --no-wine-escape.", handler),
				"Run `sudo go-ape install-binfmt` once to register go-ape's native loader with higher priority (persisted to /etc/binfmt.d/zz-go-ape.conf), or run with `sh ./app.com`.")
		} else if winePath != "" {
			add("wine/binfmt_misc", "warn",
				fmt.Sprintf("Wine found at %s (no active MZ binfmt_misc hijack detected right now, but installing wine-binfmt can intercept ./app.com).", winePath),
				"If ./app.com ever launches Wine unexpectedly, run `sudo go-ape install-binfmt` or `sh ./app.com`.")
		} else {
			add("wine/binfmt_misc", "ok", "no Wine or MZ binfmt_misc conflict detected", "")
		}
	} else if winePath != "" {
		add("wine", "info",
			fmt.Sprintf("Wine found at %s (no conflict on %s; note that running `wine app.com` triggers go-ape's Wine-escape unless GOAPE_NO_WINE_ESCAPE=1 is set).", winePath, runtime.GOOS),
			"Set GOAPE_NO_WINE_ESCAPE=1 when intentionally testing Windows binaries under Wine.")
	} else {
		add("wine", "ok", "Wine not installed", "")
	}

	// 5. macOS Rosetta 2 check
	if runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		if err := exec.Command("arch", "-x86_64", "true").Run(); err == nil {
			add("rosetta2", "ok", "Rosetta 2 available (darwin/amd64 binaries executable)", "")
		} else {
			add("rosetta2", "info", "Rosetta 2 not installed (optional; only needed to test darwin/amd64 on Apple Silicon)", "")
		}
	}

	// 6. Cache directory executability (noexec check)
	cacheDir := os.Getenv("GOAPE_CACHE_DIR")
	if cacheDir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			if runtime.GOOS == "windows" {
				cacheDir = filepath.Join(os.Getenv("LOCALAPPDATA"), "go-ape")
			} else {
				cacheDir = filepath.Join(home, ".cache", "go-ape")
			}
		}
	}
	if cacheDir != "" {
		if runtime.GOOS != "windows" {
			if err := os.MkdirAll(cacheDir, 0o755); err == nil {
				probe := filepath.Join(cacheDir, ".goape-doctor-probe.sh")
				if err := os.WriteFile(probe, []byte("#!/bin/sh\nexit 0\n"), 0o755); err == nil {
					runErr := exec.Command(probe).Run()
					_ = os.Remove(probe)
					if runErr != nil {
						add("cache_dir", "warn", fmt.Sprintf("%s is not executable (possible noexec mount): %v", cacheDir, runErr), "Set GOAPE_CACHE_DIR to an executable directory (e.g. ~/.local/share/go-ape).")
					} else {
						add("cache_dir", "ok", fmt.Sprintf("%s is writable and executable", cacheDir), "")
					}
				}
			} else {
				add("cache_dir", "warn", fmt.Sprintf("cannot create %s: %v", cacheDir, err), "Set GOAPE_CACHE_DIR to a writable directory.")
			}
		} else {
			add("cache_dir", "ok", cacheDir, "")
		}
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(checks)
	}
	ui := newUI(os.Stdout)
	for _, c := range checks {
		tag := ui.green("✓")
		if c.Status == "warn" {
			tag = ui.yellow("!")
		} else if c.Status == "info" {
			tag = ui.cyan("·")
		}
		fmt.Printf("  %s %-18s %s\n", tag, ui.bold(c.Name), c.Details)
		if c.Hint != "" {
			fmt.Printf("    %-18s %s\n", "", ui.dim("→ "+c.Hint))
		}
	}
	return nil
}

// --- go-ape run (build host APE to temp file and execute immediately) ---

func runRun(args []string) error {
	var buildArgs, progArgs []string
	for i := 0; i < len(args); i++ {
		if args[i] == "-h" || args[i] == "--help" {
			printCommandHelp(os.Stdout, "run")
			return nil
		}
		if args[i] == "--" {
			progArgs = args[i+1:]
			break
		}
		buildArgs = append(buildArgs, args[i])
	}
	tmpDir, err := os.MkdirTemp("", "go-ape-run-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	outPath := filepath.Join(tmpDir, "run.com")
	hostTarget := runtime.GOOS + "/" + runtime.GOARCH
	fullBuildArgs := append([]string{"-o", outPath, "--targets", hostTarget, "--fast"}, buildArgs...)
	if err := runBuild(fullBuildArgs); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := exec.CommandContext(ctx, outPath, progArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.ExitCode())
		}
		return err
	}
	return nil
}

// --- go-ape diff <old.com> <new.com> ---

type diffEntry struct {
	Target     string `json:"target"`
	OldStored  int64  `json:"old_stored"`
	NewStored  int64  `json:"new_stored"`
	DeltaBytes int64  `json:"delta_bytes"`
	OldRaw     int64  `json:"old_raw"`
	NewRaw     int64  `json:"new_raw"`
	Status     string `json:"status"` // "changed", "same", "added", "removed"
}

type diffReport struct {
	OldFile       string      `json:"old_file"`
	NewFile       string      `json:"new_file"`
	OldSize       int64       `json:"old_size"`
	NewSize       int64       `json:"new_size"`
	DeltaBytes    int64       `json:"delta_bytes"`
	Targets       []diffEntry `json:"targets"`
	AddedAssets   []string    `json:"added_assets,omitempty"`
	RemovedAssets []string    `json:"removed_assets,omitempty"`
}

func listExtraAssets(path string) (map[string]int64, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	out := map[string]int64{}
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, ".go-ape/") {
			continue
		}
		out[f.Name] = int64(f.UncompressedSize64)
	}
	return out, nil
}

func runDiff(args []string) error {
	asJSON := false
	var files []string
	for _, arg := range args {
		switch arg {
		case "-h", "--help":
			printCommandHelp(os.Stdout, "diff")
			return nil
		case "--json":
			asJSON = true
		default:
			if strings.HasPrefix(arg, "-") {
				return fmt.Errorf("unknown flag %q", arg)
			}
			files = append(files, arg)
		}
	}
	if len(files) != 2 {
		return errors.New("usage: go-ape diff [--json] <old.com> <new.com>")
	}
	oldStat, err := os.Stat(files[0])
	if err != nil {
		return err
	}
	newStat, err := os.Stat(files[1])
	if err != nil {
		return err
	}
	oldM, err := ape.Inspect(files[0])
	if err != nil {
		return fmt.Errorf("inspect %s: %w", files[0], err)
	}
	newM, err := ape.Inspect(files[1])
	if err != nil {
		return fmt.Errorf("inspect %s: %w", files[1], err)
	}

	oldMap := map[string]ape.ManifestEntry{}
	newMap := map[string]ape.ManifestEntry{}
	keySet := map[string]bool{}
	for _, e := range oldM.Entries {
		k := e.OS + "/" + e.Arch
		oldMap[k] = e
		keySet[k] = true
	}
	for _, e := range newM.Entries {
		k := e.OS + "/" + e.Arch
		newMap[k] = e
		keySet[k] = true
	}
	var keys []string
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	rep := diffReport{
		OldFile:    files[0],
		NewFile:    files[1],
		OldSize:    oldStat.Size(),
		NewSize:    newStat.Size(),
		DeltaBytes: newStat.Size() - oldStat.Size(),
	}
	for _, k := range keys {
		oe, okO := oldMap[k]
		ne, okN := newMap[k]
		de := diffEntry{Target: k}
		switch {
		case okO && !okN:
			de.OldStored, de.OldRaw, de.DeltaBytes, de.Status = oe.CompressedSize, oe.UncompressedSize, -oe.CompressedSize, "removed"
		case !okO && okN:
			de.NewStored, de.NewRaw, de.DeltaBytes, de.Status = ne.CompressedSize, ne.UncompressedSize, ne.CompressedSize, "added"
		default:
			de.OldStored, de.NewStored = oe.CompressedSize, ne.CompressedSize
			de.OldRaw, de.NewRaw = oe.UncompressedSize, ne.UncompressedSize
			de.DeltaBytes = ne.CompressedSize - oe.CompressedSize
			if de.DeltaBytes == 0 && oe.SHA256 == ne.SHA256 {
				de.Status = "same"
			} else {
				de.Status = "changed"
			}
		}
		rep.Targets = append(rep.Targets, de)
	}

	oldAssets, _ := listExtraAssets(files[0])
	newAssets, _ := listExtraAssets(files[1])
	for a := range newAssets {
		if _, ok := oldAssets[a]; !ok {
			rep.AddedAssets = append(rep.AddedAssets, a)
		}
	}
	for a := range oldAssets {
		if _, ok := newAssets[a]; !ok {
			rep.RemovedAssets = append(rep.RemovedAssets, a)
		}
	}
	sort.Strings(rep.AddedAssets)
	sort.Strings(rep.RemovedAssets)

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	ui := newUI(os.Stdout)
	colorDelta := func(n int64) string {
		s := fmtSignedBytes(n)
		if n < 0 {
			return ui.green(s)
		}
		if n > 0 {
			return ui.yellow(s)
		}
		return ui.dim(s)
	}
	fmt.Printf("%s (%s) → %s (%s)  [%s]\n\n",
		ui.bold(files[0]), humanBytes(rep.OldSize), ui.bold(files[1]), humanBytes(rep.NewSize), colorDelta(rep.DeltaBytes))
	for _, t := range rep.Targets {
		fmt.Printf("  %-16s %10s → %-10s  %-12s %s\n",
			ui.bold(t.Target), humanBytes(t.OldStored), humanBytes(t.NewStored), colorDelta(t.DeltaBytes), ui.dim("("+t.Status+")"))
	}
	if len(rep.AddedAssets) > 0 {
		fmt.Printf("\n%s %s\n", ui.green("Added assets:  "), strings.Join(rep.AddedAssets, ", "))
	}
	if len(rep.RemovedAssets) > 0 {
		fmt.Printf("%s %s\n", ui.yellow("Removed assets:"), strings.Join(rep.RemovedAssets, ", "))
	}
	return nil
}

func fmtSignedBytes(n int64) string {
	if n == 0 {
		return "0 B"
	}
	sign := "+"
	abs := n
	if n < 0 {
		sign = "-"
		abs = -n
	}
	return sign + humanBytes(abs)
}

// --- go-ape sbom [--format cyclonedx|spdx] [-o file] <app.com> ---

func runSBOM(args []string) error {
	format := "cyclonedx"
	var outPath, filePath string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "-h" || args[i] == "--help":
			printCommandHelp(os.Stdout, "sbom")
			return nil
		case args[i] == "--format" || args[i] == "-f":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires cyclonedx or spdx", args[i])
			}
			i++
			format = strings.ToLower(args[i])
		case strings.HasPrefix(args[i], "--format="):
			format = strings.ToLower(strings.TrimPrefix(args[i], "--format="))
		case args[i] == "-o" || args[i] == "--output":
			if i+1 >= len(args) {
				return fmt.Errorf("%s requires a file path", args[i])
			}
			i++
			outPath = args[i]
		case strings.HasPrefix(args[i], "-o="):
			outPath = strings.TrimPrefix(args[i], "-o=")
		case strings.HasPrefix(args[i], "--output="):
			outPath = strings.TrimPrefix(args[i], "--output=")
		case strings.HasPrefix(args[i], "-"):
			return fmt.Errorf("unknown flag %q", args[i])
		default:
			filePath = args[i]
		}
	}
	if filePath == "" {
		return errors.New("usage: go-ape sbom [--format cyclonedx|spdx] [-o file] <file.com>")
	}
	m, err := ape.Inspect(filePath)
	if err != nil {
		return err
	}
	var bi *buildinfo.BuildInfo
	for _, e := range m.Entries {
		if e.Role == "bios" {
			continue
		}
		raw, err := ape.Extract(filePath, ape.Target{OS: e.OS, Arch: e.Arch})
		if err != nil {
			continue
		}
		if info, err := buildinfo.Read(bytes.NewReader(raw)); err == nil {
			bi = info
			break
		}
	}
	if bi == nil {
		return errors.New("sbom: no Go buildinfo found in any embedded binary")
	}

	var doc any
	switch format {
	case "cyclonedx", "cdx":
		type cdxComp struct {
			Type    string `json:"type"`
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl,omitempty"`
		}
		comps := make([]cdxComp, 0, len(bi.Deps))
		for _, d := range bi.Deps {
			ver := d.Version
			if d.Replace != nil {
				ver = d.Replace.Version
			}
			comps = append(comps, cdxComp{
				Type:    "library",
				Name:    d.Path,
				Version: ver,
				PURL:    fmt.Sprintf("pkg:golang/%s@%s", d.Path, ver),
			})
		}
		doc = map[string]any{
			"bomFormat":   "CycloneDX",
			"specVersion": "1.5",
			"version":     1,
			"metadata": map[string]any{
				"timestamp": time.Now().UTC().Format(time.RFC3339),
				"tools":     []map[string]string{{"vendor": "go-ape", "name": "go-ape", "version": goapeVersion()}},
				"component": map[string]any{
					"type":    "application",
					"name":    bi.Main.Path,
					"version": bi.Main.Version,
				},
			},
			"components": comps,
		}
	case "spdx":
		pkgs := make([]map[string]any, 0, len(bi.Deps)+1)
		pkgs = append(pkgs, map[string]any{
			"SPDXID":      "SPDXRef-Root",
			"name":        bi.Main.Path,
			"versionInfo": bi.Main.Version,
		})
		for i, d := range bi.Deps {
			ver := d.Version
			if d.Replace != nil {
				ver = d.Replace.Version
			}
			pkgs = append(pkgs, map[string]any{
				"SPDXID":      fmt.Sprintf("SPDXRef-Dep-%d", i+1),
				"name":        d.Path,
				"versionInfo": ver,
			})
		}
		doc = map[string]any{
			"spdxVersion": "SPDX-2.3",
			"dataLicense": "CC0-1.0",
			"SPDXID":      "SPDXRef-DOCUMENT",
			"name":        filepath.Base(filePath),
			"creationInfo": map[string]any{
				"created":  time.Now().UTC().Format(time.RFC3339),
				"creators": []string{"Tool: go-ape-" + goapeVersion()},
			},
			"packages": pkgs,
		}
	default:
		return fmt.Errorf("unsupported sbom format %q (want: cyclonedx or spdx)", format)
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if outPath != "" {
		return os.WriteFile(outPath, b, 0o644)
	}
	_, err = os.Stdout.Write(b)
	return err
}

// --- go-ape completion <bash|zsh|fish|powershell> ---

func runCompletion(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		printCommandHelp(os.Stdout, "completion")
		return nil
	}
	doc := buildCLIDocument()
	var cmds []string
	for _, c := range doc.Commands {
		cmds = append(cmds, c.Name)
	}
	cmdList := strings.Join(cmds, " ")
	switch strings.ToLower(args[0]) {
	case "bash":
		fmt.Printf(`_go_ape_completions() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=( $(compgen -W "%s" -- "$cur") )
    return 0
  fi
}
complete -F _go_ape_completions go-ape
`, cmdList)
	case "zsh":
		fmt.Printf("#compdef go-ape\n_go-ape() {\n  local -a commands\n  commands=(\n")
		for _, c := range doc.Commands {
			fmt.Printf("    '%s:%s'\n", c.Name, strings.ReplaceAll(c.Description, "'", ""))
		}
		fmt.Printf("  )\n  _describe 'command' commands\n}\ncompdef _go-ape go-ape\n")
	case "fish":
		for _, c := range doc.Commands {
			fmt.Printf("complete -c go-ape -n '__fish_use_subcommand' -a '%s' -d '%s'\n", c.Name, strings.ReplaceAll(c.Description, "'", ""))
		}
	case "powershell", "pwsh":
		quoted := make([]string, len(cmds))
		for i, c := range cmds {
			quoted[i] = "'" + c + "'"
		}
		fmt.Printf(`Register-ArgumentCompleter -Native -CommandName go-ape -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  @(%s) | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
`, strings.Join(quoted, ", "))
	default:
		return fmt.Errorf("unsupported shell %q (want: bash, zsh, fish, or powershell)", args[0])
	}
	return nil
}

// loadAssetDirArg parses "[zip-prefix=]local-dir" and loads all regular files recursively.
func loadAssetDirArg(spec string) ([]ape.Asset, error) {
	var zipPrefix, dirPath string
	if eq := strings.IndexByte(spec, '='); eq >= 0 {
		zipPrefix = strings.Trim(strings.ReplaceAll(spec[:eq], "\\", "/"), "/")
		dirPath = spec[eq+1:]
	} else {
		dirPath = spec
		zipPrefix = filepath.Base(filepath.Clean(dirPath))
	}
	cleanDir := filepath.Clean(dirPath)
	info, err := os.Stat(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("--asset-dir %q: %w", spec, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("--asset-dir %q is not a directory", dirPath)
	}
	var out []ape.Asset
	err = filepath.WalkDir(cleanDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(cleanDir, path)
		if err != nil {
			return err
		}
		zipPath := filepath.ToSlash(rel)
		if zipPrefix != "" {
			zipPath = zipPrefix + "/" + zipPath
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out = append(out, ape.Asset{Path: zipPath, Data: data})
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Ensure deterministic order
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	_ = builder.DefaultTargets
	return out, nil
}
