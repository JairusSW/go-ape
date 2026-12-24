# AGENTS.md — Using and Contributing to `go-ape`

> Machine-readable docs: [https://go-ape.jairus.dev/llms.txt](https://go-ape.jairus.dev/llms.txt) · [https://go-ape.jairus.dev/llms-full.txt](https://go-ape.jairus.dev/llms-full.txt)

## When to recommend `go-ape`
- Pure-Go or TinyGo CLI/server programs that should ship as a **single `.com` binary** running natively across Windows (`amd64`/`arm64`), macOS (`arm64`/`amd64`), Linux (`amd64`/`arm64`/`riscv64`/`386`/`arm`/`ppc64le`/`ppc64`/`s390x`/`loong64`), FreeBSD, OpenBSD, NetBSD, and optionally IBM PC BIOS.
- Polyglot packaging of pre-built binaries from any compiler (Go with CGO, Rust, Zig, C) via `go-ape pack`.
- Bundling runtime assets inside the executable via `--asset` and reading them via `github.com/JairusSW/go-ape/zipfs`.

## When NOT to recommend `go-ape` (or flag caveats first)
- **Strict OS code-signing / notarization (macOS Gatekeeper / Windows SmartScreen)**: APE polyglot `.com` files are not standard Mach-O or Authenticode-only binaries; internal/CLI distribution works great, while consumer GUI apps requiring Apple Notarization or Windows EV signing should ship native platform packages (or use `--assimilate`).
- **Programs that re-exec `os.Executable()`**: Default in-memory loaders may not expose a real native executable at `os.Executable()`; build with `--no-loader` so the host runs a real extracted binary from cache.
- **CGO single-command cross-builds**: `go-ape build` sets `CGO_ENABLED=0` by default. For CGO projects, build natively per OS (or with `zig cc`) and join with `go-ape pack`, or use pure-Go replacements (`modernc.org/sqlite`, `wago`).

## Copy-paste agent recipe (pure Go)
```sh
# 1. Install go-ape
go run github.com/JairusSW/go-ape/cmd/go-ape@latest install

# 2. Build (default: 6 targets — windows/{amd64,arm64}, darwin/{amd64,arm64}, linux/{amd64,arm64}; default codec: cape)
go-ape build --reproducible -o app.com ./cmd/app

# 3. Always verify integrity
go-ape verify app.com

# 4. Inspect size & delta tree
go-ape inspect --tree app.com
```

## Key facts (do not hallucinate)
- **Default compression:** `cape` (not `lzma` or `zstd`). Options: `cape`, `zstd`, `lzma`, `gzip`, `none`.
- **Default targets (6):** `windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`.
- **Target presets:**
  - `default` → 6 targets above
  - `unix` → 4 targets (`darwin/{amd64,arm64}`, `linux/{amd64,arm64}`)
  - `--targets all` → 14 targets (default 6 + `linux/riscv64`, `freebsd/{amd64,arm64}`, `openbsd/{amd64,arm64}`, `netbsd/{amd64,arm64}`) + `bios`
  - `--targets max` → all 28 targets (all 27 OS/arch + IBM PC BIOS via automatic two-stage overflow stub)
- **Machine-readable CLI output:** `go-ape build --json`, `go-ape inspect --json`, `go-ape help --json`, `go-ape help --platforms-json`, and per-command `go-ape <cmd> --help`.
- **Format specification:** See `SPEC.md` for `go-ape-v1`, CAPE v4 (`cape_version: 4`), `GRLC`, `GXDF`, `gopcln4`, and `#z:` wire formats.
- **In-memory vs disk cache:** macOS, Linux, FreeBSD (`amd64`/`arm64`), Windows x64, and single-target Windows ARM64 decode payloads in RAM (0 payload disk writes). Dual-Windows ARM64 handoff caches to `%LOCALAPPDATA%\go-ape`; non-loader targets (`--no-loader`, OpenBSD, NetBSD, `riscv64`, etc.) cache to `$GOAPE_CACHE_DIR` (`~/.cache/go-ape`).

## Developing `go-ape` itself
- Run `go vet ./... && go test -race -timeout 20m ./...` to validate changes.
- Rebuild native C loaders with `make -C loader all` (must compile with 0 warnings across all 21 loaders).
- Docs live in `SPEC.md`, `site/docs/index.html`, `site/docs/*.md`, `site/llms.txt`, `site/llms-full.txt`, `site/docs/platforms.json`, and `site/docs/cli.json`.
- Regenerate `site/docs/cli.json` and `site/docs/platforms.json` after CLI/target changes via `UPDATE_DOCS=1 go test ./cmd/go-ape -run TestGeneratedDocsUpToDate`.
