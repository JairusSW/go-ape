# Compatibility, Security Model & Troubleshooting

## Compatibility & Limitations

- **Pure Go vs. CGO:** `go-ape build` sets `CGO_ENABLED=0` by default. Pure Go and TinyGo cross-compile from one machine; CGO programs should be built natively per OS (or via `zig cc`) and joined with `go-ape pack`.
- **`os.Executable()` behavior:** Programs built with `go-ape build` resolve `os.Executable()` to the actual `.com` path across Windows, macOS, Linux, and BSD (even under default in-memory loaders and `--no-loader`), so locating sibling config/data files via `filepath.Dir(os.Executable())` works out of the box. Two caveats: (1) pre-built binaries joined with `go-ape pack` on Linux/FreeBSD still see `/proc/self/exe` (the cached loader) unless you resolve `os.Args[0]`; (2) if your program **re-execs** `os.Executable()` directly via `exec.Command` on Linux without `binfmt_misc`, the kernel rejects the `MZ` header — use `--targets unix`, `sudo go-ape install-binfmt`, `--no-loader`, or `--auto-assimilate`.
- **macOS Gatekeeper & Code Signing:** Polyglot `.com` files are not standard signed Mach-O bundles. For CLI / internal / developer distribution, run via terminal (`./app.com`) or clear quarantine (`xattr -d com.apple.quarantine app.com`). For consumer GUI apps requiring Apple Notarization, ship a signed native `.app`/`.pkg` (or extract with `go-ape extract`).
- **Windows SmartScreen & Antivirus:** Self-extracting PE64 loaders can trigger SmartScreen warnings on unsigned downloads (just like any unsigned `.exe`). Using `--fast-windows` embeds the raw Go PE at offset 0 if you want standard Windows PE structure with zero decompression stub.
- **Containers & `FROM scratch`:** On Linux, the APE header uses `/bin/sh` to launch the native loader unless `binfmt_misc` is registered. Images like `alpine`, `debian`, and `ubuntu` work out of the box (verified on BusyBox `sh` with no glibc/bash/Go). For `FROM scratch` (no `/bin/sh`), either `go-ape extract app.com linux/amd64` in a multi-stage Dockerfile or register `go-ape install-binfmt` on the host.
- **`noexec` mounts & read-only filesystems:** On Unix, the tiny shared loader (`~25 KiB`) is bootstrapped once into `$GOAPE_CACHE_DIR` (`$XDG_CACHE_HOME/go-ape` or `~/.cache/go-ape`, falling back to `$TMPDIR/.go-ape-$UID`). If `/tmp` or `~/.cache` is mounted `noexec`, point `GOAPE_CACHE_DIR` to an executable directory (or pre-install with `go-ape install-loader <dir>`).

## Security Model

- **What runs before your code:** On Unix, the POSIX shell stub locates/bootstraps the shared native loader (`~/.cache/go-ape/.go-ape-ldr-4c`), which decodes your target payload in RAM and transfers execution. On Windows, the freestanding PE64 loader at offset 0 decodes and maps the PE in RAM (or caches `#z:wa` to `%LOCALAPPDATA%\go-ape` on dual-Windows ARM64).
- **Integrity vs. Authenticity:** `go-ape verify` checks PE headers, PKZIP structure, payload byte ranges, and SHA-256 digests against `.go-ape/manifest.json`. This detects corruption/truncation — it is **not** a cryptographic publisher signature. Sign release checksums (e.g. GPG / Sigstore Cosign) when distributing untrusted downloads.
- **Cache permissions:** Cache directories are created with `umask 077` (`0700`) and binaries are written atomically via temp file + `rename` (`0755`).
- **Assimilation (`--assimilate` / `--auto-assimilate`):** Atomically replaces the `.com` file in-place with the host's native executable (only when the file is writable and `GOAPE_NO_ASSIMILATE` is unset). Keep an untouched copy if you still need portability.

## Troubleshooting

| Symptom / Error | Likely Cause | Fix |
| --- | --- | --- |
| `./app.com` launches under **Wine** (or Windows via WSLInterop) on Linux | Linux `binfmt_misc` has an active `MZ` handler (e.g. `wine` / `DOSWin` / `WSLInterop`) that intercepts polyglot `.com` files before `/bin/sh` | By default (unless `--fast-windows` or `--no-wine-escape` is set), the Windows loader detects Wine and hands off to host `/bin/sh` automatically. For zero Wine startup overhead (or WSLInterop / `--fast-windows`), run with `sh ./app.com` or register native execution once with `sudo go-ape install-binfmt` (persists across reboots via `/etc/binfmt.d/zz-go-ape.conf`) |
| `Permission denied` when running `./app.com` | Missing execute bit, or `$GOAPE_CACHE_DIR` / `/tmp` mounted `noexec` | Run `chmod +x app.com`, or set `GOAPE_CACHE_DIR` to an executable directory |
| `unsupported <OS> <arch>` (exit 126) | Host target was not included in the build | Check `go-ape inspect app.com` and rebuild with `--targets` / `--os` / `--arch` |
| `no cache` (exit 126) | Neither `$HOME/.cache` nor `/tmp` is writable | Set `GOAPE_CACHE_DIR=/writable/exec/dir` |
| macOS Gatekeeper / quarantine block | Downloaded from browser with `com.apple.quarantine` xattr | Run `xattr -d com.apple.quarantine app.com` |
| `os.Executable()` points to `~/.cache/go-ape` (with `go-ape pack`) or self-re-exec fails with `ENOEXEC` | Pre-built Linux/FreeBSD binaries read `/proc/self/exe` (loader path), or `execve` rejects `MZ` header | Use `go-ape build` (auto-resolves `os.Executable()`), or resolve `os.Args[0]`; for self-re-exec on Linux, use `sudo go-ape install-binfmt`, `--targets unix`, `--no-loader`, or `--auto-assimilate` |
| `--assimilate` or `--go-ape-info` conflicts with app flags | Runtime control flags intercepted by stub | Run with `GOAPE_PASSTHROUGH=1` or build with `--no-control-flags` |
| `CGO_ENABLED=1` build fails on Windows in GitHub Actions | `CGO_ENABLED=1 go build` is bash syntax, not PowerShell | Use `env: { CGO_ENABLED: "1" }` on the step |
| `go-ape: unknown subcommand` or missing flag | Older `go-ape` installed on `PATH` | Run `go-ape update` or `go run github.com/JairusSW/go-ape/cmd/go-ape@latest install` |
