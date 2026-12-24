# Tutorial: CI/CD, Reproducible Releases, Diffs & SBOMs

This guide walks through a production GitHub Actions setup for pure-Go `go-ape` binaries with:

- Byte-for-byte **reproducible builds** (`--reproducible`)
- Machine-readable **JSON build reports** (`go-ape build --json`)
- **Size-diff reports** between releases (`go-ape diff`)
- **CycloneDX / SPDX SBOMs** (`go-ape sbom`)
- **Ed25519 signing** (`go-ape sign`) and **GitHub Build Provenance Attestations**

---

## 1. Pure-Go Release Workflow (`.github/workflows/release.yml`)

```yaml
name: Release

on:
  push:
    tags: ["v*"]

permissions:
  contents: write
  id-token: write
  attestations: write

jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.24"

      - name: Install go-ape
        run: go run github.com/JairusSW/go-ape/cmd/go-ape@latest install

      - name: Build, sign, verify, and generate SBOM
        env:
          GOAPE_SIGN_KEY: ${{ secrets.GOAPE_SIGN_KEY }}
        run: |
          mkdir -p dist
          ~/.go-ape/bin/go-ape build \
            --reproducible \
            --json \
            -ldflags="-s -w -X main.version=${GITHUB_REF_NAME}" \
            -o dist/myapp.com ./cmd/myapp > dist/build.json

          if [ -n "${GOAPE_SIGN_KEY}" ]; then
            printf '%s\n' "${GOAPE_SIGN_KEY}" > /tmp/release.key
            chmod 600 /tmp/release.key
            ~/.go-ape/bin/go-ape sign --key /tmp/release.key dist/myapp.com
            rm -f /tmp/release.key
          fi

          ~/.go-ape/bin/go-ape verify dist/myapp.com
          ~/.go-ape/bin/go-ape sbom --format cyclonedx -o dist/myapp.cdx.json dist/myapp.com
          (cd dist && sha256sum myapp.com myapp.cdx.json > SHA256SUMS)

      - name: Attest build provenance
        uses: actions/attest-build-provenance@v2
        with:
          subject-path: dist/myapp.com

      - name: Publish GitHub Release
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          gh release create "${GITHUB_REF_NAME}" dist/myapp.com dist/myapp.cdx.json dist/SHA256SUMS \
            --title "${GITHUB_REF_NAME}" \
            --generate-notes
```

---

## 2. Tracking Size Regressions in Pull Requests (`go-ape diff`)

Compare your branch build against the latest release binary:

```sh
curl -fsSL https://github.com/you/myapp/releases/latest/download/myapp.com -o baseline.com
go-ape build --reproducible -o pr.com ./cmd/myapp
go-ape diff baseline.com pr.com
```

Example output:

```text
baseline.com (5.62 MiB) → pr.com (5.36 MiB)  [-266.0 KiB]

  darwin/amd64     444.8 KiB → 393.9 KiB   -50.9 KiB    (changed)
  darwin/arm64      1.93 MiB → 1.87 MiB    -61.2 KiB    (changed)
  linux/amd64       1.69 MiB → 1.61 MiB    -82.0 KiB    (changed)
  linux/arm64      383.8 KiB → 347.4 KiB   -36.4 KiB    (changed)
  windows/amd64    573.0 KiB → 517.8 KiB   -55.2 KiB    (changed)
  windows/arm64    484.7 KiB → 445.5 KiB   -39.2 KiB    (changed)
```

Pass `--json` (`go-ape diff --json baseline.com pr.com`) to enforce automated size budgets in CI.

---

## 3. Diagnosing CI or Developer Environments (`go-ape doctor`)

Run `go-ape doctor` (or `go-ape doctor --json`) to inspect:
- Go, TinyGo, and Zig (`--cgo`) availability
- Wine and Linux `binfmt_misc` `MZ` conflicts
- macOS Rosetta 2 availability
- `$GOAPE_CACHE_DIR` writability and `noexec` mount status

---

## 4. Reproducible Build Guarantees

When built with `--reproducible`:
- `-trimpath` and `-ldflags=-buildid=` are enforced on every Go target.
- All PKZIP timestamps are pinned to `2026-01-01T00:00:00Z` and entries are written in deterministic sorted order.
- CAPE v4, `gopcln4`, `GRLC`, and `EXDiff` are 100% deterministic regardless of CPU core count (`-j`).
- Identical Go toolchain version + identical source + identical `--asset`/`--asset-dir` inputs produce **byte-for-byte identical `.com` SHA-256 hashes** across Linux, macOS, and Windows build hosts.
