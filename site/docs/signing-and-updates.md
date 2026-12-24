# Tutorial: Signing & Single-URL Self-Updating CLIs

Because one `go-ape` `.com` binary runs natively across Windows, macOS, and Linux (x64 & ARM64), shipping **signed, self-updating CLIs** is dramatically simpler than traditional multi-archive Go releases:

- **One binary URL** instead of a 6-file OS/arch release matrix
- **Built-in Ed25519 authenticity** embedded in `.go-ape/signature.sig` (without shifting PE, stub, or payload offsets)
- **Zero-dependency `selfupdate` package** that verifies SHA-256 + APE integrity + Ed25519 signature before atomically replacing the running executable

---

## Step 1: Generate an Ed25519 Signing Keypair

```sh
go-ape keygen -o release.key
```

This writes:
- `release.key` — 64-byte hex-encoded private key (`chmod 600`; store in GitHub Actions Secrets / password manager, **never commit**)
- `release.key.pub` — 32-byte hex-encoded public key (safe to embed in your Go source code!)

---

## Step 2: Add `selfupdate` to Your CLI

Embed the hex public key from `release.key.pub` in your app and call `selfupdate.Update`:

```go
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/JairusSW/go-ape/ape"
	"github.com/JairusSW/go-ape/selfupdate"
)

const (
	releaseURL = "https://github.com/you/myapp/releases/latest/download/myapp.com"
	pubKeyHex  = "<paste contents of release.key.pub>"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "upgrade" {
		pub, err := ape.ParsePublicKey(pubKeyHex)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		res, err := selfupdate.Update(context.Background(), selfupdate.Options{
			URL:       releaseURL,
			PublicKey: pub,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "upgrade failed:", err)
			os.Exit(1)
		}
		fmt.Printf("Updated %s (%d bytes, sha256 %s)\n", res.Path, res.Size, res.SHA256[:16])
		return
	}
	fmt.Println("hello from myapp!")
}
```

> **Note on `os.Executable()`:** If your CLI uses `selfupdate.Update` with the default `CurrentPath: ""`, build with `--no-loader` (or pass the explicit binary path) so `os.Executable()` points to the on-disk `.com` file on every OS.

---

## Step 3: Build, Sign, and Verify

```sh
# 1. Build reproducible 6-target binary
go-ape build --reproducible -o myapp.com .

# 2. Sign in-place (appends .go-ape/signature.sig to PKZIP overlay)
go-ape sign --key release.key myapp.com

# 3. Verify integrity AND Ed25519 authenticity
go-ape verify --pubkey release.key.pub myapp.com
```

Expected output:

```text
✓ myapp.com (go-ape-v1, 6 verified targets, ed25519 signature valid)
```

---

## How Signing Works Under the Hood

1. `go-ape sign` first runs full `go-ape verify` to ensure every payload, Windows PE section, and embedded native loader matches its integrity check.
2. It computes a whole-file SHA-256 digest over **every byte prior to `.go-ape/signature.sig`** (DOS MZ, BIOS MBR, POSIX shell stub, `#z:` table, Windows PE image with PE checksum zeroed, native loaders, payloads, user assets, and `.go-ape/manifest.json`) plus every non-signature PKZIP Central Directory record, then signs that digest with Ed25519.
3. It appends `.go-ape/signature.sig` right at the PKZIP Central Directory boundary and rewrites only the Central Directory + EOCD (and updates the PE checksum if present) — **zero bytes of the Windows PE, POSIX stub, or compressed payloads move**.
4. `go-ape verify --pubkey` (and `selfupdate.Update`) verifies **both** the whole-file Ed25519 signature **and** full `go-ape verify` integrity. Any single-bit tamper in the shell stub, PE, loaders, payloads, or manifest immediately fails verification.
