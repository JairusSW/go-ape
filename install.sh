#!/bin/sh
# go-ape installer bootstrap (inspired by wago).
#
#   curl -fsSL https://go-ape.jairus.dev/install.sh | sh
#   curl -fsSL https://go-ape.jairus.dev/install.sh | GOAPE_VERSION=v0.5.0 sh
#
# Environment variables:
#   GOAPE_VERSION       Version tag to install (default: latest; e.g. v0.5.0)
#   GOAPE_INSTALL_DIR   Install directory (default: $HOME/.go-ape/bin)
#   GOAPE_NO_PATH       Set to 1 to skip editing shell rc files
#   GOAPE_NO_LOADER     Set to 1 to skip pre-warming the native fast-loader
#   GOAPE_REPO          GitHub repo (default: JairusSW/go-ape)
set -eu

repo="${GOAPE_REPO:-JairusSW/go-ape}"
api_base="${GOAPE_API_URL:-https://api.github.com/repos/$repo/releases}"
dl_base="${GOAPE_DOWNLOAD_BASE:-https://github.com/$repo/releases}"
version="${GOAPE_VERSION:-latest}"
install_dir="${GOAPE_INSTALL_DIR:-$HOME/.go-ape/bin}"
no_path="${GOAPE_NO_PATH:-0}"
tmp=""

# Parse optional flags when invoked as: sh -s -- --version v0.2.0 --dir /path
while [ "$#" -gt 0 ]; do
	case "$1" in
		--version|-v)
			[ "$#" -ge 2 ] || { printf 'go-ape: %s requires an argument\n' "$1" >&2; exit 1; }
			version=$2; shift 2 ;;
		--version=*)
			version=${1#--version=}; shift ;;
		--dir|--install-dir)
			[ "$#" -ge 2 ] || { printf 'go-ape: %s requires an argument\n' "$1" >&2; exit 1; }
			install_dir=$2; shift 2 ;;
		--dir=*)
			install_dir=${1#--dir=}; shift ;;
		--no-path)
			no_path=1; shift ;;
		-h|--help)
			printf 'Usage: curl -fsSL https://go-ape.jairus.dev/install.sh | sh [-s -- [--version vX.Y.Z] [--dir PATH] [--no-path]]\n'
			exit 0 ;;
		*)
			printf 'go-ape: unknown option: %s\n' "$1" >&2; exit 1 ;;
	esac
done

say() { printf 'go-ape: %s\n' "$*"; }
die() { printf 'go-ape: %s\n' "$*" >&2; exit 1; }

cleanup() { [ -z "$tmp" ] || rm -rf "$tmp"; }
trap cleanup EXIT HUP INT TERM

download() {
	url=$1
	target=$2
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 2 --connect-timeout 10 "$url" -o "$target" 2>/dev/null
	elif command -v wget >/dev/null 2>&1; then
		wget -q "$url" -O "$target"
	else
		die "curl or wget is required"
	fi
}

detect_os() {
	case "$(uname -s)" in
		Darwin) printf 'darwin' ;;
		Linux)  printf 'linux' ;;
		FreeBSD) printf 'freebsd' ;;
		*) printf 'unknown' ;;
	esac
}

detect_arch() {
	case "$(uname -m)" in
		x86_64|amd64) printf 'amd64' ;;
		arm64|aarch64) printf 'arm64' ;;
		*) printf 'unknown' ;;
	esac
}

resolve_tag() {
	case "$version" in
		latest)
			download "$api_base/latest" "$tmp/release.json" || return 1
			tag=$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp/release.json" | head -1)
			[ -n "$tag" ] || return 1
			printf '%s' "$tag"
			;;
		v*)
			printf '%s' "$version"
			;;
		*)
			printf 'v%s' "$version"
			;;
	esac
}

verify_checksum() {
	file=$1
	name=$2
	sums=$3
	expected=$(awk -v f="$name" '$2 == f || $2 == ("*" f) { print tolower($1); exit }' "$sums")
	[ -n "$expected" ] || return 1
	if command -v sha256sum >/dev/null 2>&1; then
		actual=$(sha256sum "$file" | awk '{ print tolower($1) }')
	elif command -v shasum >/dev/null 2>&1; then
		actual=$(shasum -a 256 "$file" | awk '{ print tolower($1) }')
	elif command -v openssl >/dev/null 2>&1; then
		actual=$(openssl dgst -sha256 "$file" | awk '{ print tolower($NF) }')
	else
		return 0
	fi
	[ "$actual" = "$expected" ]
}

update_path() {
	[ "$no_path" = "1" ] && return 0
	case ":$PATH:" in
		*":$install_dir:"*) return 0 ;;
	esac

	shell_name=$(basename "${SHELL:-sh}")
	updated=""
	add_line() {
		rc=$1
		line=$2
		if [ -f "$rc" ] && grep -F "$install_dir" "$rc" >/dev/null 2>&1; then
			return 0
		fi
		mkdir -p "$(dirname "$rc")"
		printf '\n# go-ape\n%s\n' "$line" >> "$rc"
		updated="$rc"
	}

	case "$shell_name" in
		zsh)
			add_line "$HOME/.zshrc" "export PATH=\"$install_dir:\$PATH\""
			;;
		bash)
			if [ -f "$HOME/.bashrc" ]; then
				add_line "$HOME/.bashrc" "export PATH=\"$install_dir:\$PATH\""
			else
				add_line "$HOME/.bash_profile" "export PATH=\"$install_dir:\$PATH\""
			fi
			;;
		fish)
			add_line "$HOME/.config/fish/config.fish" "fish_add_path -m \"$install_dir\""
			;;
		*)
			add_line "$HOME/.profile" "export PATH=\"$install_dir:\$PATH\""
			;;
	esac

	if [ -n "$updated" ]; then
		say "added $install_dir to PATH in $updated"
		say "run: export PATH=\"$install_dir:\$PATH\" (or open a new terminal)"
	fi
}

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t go-ape) || die "could not create temp directory"

os=$(detect_os)
arch=$(detect_arch)

if ! tag=$(resolve_tag); then
	if command -v go >/dev/null 2>&1; then
		say "release lookup unavailable; falling back to go run installer..."
		exec go run "github.com/$repo/cmd/go-ape@latest" install --dir "$install_dir"
	fi
	die "could not resolve go-ape release version '$version'"
fi

ver="${tag#v}"
say "installing go-ape $tag ($os/$arch)..."

checksums="$tmp/checksums.txt"
has_sums=0
if download "$dl_base/download/$tag/checksums.txt" "$checksums"; then
	has_sums=1
fi

mkdir -p "$install_dir"
installed=0

if [ "$os" != "unknown" ] && [ "$arch" != "unknown" ]; then
	asset="go-ape_${ver}_${os}_${arch}.tar.gz"
	archive="$tmp/$asset"
	if download "$dl_base/download/$tag/$asset" "$archive"; then
		if [ "$has_sums" = "1" ] && ! verify_checksum "$archive" "$asset" "$checksums"; then
			die "checksum verification failed for $asset"
		fi
		tar -xzf "$archive" -C "$tmp"
		[ -f "$tmp/go-ape" ] || die "archive $asset did not contain go-ape binary"
		mv -f "$tmp/go-ape" "$install_dir/go-ape"
		chmod 0755 "$install_dir/go-ape"
		installed=1
	fi
fi

# Fallback to universal APE binary (go-ape.com) if no platform archive matched
if [ "$installed" = "0" ]; then
	ape_file="$tmp/go-ape.com"
	if download "$dl_base/download/$tag/go-ape.com" "$ape_file"; then
		if [ "$has_sums" = "1" ] && ! verify_checksum "$ape_file" "go-ape.com" "$checksums"; then
			die "checksum verification failed for go-ape.com"
		fi
		mv -f "$ape_file" "$install_dir/go-ape"
		chmod 0755 "$install_dir/go-ape"
		installed=1
	fi
fi

if [ "$installed" = "0" ]; then
	if command -v go >/dev/null 2>&1; then
		say "no prebuilt binary for $os/$arch; installing via go run..."
		exec go run "github.com/$repo/cmd/go-ape@$tag" install --dir "$install_dir"
	fi
	die "no release binary found for $os/$arch ($tag)"
fi

# Pre-warm native fast-loader if supported on this host (prompt when interactive)
if [ "${GOAPE_NO_LOADER:-0}" != "1" ]; then
	want_loader=1
	if [ -t 0 ]; then
		printf 'go-ape: pre-warm native fast-loader for faster startup? [Y/n] '
		read -r ans || ans=""
		case "$ans" in
			n|N|no|NO) want_loader=0 ;;
		esac
	fi
	if [ "$want_loader" = "1" ]; then
		"$install_dir/go-ape" install-loader >/dev/null 2>&1 && say "pre-warmed native fast-loader" || true
	fi
fi

update_path
say "installed $("$install_dir/go-ape" version 2>/dev/null || printf 'go-ape %s' "$tag") -> $install_dir/go-ape"

# On Linux, warn if a Wine/WSL binfmt_misc MZ handler is active and suggest install-binfmt
if [ "$os" = "linux" ] && [ -d /proc/sys/fs/binfmt_misc ]; then
	for f in /proc/sys/fs/binfmt_misc/*; do
		[ -r "$f" ] || continue
		name=$(basename "$f")
		case "$name" in status|register|go-ape*) continue ;; esac
		if grep -q '^enabled' "$f" 2>/dev/null && grep -q '^magic 4d5a' "$f" 2>/dev/null; then
			say "tip: Linux binfmt_misc handler '$name' intercepts MZ headers (Wine/WSL); run 'sudo go-ape install-binfmt' once for 0ms native execution without Wine handoff"
			break
		fi
	done
fi
