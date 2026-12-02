#!/bin/sh
# install.sh puts a released vpnctl binary on this machine.
#
#   curl -fsSL https://raw.githubusercontent.com/danilrwx/vpnctl/main/scripts/install.sh | sh
#   curl -fsSL …/install.sh | sh -s -- agent     the agent instead of the CLI
#
#   VPNCTL_VERSION=v0.2.0    a release tag; the latest release when unset
#   VPNCTL_BIN_DIR=/some/dir where the binary goes; ~/.local/bin for the CLI,
#                            /usr/local/bin for the agent when unset
#
# The archive is checked against the release's sha256sums.txt before anything
# is installed, and a mismatch installs nothing.
set -eu

repo=danilrwx/vpnctl

die() { echo "install: $*" >&2; exit 1; }

main() {
	case "${1:-cli}" in
		cli | vpnctl) name=vpnctl; bin_dir=${VPNCTL_BIN_DIR:-$HOME/.local/bin} ;;
		agent | vpnctl-agent) name=vpnctl-agent; bin_dir=${VPNCTL_BIN_DIR:-/usr/local/bin} ;;
		*) die "unknown target '$1', want cli or agent" ;;
	esac

	case "$(uname -s)" in
		Linux) os=linux ;;
		Darwin) os=darwin ;;
		*) die "no release for $(uname -s)" ;;
	esac
	case "$(uname -m)" in
		x86_64 | amd64) arch=amd64 ;;
		aarch64 | arm64) arch=arm64 ;;
		*) die "no release for $(uname -m)" ;;
	esac
	[ "$name" = vpnctl ] || [ "$os" = linux ] || die "the agent is released for Linux only"

	if command -v sha256sum >/dev/null 2>&1; then
		sha256() { sha256sum "$1" | cut -d' ' -f1; }
	elif command -v shasum >/dev/null 2>&1; then
		sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
	else
		die "need sha256sum or shasum to verify the download"
	fi
	command -v curl >/dev/null 2>&1 || die "need curl"
	command -v tar >/dev/null 2>&1 || die "need tar"

	asset=${name}_${os}_${arch}.tar.gz
	if [ -n "${VPNCTL_VERSION:-}" ]; then
		base=https://github.com/$repo/releases/download/$VPNCTL_VERSION
	else
		base=https://github.com/$repo/releases/latest/download
	fi

	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT

	echo "install: fetching $asset (${VPNCTL_VERSION:-latest})"
	curl -fsSL -o "$tmp/$asset" "$base/$asset" || die "cannot download $base/$asset"
	curl -fsSL -o "$tmp/sha256sums.txt" "$base/sha256sums.txt" || die "cannot download $base/sha256sums.txt"

	want=$(awk -v f="$asset" '$2 == f {print $1}' "$tmp/sha256sums.txt")
	[ -n "$want" ] || die "$asset is not listed in sha256sums.txt"
	got=$(sha256 "$tmp/$asset")
	[ "$want" = "$got" ] || die "checksum mismatch for $asset: want $want, got $got"

	tar -xzf "$tmp/$asset" -C "$tmp" "$name"

	if mkdir -p "$bin_dir" 2>/dev/null && [ -w "$bin_dir" ]; then
		install -m 0755 "$tmp/$name" "$bin_dir/$name"
	elif command -v sudo >/dev/null 2>&1; then
		echo "install: $bin_dir needs root, using sudo"
		sudo mkdir -p "$bin_dir"
		sudo install -m 0755 "$tmp/$name" "$bin_dir/$name"
	else
		die "cannot write to $bin_dir; set VPNCTL_BIN_DIR or run as root"
	fi

	echo "install: $bin_dir/$name"
	case ":$PATH:" in
		*":$bin_dir:"*) ;;
		*) echo "install: $bin_dir is not in PATH, add it to run $name by name" ;;
	esac
}

main "$@"
