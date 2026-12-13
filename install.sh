#!/bin/sh
set -e

REPO="h0n9/oh-my-graph"
BINARY="oh-my-graph"

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  darwin|linux) ;;
  *)
    echo "error: unsupported OS: $os" >&2
    exit 1
    ;;
esac

arch=$(uname -m)
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *)
    echo "error: unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

version="${VERSION:-}"
if [ -z "$version" ]; then
  # Resolve via the plain github.com redirect rather than api.github.com/releases/latest —
  # the API is rate-limited per source IP (60/hr unauthenticated), which shared egress IPs
  # (e.g. on Sprites) can exhaust quickly; this redirect isn't subject to that limit.
  version=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest" | sed -E 's#.*/tag/##')
fi
if [ -z "$version" ]; then
  echo "error: could not determine latest version (set VERSION=vX.Y.Z to pin one)" >&2
  exit 1
fi

install_dir="${INSTALL_DIR:-$HOME/.local/bin}"
mkdir -p "$install_dir"

release_url="https://github.com/${REPO}/releases/download/${version}"
archive="${BINARY}_${os}_${arch}.tar.gz"
echo "Installing ${BINARY} ${version} (${os}/${arch}) to ${install_dir}..."

tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT

curl -fsSL -o "$tmp_dir/$archive" "$release_url/$archive"

# Check the archive against the release's checksums before unpacking it. This
# catches a corrupted or swapped download, not a compromised release: both files
# come from the same place.
status=$(curl -sSL -o "$tmp_dir/checksums.txt" -w '%{http_code}' "$release_url/checksums.txt") || status="000"
case "$status" in
  200)
    expected=$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp_dir/checksums.txt")
    if [ -z "$expected" ]; then
      echo "error: checksums.txt of ${version} does not list ${archive}" >&2
      exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
      actual=$(sha256sum "$tmp_dir/$archive" | awk '{ print $1 }')
    elif command -v shasum >/dev/null 2>&1; then
      actual=$(shasum -a 256 "$tmp_dir/$archive" | awk '{ print $1 }')
    else
      echo "error: need sha256sum or shasum to verify the download" >&2
      exit 1
    fi
    if [ "$actual" != "$expected" ]; then
      echo "error: checksum mismatch for ${archive}: expected ${expected}, got ${actual}" >&2
      exit 1
    fi
    ;;
  404)
    # Releases up to v0.23.0 were published without checksums.
    case "$version" in
      v0.[0-9].*|v0.1[0-9].*|v0.2[0-2].*|v0.23.0)
        echo "warning: ${version} has no checksums.txt, installing without verification" >&2
        ;;
      *)
        echo "error: ${version} has no checksums.txt, refusing to install unverified" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    echo "error: could not download checksums.txt (HTTP ${status})" >&2
    exit 1
    ;;
esac

tar xzf "$tmp_dir/$archive" -C "$tmp_dir" "$BINARY"
mv "$tmp_dir/${BINARY}" "$install_dir/${BINARY}"
chmod +x "$install_dir/${BINARY}"

echo "${BINARY} ${version} installed to ${install_dir}/${BINARY}"

case ":$PATH:" in
  *":$install_dir:"*) ;;
  *)
    echo
    echo "warning: ${install_dir} is not on your PATH."
    echo "  add this to your shell profile:"
    echo "    export PATH=\"${install_dir}:\$PATH\""
    ;;
esac

echo
echo "Run '${BINARY}' to start the server (listens on :7780, data at ~/.oh-my-graph)."
echo "Point your MCP client at http://localhost:7780/mcp"
