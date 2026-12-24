#!/bin/sh
# Installs the newest websentinel for Linux or macOS, so that it runs from any terminal.
#   curl -fsSL https://raw.githubusercontent.com/Brutus1066/websentinel-kindware/main/install.sh | sh
# It goes to ~/.local/bin, or to the folder in WEBSENTINEL_DIR. Run it again to update.
set -eu

repo=Brutus1066/websentinel-kindware
dir=${WEBSENTINEL_DIR:-$HOME/.local/bin}

fail() { echo "error: $*" >&2; exit 1; }

case $(uname -s) in
  Linux) system=linux ;;
  Darwin) system=macos ;;
  *) fail "this installer is for Linux and macOS. Elsewhere: cargo install websentinel --locked" ;;
esac
case $(uname -m) in
  x86_64 | amd64) arch=x64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) fail "no build for $(uname -m). Use: cargo install websentinel --locked" ;;
esac

if command -v curl >/dev/null 2>&1; then
  get() { curl -fsSL "$1" -o "$2"; }
  latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest")
elif command -v wget >/dev/null 2>&1; then
  get() { wget -q "$1" -O "$2"; }
  latest=$(wget -q --max-redirect=5 -S --spider "https://github.com/$repo/releases/latest" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r')
else
  fail "needs curl or wget"
fi
tag=${latest##*/}
case $tag in v[0-9]*) ;; *) fail "could not find the newest release" ;; esac

file="websentinel-$tag-$system-$arch.tar.gz"
base="https://github.com/$repo/releases/download/$tag"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT

echo "Downloading websentinel $tag"
get "$base/$file" "$temp/$file"
get "$base/SHA256SUMS.txt" "$temp/SHA256SUMS.txt"

expected=$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }' "$temp/SHA256SUMS.txt")
[ -n "$expected" ] || fail "SHA256SUMS.txt does not list $file"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$temp/$file" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$temp/$file" | cut -d' ' -f1)
fi
[ "$actual" = "$expected" ] || fail "the download is damaged: its SHA-256 does not match"

tar xzf "$temp/$file" -C "$temp"
mkdir -p "$dir"
install -m 755 "$temp/websentinel-$tag-$system-$arch/websentinel" "$dir/websentinel"

echo "Installed $("$dir/websentinel" --version) in $dir"
case ":$PATH:" in
  *":$dir:"*) echo "Try: websentinel" ;;
  *) echo "Add it to your PATH, then open a new terminal:"
     echo "  echo 'export PATH=\"$dir:\$PATH\"' >> ~/.profile" ;;
esac
