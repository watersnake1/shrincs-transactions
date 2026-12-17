#!/bin/sh
# Install shrincs-wallet for this user: ~/.local/opt/shrincs-wallet, with ~/.local/bin/shrincs-wallet.
# No root needed. Your wallet files live in ~/.local/share/shrincs-wallet and are never touched here.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix=${PREFIX:-$HOME/.local}
dest="$prefix/opt/shrincs-wallet"
bin="$prefix/bin"
if [ ! -x "$here/shrincs-wallet/shrincs-wallet" ]; then
    echo "run this from the unpacked release folder (it holds shrincs-wallet/)" >&2
    exit 1
fi
glibc=$(ldd --version 2>/dev/null | head -1 | sed 's/.* //')
case "$glibc" in
    2.3[89]*|2.[4-9]*|[3-9].*) ;;
    *) echo "warning: the bundled bitcoind needs glibc 2.38 or newer (found: ${glibc:-unknown})" >&2 ;;
esac
mkdir -p "$prefix/opt" "$bin"
rm -rf "$dest.new"
cp -a "$here/shrincs-wallet" "$dest.new"
rm -rf "$dest"
mv "$dest.new" "$dest"
ln -sf "$dest/shrincs-wallet" "$bin/shrincs-wallet"
echo "installed $("$dest/shrincs-wallet" --version) in $dest"
case ":$PATH:" in
    *":$bin:"*) echo "run: shrincs-wallet" ;;
    *) echo "add $bin to your PATH, or run: $bin/shrincs-wallet" ;;
esac
