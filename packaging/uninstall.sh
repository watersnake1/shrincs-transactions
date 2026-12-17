#!/bin/sh
# Remove shrincs-wallet. Your wallet (keys, locks, node data) in ~/.local/share/shrincs-wallet stays,
# unless you pass --purge: then it is deleted too (make sure you have your recovery phrase and backups).
set -eu
prefix=${PREFIX:-$HOME/.local}
home=${XDG_DATA_HOME:-$HOME/.local/share}/shrincs-wallet
if [ -f "$home/bitcoin/signet/bitcoind.pid" ]; then
    kill "$(cat "$home/bitcoin/signet/bitcoind.pid")" 2>/dev/null && echo "stopped the wallet's node" || true
fi
rm -f "$prefix/bin/shrincs-wallet"
rm -rf "$prefix/opt/shrincs-wallet"
echo "removed the program"
if [ "${1:-}" = "--purge" ]; then
    printf "delete %s (keys, locks, node data)? type DELETE: " "$home"
    read -r answer
    [ "$answer" = "DELETE" ] && rm -rf "$home" && echo "deleted $home"
else
    echo "your wallet files stay in $home (uninstall.sh --purge deletes them)"
fi
