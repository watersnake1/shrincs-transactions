#!/usr/bin/env bash
# Re-vendor the SHRINCS/P2MR Python signers from shrincsnet/bitcoin-dev.
# Pinned to the commit the prebuilt SHRINCSnet binaries were built from, so the
# signer matches the consensus code the node runs. Files are copied unmodified.
set -euo pipefail
COMMIT="${1:-52785a92f5cbfa7af4be66354b151d7717b0b38f}"
REPO=https://github.com/shrincsnet/bitcoin-dev
HERE="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$HERE/shrincstx/vendor/test_framework"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

git clone -q --filter=blob:none --no-checkout "$REPO" "$TMP/bd"
git -C "$TMP/bd" sparse-checkout set --no-cone /test/functional/test_framework/ /COPYING
git -C "$TMP/bd" checkout -q "$COMMIT"
SRC="$TMP/bd/test/functional/test_framework"

# Minimal import closure of p2mr.py, plus script_util.py for py-pqln (all stdlib-only).
FILES="__init__.py p2mr.py script.py script_util.py messages.py key.py segwit_addr.py util.py descriptors.py
crypto/shrincs.py crypto/p521.py crypto/secp256k1.py crypto/ripemd160.py crypto/siphash.py"

rm -rf "$DEST"; mkdir -p "$DEST/crypto"
for f in $FILES; do cp "$SRC/$f" "$DEST/$f"; done
cp "$TMP/bd/COPYING" "$DEST/COPYING"
cat > "$DEST/VENDORED.md" <<MD
Vendored, unmodified, from $REPO
commit $COMMIT, path test/functional/test_framework/ (MIT, see COPYING).
Regenerate with scripts/vendor_test_framework.sh.
MD
echo "vendored $(echo $FILES | wc -w) files at $COMMIT -> $DEST"
