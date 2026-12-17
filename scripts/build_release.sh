#!/usr/bin/env bash
# Build installable shrincs-wallet releases for Linux.
#
#   scripts/build_release.sh [x86_64|aarch64|all] [--deb] [--no-docker]
#
# Output in dist/:
#   shrincs-wallet-<version>-linux-<arch>.tar.gz   unpack, run ./install.sh (no root)
#   shrincs-wallet_<version>_<amd64|arm64>.deb      with --deb: installs to /opt/shrincs-wallet
#   SHA256SUMS
#
# Each build runs in Docker (ubuntu:24.04, Python 3.12, PyInstaller), as you, with the repository mounted
# read-only. bitcoind comes from shrincsnet.com (or a matching tarball already in the repository root) and
# is checked against the SHA256 pinned in scripts/release.env. aarch64 on an x86_64 machine needs QEMU
# emulation registered once (the script says how). --no-docker builds natively with the host's python3
# (needs pyinstaller and cryptography installed; the result needs the host's glibc).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
. scripts/release.env

fetch_bitcoind() {  # $1 arch -> path of the verified tarball
    local arch=$1 name="shrincsnet-bitcoin-${BITCOIN_COMMIT}-$1-linux-gnu.tar.gz" var="BITCOIN_SHA256_$1"
    local want=${!var} file="build/cache/$name"
    if [ ! -f "$file" ] && [ -f "$name" ]; then cp "$name" "$file"; fi
    if [ ! -f "$file" ]; then
        echo "downloading $name" >&2
        curl -fL --retry 3 -o "$file.part" "$BITCOIN_URL_BASE/$name" >&2 && mv "$file.part" "$file"
    fi
    local got
    got=$(sha256sum "$file" | cut -d' ' -f1)
    if [ "$got" != "$want" ]; then
        echo "SHA256 mismatch for $name: got $got, pinned $want" >&2
        rm -f "$file"
        exit 1
    fi
    echo "$file"
}

# Runs inside the build container (or natively with --no-docker): $1 arch, $2 tarball, $3 output dir.
build_one() {
    local arch=$1 tarball=$2 out=$3 work
    work=$(mktemp -d)
    trap 'rm -rf "$work"' RETURN
    # A clean copy of what is shipped: the package, the vendored framework, py-pqln and the packaging files.
    mkdir -p "$work/src/external"
    cp -a "$ROOT/shrincstx" "$ROOT/packaging" "$ROOT/LICENSE" "$work/src/" 2>/dev/null || cp -a "$ROOT/shrincstx" "$ROOT/packaging" "$work/src/"
    cp -a "$ROOT/external/py-pqln" "$work/src/external/py-pqln"
    find "$work/src" -name __pycache__ -prune -exec rm -rf {} +
    (cd "$work/src" && pyinstaller --noconfirm --clean --log-level WARN \
        --distpath "$work/dist" --workpath "$work/pyi" packaging/shrincs-wallet.spec)
    local app="$work/dist/shrincs-wallet"
    mkdir -p "$app/bitcoind"
    tar -xzf "$tarball" -C "$work"
    cp -a "$work/shrincsnet-bitcoin-${BITCOIN_COMMIT}-${arch}-linux-gnu/bin" "$app/bitcoind/bin"
    cp "$work/shrincsnet-bitcoin-${BITCOIN_COMMIT}-${arch}-linux-gnu/bitcoin.conf" "$app/bitcoind/bitcoin.conf.example"
    rm -f "$app/bitcoind/bin/bitcoin-qt" "$app/bitcoind/bin/test_bitcoin"
    # Smoke test: the frozen program starts, its command line loads every module, pqln imports.
    "$app/shrincs-wallet" --version
    "$app/shrincs-wallet" cli --help >/dev/null
    "$app/shrincs-wallet" _pqln-node --help >/dev/null
    "$app/bitcoind/bin/bitcoind" -version | head -1

    local base="shrincs-wallet-${VERSION}-linux-${arch}"
    mkdir -p "$work/rel/$base"
    cp -a "$app" "$work/rel/$base/shrincs-wallet"
    cp "$ROOT/packaging/install.sh" "$ROOT/packaging/uninstall.sh" "$ROOT/packaging/README.txt" "$work/rel/$base/"
    tar -C "$work/rel" -czf "$out/$base.tar.gz" "$base"
    echo "built $out/$base.tar.gz"

    if [ "$DEB" = 1 ]; then
        local debarch=$([ "$arch" = x86_64 ] && echo amd64 || echo arm64) pkg="$work/deb"
        mkdir -p "$pkg/DEBIAN" "$pkg/opt" "$pkg/usr/bin"
        cp -a "$app" "$pkg/opt/shrincs-wallet"
        ln -s /opt/shrincs-wallet/shrincs-wallet "$pkg/usr/bin/shrincs-wallet"
        cat > "$pkg/DEBIAN/control" <<CTRL
Package: shrincs-wallet
Version: ${VERSION}
Architecture: ${debarch}
Maintainer: shrincs-wallet builders <noreply@localhost>
Depends: libc6 (>= 2.38)
Section: net
Priority: optional
Description: post-quantum wallet for SHRINCSnet (test coins only)
 A curses wallet for SHRINCSnet, the post-quantum Bitcoin signet: P2MR outputs signed with
 SHRINCS, password and multisig locks, PSBTs and Lightning, with its own pruned node.
CTRL
        dpkg-deb --root-owner-group --build "$pkg" "$out/shrincs-wallet_${VERSION}_${debarch}.deb" >/dev/null
        echo "built $out/shrincs-wallet_${VERSION}_${debarch}.deb"
    fi
}

VERSION=$(python3 -c "import re;print(re.search(r'__version__ = \"(.+?)\"', open('$ROOT/shrincstx/__init__.py').read()).group(1))")

if [ "${INSIDE:-0}" = 1 ]; then  # we are the build container: $2 arch, $3 tarball
    build_one "$2" "$3" /out
    exit 0
fi

ARCHES=() DEB=0 DOCKER=1
for a in "$@"; do
    case "$a" in
        x86_64|aarch64) ARCHES+=("$a") ;;
        all) ARCHES=(x86_64 aarch64) ;;
        --deb) DEB=1 ;;
        --no-docker) DOCKER=0 ;;
        --inside) ;;  # used internally
        -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
        *) echo "unknown argument: $a" >&2; exit 2 ;;
    esac
done
[ ${#ARCHES[@]} -eq 0 ] && ARCHES=("$(uname -m)")
mkdir -p dist build/cache

if [ ! -f external/py-pqln/pqln/node.py ]; then
    echo "external/py-pqln is empty: git submodule update --init" >&2
    exit 1
fi


for arch in "${ARCHES[@]}"; do
    tarball=$(fetch_bitcoind "$arch")
    if [ "$DOCKER" = 0 ]; then
        [ "$arch" = "$(uname -m)" ] || { echo "--no-docker builds only for $(uname -m)" >&2; exit 1; }
        build_one "$arch" "$ROOT/$tarball" "$ROOT/dist"
        continue
    fi
    platform=$([ "$arch" = x86_64 ] && echo linux/amd64 || echo linux/arm64)
    if [ "$arch" != "$(uname -m)" ] && ! docker run --rm --platform "$platform" "$BUILD_IMAGE_BASE" true >/dev/null 2>&1; then
        cat >&2 <<MSG
Building for $arch on $(uname -m) needs QEMU emulation in Docker, registered once with:
    docker run --privileged --rm tonistiigi/binfmt --install arm64
(or build on an $arch machine). Skipping $arch.
MSG
        continue
    fi
    image="shrincs-wallet-build:${arch}-py${PYINSTALLER_VERSION}"
    docker build --platform "$platform" -t "$image" \
        --build-arg BASE="$BUILD_IMAGE_BASE" --build-arg PYINSTALLER_VERSION="$PYINSTALLER_VERSION" \
        --build-arg CRYPTOGRAPHY_VERSION="$CRYPTOGRAPHY_VERSION" -f packaging/Dockerfile packaging >&2
    docker run --rm --platform "$platform" --user "$(id -u):$(id -g)" -e INSIDE=1 -e HOME=/tmp -e DEB="$DEB" \
        -v "$ROOT:/src:ro" -v "$ROOT/dist:/out" -w /src "$image" \
        bash -c "ROOT=/src INSIDE=1 DEB=$DEB bash scripts/build_release.sh --inside $arch /src/$tarball"
done

(cd dist && sha256sum ./*.tar.gz ./*.deb 2>/dev/null | sed 's| \./| |' > SHA256SUMS) || true
echo "dist/:"
ls -la dist
