#!/usr/bin/env bash
# Build the SoftHSM2 that generates AES-GCM IVs, for the tests that read
# SOFTHSM2_GCM_IV_SIM_LIB. No released provider that can run in CI writes a
# generated IV back to the caller, so these tests need a patched one.
#
#   scripts/build-softhsm2-generated-iv.sh OUTPUT_DIR
#
# Prints the path of the library on the last line. Needs curl, git, cmake, a
# C++ compiler and the OpenSSL headers. The source is pinned by its hash.
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 OUTPUT_DIR" >&2
    exit 2
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PATCH="$ROOT_DIR/tests/consumers/backends/softhsm2-generated-iv/0001-simulate-aes-gcm-generated-iv.patch"
VERSION=2.7.0
SHA256=be14a5820ec457eac5154462ffae51ba5d8a643f6760514d4b4b83a77be91573

mkdir -p "$1"
out="$(cd "$1" && pwd)"
src="$out/SoftHSMv2-$VERSION"
archive="$out/softhsm-$VERSION.tar.gz"

curl --fail --silent --show-error --location --retry 3 --output "$archive" \
    "https://github.com/softhsm/SoftHSMv2/archive/refs/tags/$VERSION.tar.gz"
echo "$SHA256  $archive" | sha256sum --check --quiet
rm -rf "$src"
tar -xzf "$archive" -C "$out"
# `git apply` skips files outside an enclosing repository, so the source gets
# its own. The patch has no context lines.
git -C "$src" init --quiet
git -C "$src" apply --unidiff-zero "$PATCH"
grep -q "generated-IV simulator" "$src/src/lib/SoftHSM.cpp"

cmake -S "$src" -B "$out/build" -DCMAKE_BUILD_TYPE=Release \
    -DENABLE_P11_KIT=OFF -DENABLE_STRICT=OFF >&2
cmake --build "$out/build" --parallel "${SOFTHSM_BUILD_JOBS:-4}" >&2
lib="$(find "$out/build" -name libsofthsm2.so -type f -print -quit)"
test -n "$lib"
echo "$lib"
