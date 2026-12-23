#!/usr/bin/env bash
set -euo pipefail
# NSS softokn custom-config fixture modes
# Runs certutil/modutil to set up various NSS DB configurations, then runs
# the proxy integration tests against each.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

find_nss_module() {
    local candidates=(
        "/usr/lib64/libsoftokn3.so"
        "/usr/lib/x86_64-linux-gnu/libsoftokn3.so"
        "/lib/x86_64-linux-gnu/libsoftokn3.so"
    )
    for path in "${candidates[@]}"; do
        [[ -f "$path" ]] && printf '%s\n' "$path" && return 0
    done
    return 1
}

if ! NSS_MODULE="$(find_nss_module)"; then
    echo "NSS softokn not found" >&2
    # The test image installs NSS: there, its absence is a broken lane.
    [[ -z "${PKCS11_PROXY_FAIL_ON_SKIP:-}" ]]
    exit
fi

# --- Fixture 1: SQL DB with custom token description ---
echo "==> NSS fixture: SQL DB with custom token description"
dir1="$(mktemp -d)"
certutil -N -d "sql:$dir1" --empty-password
# W1-L17-11: -S must get a FINITE noise file — NSS reads -z to EOF, and
# /dev/urandom never EOFs, so the old form spun at 100% CPU forever (the
# "hangs in Docker" the matrix comment cited). Answers: not-a-CA, skip
# the path-length constraint, non-critical extension.
head -c 2048 /dev/urandom >"$dir1/noise.bin"
certutil -S -d "sql:$dir1" -n test-cert -s "CN=fixture-test" -x -t "CT,," -z "$dir1/noise.bin" --keyUsage digitalSignature -2 <<< $'n\n\nn' 2>/dev/null || true

export PKCS11_PROXY_NSS_MODULE="$NSS_MODULE"
export PKCS11_PROXY_NSS_INIT_ARGS="configDir='sql:$dir1' tokenDescription='custom-desc-token'"
export PKCS11_PROXY_NSS_TOKEN_LABEL="custom-desc-token"
export PKCS11_PROXY_NSS_USER_PIN=""
export PKCS11_PROXY_NSS_SO_PIN=""
export PKCS11_PROXY_NSS_EMPTY_SO_PIN="1"
export PKCS11_PROXY_NSS_INIT_TOKEN="1"

cargo test -p pkcs11-proxy-ng --test provider_matrix_test nss_softokn_smoke_suite -- --ignored --test-threads=1
echo "  OK: SQL DB with custom token description"
rm -rf "$dir1"

# --- Fixture 2: Legacy DBM format ---
echo "==> NSS fixture: legacy DBM format"
dir2="$(mktemp -d)"
certutil -N -d "dbm:$dir2" --empty-password 2>/dev/null || {
    echo "  SKIP: DBM format not supported on this build"
    rm -rf "$dir2"
    dir2=""
}
if [[ -n "${dir2:-}" ]]; then
    export PKCS11_PROXY_NSS_INIT_ARGS="configDir='dbm:$dir2' tokenDescription='dbm-token'"
    export PKCS11_PROXY_NSS_TOKEN_LABEL="dbm-token"
    cargo test -p pkcs11-proxy-ng --test provider_matrix_test nss_softokn_smoke_suite -- --ignored --test-threads=1
    echo "  OK: Legacy DBM format"
    rm -rf "$dir2"
fi

# --- Fixture 3: Read-only mode after bootstrap ---
echo "==> NSS fixture: read-only (forceOpen) mode"
dir3="$(mktemp -d)"
certutil -N -d "sql:$dir3" --empty-password
export PKCS11_PROXY_NSS_INIT_ARGS="configDir='sql:$dir3' flags=forceOpen,readOnly tokenDescription='readonly-token'"
export PKCS11_PROXY_NSS_TOKEN_LABEL="readonly-token"
export PKCS11_PROXY_NSS_INIT_TOKEN="0"
# INIT_TOKEN=0: a read-only database cannot take the PIN setup, so NSS must
# refuse the login that follows, and nothing else may go wrong before it. The
# suite passing would mean that the database was not opened read-only.
expected='Error: "C_Login failed: CKR_USER_TYPE_INVALID (0x00000103)"'
if output="$(cargo test -p pkcs11-proxy-ng --test provider_matrix_test nss_softokn_smoke_suite -- --ignored --test-threads=1 2>&1)"; then
    printf '%s\n' "$output"
    echo "  FAILED: the smoke suite passed on a read-only database" >&2
    exit 1
fi
printf '%s\n' "$output"
if ! grep -qxF -- "$expected" <<<"$output"; then
    echo "  FAILED: read-only mode must fail with exactly: $expected" >&2
    exit 1
fi
echo "  OK: read-only database refused the login as expected"
rm -rf "$dir3"

# --- Fixture 4: Custom prefix ---
echo "==> NSS fixture: custom cert/key prefix"
dir4="$(mktemp -d)"
certutil -N -d "sql:$dir4" --empty-password
export PKCS11_PROXY_NSS_INIT_ARGS="configDir='sql:$dir4' certPrefix='myapp_' keyPrefix='myapp_' tokenDescription='prefix-token'"
export PKCS11_PROXY_NSS_TOKEN_LABEL="prefix-token"
export PKCS11_PROXY_NSS_INIT_TOKEN="1"
    cargo test -p pkcs11-proxy-ng --test provider_matrix_test nss_softokn_smoke_suite -- --ignored --test-threads=1
    echo "  OK: custom cert/key prefix"
rm -rf "$dir4"

echo "==> All NSS fixture modes completed"
