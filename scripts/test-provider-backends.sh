#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT_DIR"

KRYOPTIC_TMPDIR=""

cleanup() {
    if [[ -n "$KRYOPTIC_TMPDIR" ]]; then
        rm -rf "$KRYOPTIC_TMPDIR"
    fi
}
trap cleanup EXIT

if [[ -z "${PKCS11_PROXY_KRYOPTIC_MODULE:-}" ]] && [[ -f /opt/kryoptic/target/release/libkryoptic_pkcs11.so ]]; then
    export PKCS11_PROXY_KRYOPTIC_MODULE=/opt/kryoptic/target/release/libkryoptic_pkcs11.so
fi

if [[ -n "${PKCS11_PROXY_KRYOPTIC_MODULE:-}" ]] && [[ -f "${PKCS11_PROXY_KRYOPTIC_MODULE}" ]]; then
    kryoptic_run_id="$(date +%s)$$"
    if [[ -z "${PKCS11_PROXY_KRYOPTIC_INIT_ARGS:-}" ]]; then
        KRYOPTIC_TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/pkcs11-proxy-ng-kryoptic.XXXXXX")"
        export PKCS11_PROXY_KRYOPTIC_INIT_ARGS="$KRYOPTIC_TMPDIR/token.sql"
    fi
    export PKCS11_PROXY_KRYOPTIC_INIT_TOKEN="${PKCS11_PROXY_KRYOPTIC_INIT_TOKEN:-1}"
    export PKCS11_PROXY_KRYOPTIC_TOKEN_LABEL="${PKCS11_PROXY_KRYOPTIC_TOKEN_LABEL:-kryoptic-token-$kryoptic_run_id}"
    export PKCS11_PROXY_KRYOPTIC_USER_PIN="${PKCS11_PROXY_KRYOPTIC_USER_PIN:-1$kryoptic_run_id}"
    export PKCS11_PROXY_KRYOPTIC_SO_PIN="${PKCS11_PROXY_KRYOPTIC_SO_PIN:-9$kryoptic_run_id}"
    mkdir -p "$(dirname "$PKCS11_PROXY_KRYOPTIC_INIT_ARGS")"
fi

# One provider's failure must not hide the others: run them all, then report.
failed=0
# Usage: ignored <package> <cargo test target options...> [-- <test filters...>]
ignored() {
    local package="$1" options=()
    shift
    while [[ $# -gt 0 && "$1" != "--" ]]; do
        options+=("$1")
        shift
    done
    [[ $# -eq 0 ]] || shift
    cargo test --locked -p "$package" "${options[@]}" -- --ignored --test-threads=1 "$@" || failed=1
}

ignored pkcs11-proxy-ng --test integration_test
ignored pkcs11-proxy-ng --test provider_matrix_test -- nss_
ignored pkcs11-proxy-ng --test nss_mechanism_coverage_test
ignored pkcs11-proxy-ng --test nss_object_slots_test
ignored pkcs11-proxy-ng --test nss_tls_mkd_mechanism_out_test
ignored pkcs11-proxy-ng-shim --test stress_registry

if [[ -n "${PKCS11_PROXY_KRYOPTIC_MODULE:-}" ]] && [[ -f "${PKCS11_PROXY_KRYOPTIC_MODULE}" ]]; then
    ignored pkcs11-proxy-ng --test provider_matrix_test -- kryoptic_
    ignored pkcs11-proxy-ng --test kryoptic_mechanism_test
    ignored pkcs11-proxy-ng --test ccm_pointer_presence_test
    ignored pkcs11-proxy-ng-shim --lib -- kryoptic_gav_null q03_kryoptic_label_outcomes
elif [[ -n "${PKCS11_PROXY_FAIL_ON_SKIP:-}" ]]; then
    echo "[provider-matrix] kryoptic module not found, but this lane requires it" >&2
    failed=1
else
    echo "[provider-matrix] kryoptic skipped (module not available)"
fi

# Last: these build a daemon with test hooks, which replaces the normal one in
# the target directory. The consumer lanes rebuild it.
ignored pkcs11-proxy-ng --features native-owner-test-hooks \
    --test q01_close_oracle_test --test test_hooks_topology_test

[[ "$failed" -eq 0 ]]
