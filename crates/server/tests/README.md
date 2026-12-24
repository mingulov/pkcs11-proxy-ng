# Server integration tests

These Rust tests exercise the proxy with SoftHSM2, NSS softokn, Kryoptic, and
test providers. Provider tests run with one test thread because PKCS#11 modules
can use process-wide state and environment variables.

## Rust integration suites

- `integration_test.rs`
  - end-to-end smoke workflow using SoftHSM2
  - SHA-256 digest coverage
  - RSA-PSS and RSA-OAEP coverage when supported by the backend
- `concurrency_and_recovery_test.rs`
  - multi-client workload
  - handle isolation across contexts
  - lease expiry
  - daemon restart and reconnect behavior
- `provider_matrix_test.rs`
  - real NSS softokn smoke coverage with a custom per-test config directory
  - optional Kryoptic smoke suite when a module is available
  - provider capability probes for advertised and unadvertised mechanisms
  - `CKR_MECHANISM_INVALID` checks for unadvertised mechanism-info and digest-init probes
  - token-object persistence across session reopen
  - attribute round-trips (`CKA_LABEL`, `CKA_ID`)
  - modeled parameterized mechanisms when the backend advertises them

Run these suites individually:

```bash
cargo test -p pkcs11-proxy-ng --test integration_test -- --ignored --test-threads=1
cargo test -p pkcs11-proxy-ng --test concurrency_and_recovery_test -- --ignored --test-threads=1
cargo test -p pkcs11-proxy-ng --test provider_matrix_test -- --ignored --test-threads=1
```

## Default-run SoftHSM2 lanes

`crates/server/tests/parameterized_mechanism_test.rs` runs in default
`cargo test` (W1-L9-09). When SoftHSM2 (`libsofthsm2.so` + `softhsm2-util`)
is present, all 10 mechanism tests plus the 79-shape matrix driver execute
for real; when it is absent, each test records an honest
`record_skip!(ProviderMissing)` line and passes without executing. A
present-but-broken provider still fails loudly. The shape-matrix driver
classifies each advertised shape as `success` (a COMPLETING operation —
derive or wrap — returned `Ok`), `init-accepted` (an init-only call
returned `Ok` without doing cryptographic work, e.g. an EdDSA `sign-init
ok` that never signs — explicitly unqualified), or `attempted`
(RPC-completed with an error RV, origin unproven — no RV alone proves
SoftHSM2 was reached) and asserts
`meaningful + init_accepted + attempted + native_entered + skipped == 79`
with zero transport failures (`native_entered` is pinned at 0 in this
lane, which has no entry record). Only meaningful-`success` shapes qualify as
real-provider evidence (`MatrixReceipt::qualified` enforces this);
init-accepted shapes, attempted shapes, native-entered shapes, and
unsupported skips never qualify by totals.
## Tests using SoftHSM2 in default `cargo test`

`crates/server/tests/parameterized_mechanism_test.rs` runs in default
`cargo test`. With `libsofthsm2.so` and `softhsm2-util` installed, it runs
mechanism tests against SoftHSM2, including a matrix covering all 79 modeled
parameter shapes. If SoftHSM2 is unavailable, the tests report
`record_skip!(ProviderMissing)` and pass without running provider calls. If it
is available but fails, the tests fail. The matrix checks that each shape was
either a meaningful success (completing operation returned `Ok`),
init-accepted (init-only `Ok`, unqualified), attempted (error RV observed,
native origin unproven), or honestly skipped, and that no transport call
failed. The summary receipt carries all five buckets (entry-proven
`native-entered` RPCs are pinned at 0 in this lane, which has no entry
record) plus the derived
RPC-observed total and the explicit native-observation status (`unavailable`
in this lane — attempted shapes carry zero native information, not "zero
entries"). Init-accepted, attempted, native-entered, and skipped shapes
never qualify as real-provider evidence by totals.

```bash
cargo test -p pkcs11-proxy-ng --test parameterized_mechanism_test -- --test-threads=1
```

## Compact native-contract feedback gate

From the standalone repository root:

```sh
python3 scripts/run-native-contracts.py --output target/native-contracts/receipt.json
```

This required-work gate builds the four deterministic native oracle libraries,
production shim, and relevant test binaries once through Cargo JSON artifact
messages. It checks the exact ignored-case inventory in
`tests/native-contracts.json`, then runs all 24 selected cases serially in fresh
bounded processes. Every case must report one successful test and its exact
completion marker after the existing native assertions and shutdown. Shape
controls require exactly one matching named observation with exact numeric
backend-admission/native-entry counts, and store those observed values;
loaded exact cases retain their RV, length, pointer-presence and call-count
assertions. The retention case checks retained native pointer identity. Five session cases check actual native failed closes, login and operation errors,
partial batches, retired raw-handle reuse and handler cancellation with late
completion. They use an independent vector of logical leases and bounded native
observations. Batch member ordering is unspecified; member effects and carrier
ordering remain exact. Each canonical case uses three seeds and at most16 suffix
actions per trace, with at most3 live sessions. No cryptographic operation-state
or concurrent ABA proof is claimed.

For a bounded triage replay of a built session case, set
`PKCS11_PROXY_SEQUENCE_SEED=0x5eed` and optionally
`PKCS11_PROXY_SEQUENCE_PREFIX=5` with `PKCS11_PROXY_SESSION_ORACLE_LIB` pointing
at its built fixture, and run the exact ignored test. Replays emit a distinct
replay marker; the canonical native gate removes inherited selectors and always
runs its complete declared session cases.

The JSON receipt identifies source/artifact hashes, selected/executed IDs,
per-command output and timings, semantic markers, and process cleanup.
Explicit loaded cleanup checks shim close/finalize, native backend finalize,
server stop delivery, and the expected server join or abort cancellation before
a completion marker can be emitted. Panic-path cleanup remains best effort.
The Linux runner establishes exclusive child ownership as a subreaper, uses
pidfds to signal owned processes, and reaps adopted descendants even after
`setsid` or double-fork detachment. Unsupported ownership fails before launch.
Inherited proxy/oracle selector variables are removed. Missing tools, artifacts,
empty or changed inventories, missing markers, failed tests, and timed-out or
leftover children and failed temporary-directory removal fail the gate.
A successful status is assigned only after required cleanup completes. Rust, Cargo, `flock`, a C linker, and `protoc`
are required. Each Cargo build uses the shared local feedback lock and two build
jobs. `--list` and `--no-run` produce explicitly nonpassing informational/build
receipts; neither is an executed gate.

This is deterministic native-contract feedback. It excludes real-provider
cryptography, the ordinary standalone-daemon journey, native cross-width and
platform topologies, the missing-Begin variant, full workspace testing, provider
matrices, performance, frozen qualification, and release acceptance. Warm
execution time is measured separately from provisioning and compilation.

## Ignored test taxonomy

These Rust tests are ignored by default because they need a provider,
process-wide provider state, or an external tool.

Run `cargo build --workspace` first for lanes that require built workspace
binaries or the shim library. To run a consumer lane against an existing shim
build, set `PKCS11_PROXY_SHIM_LIB=/path/to/libpkcs11_proxy_ng_shim.so`.

Which lane runs them:

- Every pull request (`ci.yml`): the SoftHSM2 fixture, integration, recovery,
  template, CLI and loaded-shim tests, the native-oracle tests, and in the shim
  crate `fork_after_init`, `softhsm_gcm` and the direct SoftHSM2 label test.
- Nightly matrix (`scripts/test-matrix.sh`): the NSS, Kryoptic, `pkcs11-tool`,
  `p11tool` and test-hook tests, and in the shim crate `stress_registry` and the
  Kryoptic tests.
- Nightly live tier (`scripts/run-test-tiers.sh live`): the shim's cross-width
  and retained-oracle tests.
- Nightly special providers (`special-providers` in `nightly.yml`):
  `consumer_python_test.rs` with the distribution's PyKCS11, and
  `mechanism_out_gcm_iv_test.rs` with
  `loaded_shim_writes_back_real_backend_gcm_iv_to_caller_stack`, against a
  patched SoftHSM2 that `scripts/build-softhsm2-generated-iv.sh` builds from
  pinned source.

A test that lacks its tool, provider or setting prints a `SKIP` line and may
still pass. Lanes that install everything set `PKCS11_PROXY_FAIL_ON_SKIP=1`,
which makes it fail instead.

| File | Reason | Requirements | Command |
|------|--------|--------------|---------|
| `crates/server/tests/ccm_pointer_presence_test.rs` | Kryoptic AES-CCM empty-AAD round trips | Kryoptic module via PKCS11_PROXY_KRYOPTIC_MODULE; initialized token and PKCS11_PROXY_KRYOPTIC_* settings | `cargo test -p pkcs11-proxy-ng --test ccm_pointer_presence_test -- --ignored --test-threads=1` |
| `crates/server/tests/cli_hardening_test.rs` | CLI subprocess tests using SoftHSM2 | SoftHSM2 module and softhsm2-util; built workspace binaries | `cargo test -p pkcs11-proxy-ng --test cli_hardening_test -- --ignored --test-threads=1` |
| `crates/server/tests/concurrency_and_recovery_test.rs` | Multi-client and recovery tests using SoftHSM2 | SoftHSM2 module and softhsm2-util | `cargo test -p pkcs11-proxy-ng --test concurrency_and_recovery_test -- --ignored --test-threads=1` |
| `crates/server/tests/consumer_p11tool_test.rs` | GnuTLS p11tool tests using SoftHSM2 | SoftHSM2 module and softhsm2-util; GnuTLS p11tool; built workspace binaries | `cargo test -p pkcs11-proxy-ng --test consumer_p11tool_test -- --ignored --test-threads=1` |
| `crates/server/tests/consumer_pkcs11_tool_test.rs` | OpenSC pkcs11-tool tests using SoftHSM2 | SoftHSM2 module and softhsm2-util; OpenSC pkcs11-tool; built workspace binaries | `cargo test -p pkcs11-proxy-ng --test consumer_pkcs11_tool_test -- --ignored --test-threads=1` |
| `crates/server/tests/consumer_python_test.rs` | Python PyKCS11 tests using SoftHSM2 | SoftHSM2 module and softhsm2-util; python3 with PyKCS11; built workspace binaries | `cargo test -p pkcs11-proxy-ng --test consumer_python_test -- --ignored --test-threads=1` |
| `crates/server/tests/integration_test.rs` | Smoke tests using SoftHSM2 and NSS softokn | SoftHSM2 module and softhsm2-util; NSS softokn libsoftokn3.so and certutil | `cargo test -p pkcs11-proxy-ng --test integration_test softhsm_smoke_workflow -- --ignored --test-threads=1`<br>`cargo test -p pkcs11-proxy-ng --test integration_test nss_sign_recover_and_verify_recover -- --ignored --test-threads=1` |
| `crates/server/tests/kryoptic_mechanism_test.rs` | Kryoptic provider mechanism coverage | Kryoptic module via PKCS11_PROXY_KRYOPTIC_MODULE | `cargo test -p pkcs11-proxy-ng --test kryoptic_mechanism_test -- --ignored --test-threads=1` |
| `crates/server/tests/mechanism_out_gcm_iv_test.rs` | AES-GCM generated-IV output using patched SoftHSM2 | Patched libsofthsm2.so built by `scripts/build-softhsm2-generated-iv.sh`; set SOFTHSM2_GCM_IV_SIM_LIB to its path; softhsm2-util | `cargo test -p pkcs11-proxy-ng --test mechanism_out_gcm_iv_test -- --ignored --exact aes_gcm_aws_convention_iv_round_trip`<br>`cargo test -p pkcs11-proxy-ng --test mechanism_out_gcm_iv_test -- --ignored --exact aes_gcm_strict_convention_iv_round_trip` |
| `crates/server/tests/shim_c_abi_mechanism_out_test.rs` | Loaded-shim C ABI mechanism-output, C_GetMechanismInfo zero-flag, and C_WaitForSlotEvent lifecycle coverage | Built shim shared library from cargo build -p pkcs11-proxy-ng-shim or PKCS11_PROXY_SHIM_LIB; patched SoftHSM2 via SOFTHSM2_GCM_IV_SIM_LIB for the real-backend GCM IV test | `cargo build -p pkcs11-proxy-ng-shim && cargo test -p pkcs11-proxy-ng --test shim_c_abi_mechanism_out_test -- --ignored --test-threads=1` |
| `crates/server/tests/noncontract_begin_health_test.rs` | Native-oracle legacy Begin completion-health coverage | Normal and missing-message-begin oracle builds via PKCS11_PROXY_EXACT_ORACLE_LIB and PKCS11_PROXY_MISSING_BEGIN_ORACLE_LIB | `cargo test -p pkcs11-proxy-ng --test noncontract_begin_health_test -- --ignored --exact noncontract_begin_native_health_and_legacy_compatibility` and `cargo test -p pkcs11-proxy-ng --test noncontract_begin_health_test -- --ignored --exact missing_begin_reports_no_native_health` |
| `crates/server/tests/bounded_child_test.rs` | Sentinel-gated child helpers owned by bounded-harness parent controls | Linux; ignored helpers are launched only by their owning parent with scenario sentinels | `cargo test --locked -p pkcs11-proxy-ng --test bounded_child_test` |
| `crates/server/tests/exact_output_error/loaded.rs` | Loaded shim exact-output native contracts | Rust, Cargo, flock, a C linker and protoc; built native oracles and shim are managed by the runner | `python3 scripts/run-native-contracts.py --output target/native-contracts/receipt.json` |
| `crates/server/tests/exact_output_error/fix_round_one.rs` | Direct/proxy exact-output regression contracts | Rust, Cargo, flock, a C linker and protoc; built native oracles and shim are managed by the runner | `python3 scripts/run-native-contracts.py --output target/native-contracts/receipt.json` |
| `crates/server/tests/nss_mechanism_coverage_test.rs` | NSS softokn mechanism coverage | NSS softokn libsoftokn3.so and certutil | `cargo test -p pkcs11-proxy-ng --test nss_mechanism_coverage_test -- --ignored --test-threads=1` |
| `crates/server/tests/nss_object_slots_test.rs` | Objects with the same number in two NSS slots | NSS softokn libsoftokn3.so and certutil | `cargo test -p pkcs11-proxy-ng --test nss_object_slots_test -- --ignored --test-threads=1` |
| `crates/server/tests/nss_tls_mkd_mechanism_out_test.rs` | NSS softokn SSL3 master-key-derive mechanism-output coverage | NSS softokn libsoftokn3.so and certutil | `cargo test -p pkcs11-proxy-ng --test nss_tls_mkd_mechanism_out_test -- --ignored --test-threads=1` |
| `crates/server/tests/provider_matrix_test.rs` | Optional NSS and Kryoptic provider matrix smoke coverage | NSS softokn libsoftokn3.so and certutil; Kryoptic module via PKCS11_PROXY_KRYOPTIC_MODULE | `cargo test -p pkcs11-proxy-ng --test provider_matrix_test nss_softokn_smoke_suite -- --ignored --test-threads=1`<br>`cargo test -p pkcs11-proxy-ng --test provider_matrix_test kryoptic_smoke_suite -- --ignored --test-threads=1` |
| `crates/server/tests/session_sequence_test.rs` | Replayable native session lifecycle sequences | Built session lifecycle oracle via PKCS11_PROXY_SESSION_ORACLE_LIB and prebuilt session test target; follow the [bounded build/run instructions](../../../tests/ffi_oracles/session_lifecycle/README.md) | `timeout --kill-after=5s 45s flock /tmp/pkcs11-proxy-testing-feedback-cargo.lock cargo test --locked -p pkcs11-proxy-ng --test session_sequence_test -- --ignored --test-threads=1` |
| `crates/server/tests/q01_close_oracle_test.rs` | Hook-gated Q01 close-path loaded-oracle coverage (real daemon stack) | SoftHSM2 module and softhsm2-util; NSS softokn libsoftokn3.so and certutil; native-owner-test-hooks feature build | `cargo test -p pkcs11-proxy-ng --features native-owner-test-hooks --test q01_close_oracle_test -- --ignored --test-threads=1` |
| `crates/server/tests/shape_evidence_test.rs` | Shape-evidence oracle controls (attempted vs init-accepted vs native-entered vs success, with backend-admission layer discrimination) | Entry-recording oracle build via PKCS11_PROXY_ENTRY_RECORDING_ORACLE_LIB | `cargo test -p pkcs11-proxy-ng --test shape_evidence_test -- --ignored --test-threads=1` |
| `crates/server/tests/softhsm_fixture_test.rs` | SoftHSM2 fixture variant coverage | SoftHSM2 module and softhsm2-util | `cargo test -p pkcs11-proxy-ng --test softhsm_fixture_test -- --ignored --test-threads=1` |
| `crates/server/tests/template_compat_test.rs` | Template compatibility tests using SoftHSM2 | SoftHSM2 module and softhsm2-util | `cargo test -p pkcs11-proxy-ng --test template_compat_test -- --ignored --test-threads=1` |
| `crates/server/tests/test_hooks_topology_test.rs` | Hook-gated control-plane topology coverage (real daemon subprocess) | SoftHSM2 module and softhsm2-util; native-owner-test-hooks feature build; built workspace binaries | `cargo test -p pkcs11-proxy-ng --features native-owner-test-hooks --test test_hooks_topology_test -- --ignored --test-threads=1` |

The ignored `bounded_child_test.rs` helper bodies (`fixture_entry` and
`probe_entry`) are internal subprocess entries. The documented normal target
command runs their owning parent controls, which select helper entries exactly
with scenario sentinels. Do not invoke these bodies directly or include them
in the native-contract manifest.

## Environment variables for optional providers

### Legacy Begin native-oracle gate

From the standalone repository root, build the two benign fixture variants in
separate target directories, then explicitly load both. The feature removes only
the two native Begin function pointers. Neither fixture is a real cryptographic
provider; this gate tests RPC/FFI completion, pointer class, and health semantics.

```sh
cargo build --locked --manifest-path tests/ffi_oracles/exact_outputs/Cargo.toml
cargo build --locked --manifest-path tests/ffi_oracles/exact_outputs/Cargo.toml \
  --features missing-message-begin --target-dir target/missing-begin-oracle
export PKCS11_PROXY_EXACT_ORACLE_LIB="$PWD/tests/ffi_oracles/exact_outputs/target/debug/libpkcs11_exact_output_oracle.so"
export PKCS11_PROXY_MISSING_BEGIN_ORACLE_LIB="$PWD/target/missing-begin-oracle/debug/libpkcs11_exact_output_oracle.so"
for test in noncontract_begin_native_health_and_legacy_compatibility missing_begin_reports_no_native_health; do
  cargo test --locked -p pkcs11-proxy-ng --test noncontract_begin_health_test \
    -- --ignored --nocapture --exact "$test"
done
```

A process may load only one provider, so the two tests need separate processes.

### Shape-evidence entry-recording oracle gate

From the standalone repository root, build the entry-recording oracle, then
explicitly load it. The oracle returns scenario RVs verbatim while recording
native `C_EncryptInit` entries independently, and the harness counts backend
`encrypt_init` admissions separately, so the controls prove that the
server-local reject (0 admissions, 0 entries) and the backend-local reject
(1 admission, 0 entries) earn no native-entry credit even on RV equality
with a genuine native error (1 admission, 1 entry) — which itself earns
native-entry credit but not success credit. It is not a real cryptographic
provider; this gate tests the evidence taxonomy. Every oracle receipt names
its provider, shape, and operation, both counts, the disposition, and the
entry-only scope limitation explicitly.

```sh
cargo build --locked --manifest-path tests/ffi_oracles/entry_recording/Cargo.toml
PKCS11_PROXY_ENTRY_RECORDING_ORACLE_LIB="$PWD/tests/ffi_oracles/entry_recording/target/debug/libpkcs11_entry_recording_oracle.so" \
  cargo test --locked -p pkcs11-proxy-ng --test shape_evidence_test \
  -- --ignored --test-threads=1 --nocapture
```

### NSS softokn

- auto-detected when `libsoftokn3.so` is present on the system
- or override with:
  - `PKCS11_PROXY_NSS_MODULE`
  - `PKCS11_PROXY_NSS_INIT_ARGS`
- `PKCS11_PROXY_NSS_TOKEN_LABEL`
- `PKCS11_PROXY_NSS_USER_PIN`
- `PKCS11_PROXY_NSS_SO_PIN`
- `PKCS11_PROXY_NSS_INIT_TOKEN`
- `PKCS11_PROXY_NSS_EMPTY_SO_PIN`

Example initialize args for NSS softoken:

```text
configDir='sql:/path/to/nssdb' tokenDescription='test-token'
```

### Kryoptic

- `PKCS11_PROXY_KRYOPTIC_MODULE`
- `PKCS11_PROXY_KRYOPTIC_INIT_ARGS`
- `PKCS11_PROXY_KRYOPTIC_TOKEN_LABEL`
- `PKCS11_PROXY_KRYOPTIC_USER_PIN`
- `PKCS11_PROXY_KRYOPTIC_SO_PIN`
- `PKCS11_PROXY_KRYOPTIC_INIT_TOKEN`

## Shell harness

For a local parity run of the same Tier 0 checks used by CI, use:

```bash
scripts/test-matrix.sh --fast-only
```

Use:

```bash
scripts/test-matrix.sh
```

That script runs:
- fast workspace checks
- Rust tests using SoftHSM2
- optional provider suites when env vars are present
- external consumer smoke tests via `scripts/test-consumers.sh`
  - direct OpenSC `pkcs11-tool` against SoftHSM2
  - proxied `pkcs11-tool` against the shim
  - curated `pkcs11test` subset direct and proxied
  - `p11tool` listing via direct and proxied paths
  - OpenSSL certificate request via the shim with `pkcs11-provider`, or with
    `pkcs11prov` (libp11)

For real software-token backend validation without requiring host-specific
environment variables, use:

```bash
scripts/test-provider-backends.sh
```

The curated `pkcs11test` selection lives in:

```text
scripts/pkcs11test-filter.txt
```

That suite is intentionally a compatibility subset, not a full conformance
claim. `pkcs11test` is useful as independent prior tooling, but it assumes a
broader PKCS#11 v2.20 feature surface than the Phase 1 proxy currently targets.
