# Beta Support Matrix

This is the authoritative statement of what the public releases support. The
parity claim was established for `v0.1.0`; later releases carry it forward
without a new provider-matrix qualification and do not widen it. It
is intentionally narrow and evidence-backed: claims here are tied to repeatable
direct-vs-proxied validation, not to aspiration. Anything not listed as
**Supported** is out of scope for the beta support claim, even if it happens to
work.

The gateway authorization, resilience, and audit features shipped in `v0.2.0`
and later. They have unit and integration coverage, but no provenance-complete
transparency matrix, so this document makes no parity claim for them.

## Selected v0.2 boundary (implemented; candidate qualification separate)

The [native ownership contract](native-mechanism-ownership.md) qualifies live
production FFI on Linux GNU/musl x86_64/64-bit and x86/32-bit (i686), and —
via the implemented tail stretch
— on Windows x64
MSVC (`NATIVE_FFI_QUALIFIED` includes the Windows MSVC x86_64 and x86 hosts;
`crates/backend/src/ffi/native_domain.rs`). All four Linux caller/daemon
width combinations run as loaded-shim legs in
`scripts/run-cross-width-live-test.sh` (legs 1–4: 32c/64b, 64/64, 64c/32b,
32/32), with a second 32-bit provider leg in
`scripts/run-cross-width-nss32-live-test.sh` (NSS i386 softokn, 64c/32b +
32/32); nightly runs both via `scripts/run-test-tiers.sh live`, extracting
the i386 SoftHSM2 and NSS/NSPR/SQLite closures. The Windows x64 daemon plus
the Windows x64 client shim, in both interoperation directions, passed on
real Windows Server 2022 on 2026-09-16 (maintainer-retained evidence): leg A (Windows daemon +
SoftHSM2-win DLL over mTLS, driven by a Linux client), leg B (Windows shim
DLL + smoke client vs a Linux daemon, plus the `[listener.local]` rejection
negative), and leg C (BouncyHsm-win second provider, full set green).
Windows compile coverage is the per-PR Tier 0f `windows-client-llp64` job
(`cargo xwin build --target x86_64-pc-windows-msvc --all-targets`).
Still excluded: Windows GNU. Linux ARM64 is runtime-qualified
(cross-platform ubuntu-26.04-arm leg enabled, blocking). 32-bit Windows
(PE32) is qualified
at the win32 CI tier: `i686-pc-windows-msvc` build, lib suites executed
on WOW64, and a stub C provider live-loaded through `FfiBackend::load`
— the stub boundary (no production 32-bit provider runs in CI). macOS
aarch64 is runtime-qualified (T2run first green macOS leg: compare plus
backend/shim lib suites, STOP receipts included); macOS x86_64 is
load-qualified only (no CI runtime leg).
Big-endian is proven one tier below a runtime claim —
s390x build plus the QEMU suites in
[be-qemu-tier.md](be-qemu-tier.md) are green; live native FFI on BE
hosts stays excluded (s390x is not native-FFI-qualified).

v0.2 supports slot waiting only with `CKF_DONT_BLOCK`; blocking mode is local
`CKR_FUNCTION_NOT_SUPPORTED`, without polling. One supported waiter uses the
ordinary lifecycle gate. Logical clients compete for shared native per-slot
pending flags; logical Initialize does not establish an independent event
bitmap. No full native per-application event equivalence is claimed. Checked
flag/RV/slot widths and unchanged caller output on errors are mandatory.

One managed provider chain per embedding process is required, shared via Arc.
The host supplies one linked backend runtime with exclusive provider access;
unmanaged calls, another runtime copy or shared downstream aggregator aliases
are excluded. Independent chains need separate processes. Unresolved native
lifetime selects qualified raw Linux `exit_group(70)`, affecting all threads
and co-located clients without cleanup, wiping or an audit-tail guarantee.
This enforcement is implemented; candidate-bound qualification
(subprocess/topology coverage, provider parity) remains separate work.
The v0.1.0 support statement below is unchanged.

## Public v0.1.0 support

This is the support claim for the published `v0.1.0` beta: Linux
`x86_64`, over TCP with mutual TLS or a Unix-domain socket with
peer-credential authentication, against the validated providers below.
Behavior outside this matrix may work, but has not been validated to
the same standard.

| Area | Supported scope |
| --- | --- |
| SoftHSM2 | **Validated** |
| NSS softokn | **Validated** |
| Kryoptic | **Validated** |

Other providers (e.g. OpenCryptoki, TPM2, BouncyHSM) are exercised during
development but are **not** part of the beta support claim. They may work; they
are not validated to the parity bar below.

## The parity claim

> For the validated provider matrix, `pkcs11-proxy-ng` does not materially change
> observed PKCS#11 behavior compared with loading the backend module directly.

This is established by running an external PKCS#11 conformance/behavior suite
(`pkcs11-check`) twice against the same provider — once directly, once through
the proxy shim — and comparing outcomes. See
[parity-validation.md](./parity-validation.md) for the methodology and the
mismatch-triage rules.

Outcome classes compared: `passed`, `failed`, `skipped`, `xfailed`, `xpassed`,
`errors/crashes`. A mismatch is **release-blocking** unless it is proven to be
caused by test-harness/environment drift or by provider-specific behavior that is
also present without the proxy.

## Explicit non-goals for the public beta

These remain valuable but do **not** block or qualify the beta:

- General production-readiness or operational guarantees
- 32-bit and mixed-architecture support
- Provider/HSM support beyond the validated matrix
- Performance/throughput guarantees
- Plain TCP without mTLS (no public support claim; undecided)

## Known limitations

- **`C_OpenSession` Notify callbacks unsupported:** an application that
  passes a non-NULL `Notify` callback (with `pApplication`) gets a working
  session, but surrender notifications (`CKN_SURRENDER`) are never
  delivered — the proxy has no callback channel back into the application
  and opens the backend session with a NULL Notify. The shim logs a
  one-time warning per process when a non-NULL Notify is supplied; the
  returned `CK_RV` is unaffected.
- **One-time passwords need the same platform on both sides:** `C_Sign` with
  `CKM_HOTP`, `CKM_SECURID` or `CKM_ACTI` returns a `CK_OTP_SIGNATURE_INFO`, a
  structure with pointers. It works if shim and daemon are both newer than 0.4.0 and
  have the same pointer and `CK_ULONG` sizes. Otherwise `C_SignInit` fails with
  `CKR_MECHANISM_INVALID`. So do `C_SignRecoverInit` and `C_MessageSignInit`, for which
  the standard does not define these mechanisms. Verifying always works.
  `C_GetOperationState` cannot save such an operation (`CKR_STATE_UNSAVEABLE`).
- **Asynchronous sessions (`CKF_ASYNC_SESSION`):** `C_AsyncComplete` works for calls
  that return bytes, such as `C_Digest` and `C_Sign`. It fails with
  `CKR_FUNCTION_NOT_SUPPORTED` for every other call, such as those that create
  objects, wrap keys, process messages or only take input, and if shim or daemon is 0.4.0 or older.
  `C_AsyncGetID` and `C_AsyncJoin` always fail: a job cannot move to another session.
  See [native ownership](native-mechanism-ownership.md).
- **Overlapping buffers in message calls:** the shim reads all inputs before the call and
  writes all outputs after it. So it refuses a call with `CKR_MECHANISM_PARAM_INVALID` if
  a buffer that the call writes overlaps another one. Encryption in place is allowed. So
  is a tag, or any other buffer, behind the output but inside the declared output size.
- **Providers that change a raw IV in a message call:** the parameter of a message can be
  plain bytes, for example the IV of `CKM_AES_CBC`. If the provider writes to these bytes,
  the call fails with `CKR_DEVICE_ERROR` and the operation ends. PKCS#11 does not define
  such a write, and the protocol between shim and daemon has no field for it. The message
  structures of GCM, CCM and ChaCha20 are not affected: a generated IV and the tag reach
  the program.
- **Backend-crash blast radius:** multiple logical clients share a backend; a
  hard backend crash can affect co-located clients. Mitigated operationally (run
  multiple daemon instances + client reconnect); see the
  [crash-isolation runbook](../runbooks/operating-pkcs11-proxy-ng.md#4a-crash-isolation--blast-radius--run-multiple-instances).
- Error semantics follow the backend; the proxy preserves exact `CK_RV` values
  and does not normalize provider-specific error precedence. See
  [doc/error-reference.md](../error-reference.md).
- **Delayed mechanism output across Init/operation-split calls:** when a
  provider generates mechanism output (for example a random GCM IV) only after
  the `*Init` call returns, the shim delivers provider-generated output solely
  into caller memory that is live for the call carrying the mechanism pointer.
  It never writes into `*Init`-scope caller memory from a later call: the shim
  retains no Init caller pointer, so such a write would be a use-after-scope
  access to memory the caller may already have freed. Single-call operations
  that carry their own mechanism pointer (`C_WrapKey`, `C_DeriveKey`) do write
  provider mechanism output back into the live caller struct. The boundary is
  pinned by `crates/shim/src/tests/output_semantics.rs` (including a
  protected-memory use-after-scope probe) and the loaded-shim legs in
  `crates/server/tests/shim_c_abi_mechanism_out_test.rs`. Per
  [parity validation](parity-validation.md), a support claim covering a
  provider family that emits delayed mechanism output additionally requires
  direct-vs-proxied comparison evidence against such a provider; that evidence
  has not been recorded yet.

## How to report incompatibilities

Open an issue with: provider + version, the operation, the `CK_RV` observed
direct vs. proxied, and (if possible) the `pkcs11-check` direct and proxied
reports. Differences that are provider-specific (present without the proxy) are
documented as known issues rather than treated as proxy bugs.
See [mTLS setup](mtls-setup.md) for deployment details.

## Unreleased testing scope

The current tree is a testing candidate, not a public support claim. In the default
mode, `provider_mode = "single"`, use one logical
client in one trusted security domain per daemon and provider instance.
Restart the daemon and provider before switching to an independent client or
domain. Do not share an instance between mutually untrusted clients.
`[proxy] max_contexts = 1` limits admission; it does not isolate native
authentication state.

With `provider_mode = "separate"`, many clients that trust each other can use one
daemon on Linux. It has been tested with SoftHSM2, openCryptoki, Kryoptic and NSS;
that is not a support claim for them. See the [v0.4 scope](v0.4.0-scope.md).

The candidate supports `C_WaitForSlotEvent` only with `CKF_DONT_BLOCK`.
Blocking mode returns local `CKR_FUNCTION_NOT_SUPPORTED`; clients share
native per-slot pending flags. It requires one managed provider chain per
embedding process. Independent chains require separate processes. The
[native ownership contract](native-mechanism-ownership.md) gives the exact
host, lifetime, and abnormal-stop conditions.

**Client restart and token storage (known issue #27).** Client
`C_Finalize` retires the logical client context and its handle mappings
and performs best-effort session cleanup and last-holder logout. It
does not invoke the provider's native `C_Finalize`, reset its token
store, or enumerate and destroy token objects, so a subsequent
`C_Initialize` can rediscover objects retained by the same running
provider instance. For memory-store providers this differs from a
direct Finalize/Initialize cycle; client Finalize is not a
volatile-store reset or erasure boundary. Old client handles stay
invalid; applications must reopen sessions and rediscover surviving
objects. Evidence: `memory_token_object_survives_client_restart_by_design`
(mock full-stack pin); haskoki memory/SQLite lifecycle matrix still
wanted for provider-backed acceptance. The report's
`restart-memory-volatile` leg stays DIRECT-ONLY under #27's URL.

**Message-call errors with stale sessions (issue #23 defect 4,
accepted limitation).** For forwarded message requests that pass the
preceding shim, transport, authentication, and context checks, an
unmapped session returns local `CKR_SESSION_HANDLE_INVALID` by
default, before argument validation. No provider call is made and no
caller output bytes or lengths change. This follows PKCS#11 error
precedence (§5.1.7) but can differ from providers that report
`CKR_ARGUMENTS_BAD` for the same combination. With
`sanitize_inputs=true`, the covered NULL/nonzero predicates precede
session admission on the exact-output Encrypt/Decrypt/Sign/Next
paths only; dedicated message Init/Begin/Final/Verify/feed arms and
unparsable encodings stay session-first in both modes. Sanitization
protects provider availability; it does not promise complete
provider transcript parity. Evidence: the exact-path scope pin plus
the shim-through-daemon stale-session test; reporter haskoki rerun
still wanted for transcript acceptance.

## What existing platform tests show

These are historical results from specific revisions. They do not qualify the
current candidate. A build, stub load, runtime test, and provider
comparison each establish a different level of coverage.

| Platform | Historical coverage and limit |
| --- | --- |
| Linux x86_64/i686 | All four loaded-shim caller/daemon width combinations, plus NSS-i386 legs. The cross-width scripts are configured in the nightly live tier; that configuration is not a current result. |
| Linux aarch64 | A runtime comparison and a configured blocking CI leg. No native stop-fire receipt. |
| Windows x64/MSVC | Real Windows daemon/shim interoperation with SoftHSM2 and BouncyHsm in historical development runs. The separate per-PR client job compiles only. |
| Windows x86/MSVC | Build, WOW64 suites, and stub-provider live load. No production 32-bit provider qualification. |
| macOS aarch64 | Runtime comparison and backend/shim library and stop tests. |
| macOS x86_64 | Load coverage only. |
| Linux s390x | [Build and QEMU suites](be-qemu-tier.md). Live native FFI and provider parity are excluded. |

Windows GNU and live big-endian FFI are excluded. The
[musl tier](musl-tier.md) has its own build, Alpine execution, and SoftHSM2
smoke evidence; it is not a full provider comparison.

The last 30-provider comparison run finished with all provider comparisons
incomplete. New candidate-bound direct/proxy results are needed before
expanding the public claim.

## Current pooled comparison evidence

<!-- pool-evidence:begin -->
*No pooled comparison evidence recorded yet.*
<!-- pool-evidence:end -->

## Reporting an incompatibility

Open an issue with the provider and version, operation, direct and proxied
`CK_RV` values, and the direct/proxied
[pkcs11-check](https://github.com/mingulov/pkcs11-check) reports if available.
A failure also seen directly is a provider finding; a proxy-introduced
difference is investigated as a proxy defect.
