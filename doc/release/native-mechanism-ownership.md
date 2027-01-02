# Native Ownership and v0.2 FFI Contract

**Status: implemented and shipped since v0.2.0; per-release qualification
incomplete.** The acceptance records below describe historical
source revisions and environments. They do not establish provider parity or
qualify every later revision. Final acceptance requires evidence bound to the
selected candidate and the claimed target/environment.

The current candidate is a **single-logical-client testing baseline**: use one trusted
security domain per daemon and provider instance. Do not connect mutually
untrusted clients or share a daemon/provider between independent domains.
Restart the daemon and its provider instance before changing to an independent
client or security domain. `[proxy] max_contexts = 1` is an admission guardrail,
not a repair for isolation or residual native authentication state.
For many clients there is `provider_mode = "separate"`, in which each client has a
provider process of its own; everything below then applies to each of these processes.
See the [v0.4 scope](v0.4.0-scope.md).

## Supported deployment boundary

Production live FFI for v0.2 is limited to qualified targets:

- Linux GNU/musl on x86_64 (64-bit) or x86 (32-bit);
- Linux GNU/musl on aarch64 (64-bit) — cross-platform
  ubuntu-26.04-arm leg enabled, blocking (full direct-vs-proxied
  compare; stop stub compile- and review-proven, stop-fire not
  natively executed);
- Windows MSVC on x86_64 (64-bit) — tail stretch landed (T6 legs A/B/C)
  and T2run's windows-2022 compare leg green;
- Windows MSVC on x86 (32-bit) at the stub tier — T2run's win32 leg
  green (i686 build, WOW64 suites, stub C provider live-load); no
  production 32-bit provider runs in CI, so live-provider behavior past
  the stub boundary is unqualified; and
- macOS on aarch64 (64-bit) — T2run's macOS leg green (compare plus
  backend/shim lib suites, STOP child receipts included).

Excluded: Windows GNU; macOS x86_64 runtime (the code
admits it, but load-qualification only — no CI runtime leg); x32,
big-/mixed-endian, and other architectures/environments. The v0.2 tail
stretch has
landed, so Windows x64 native-provider daemon support is re-admitted
(the native-provider deferral stands only for the still-excluded hosts above); the
constructor refusal below stays in force for those hosts.
The following targets may construct a native backend. Admission does not
qualify a release: each candidate still needs provider, platform and stop
evidence for its claimed environment. The coverage below is historical:

- Linux GNU/musl x86_64 (64-bit) and x86 (32-bit): historical native width and
  stop coverage;
- Linux GNU/musl aarch64 (64-bit): historical runtime comparison, with the
  `ubuntu-26.04-arm` CI leg configured as blocking; stop-arm compile/review
  evidence exists, but native stop-fire was not executed;
- Windows MSVC x86_64 (64-bit): historical interoperation and
  Windows comparison evidence;
- Windows MSVC x86 (32-bit): historical build, WOW64 suites and stub-provider
  live load; production 32-bit provider behavior remains unqualified;
- macOS aarch64 (64-bit): historical runtime comparison, backend/shim library
  suites and stop tests; and
- macOS x86_64 (64-bit): load coverage only, with no runtime qualification.

Windows GNU, x32, big-/mixed-endian and other target configurations remain
outside the admitted native-FFI set. Constructor refusal applies before native
loading on those targets. Windows MSVC support supersedes the earlier Windows
deferral, with historical coverage limited to the tiers listed above.
All admitted targets retain the one-client and native-lifetime requirements.

Portable Windows client/shim/proto/types builds and their existing contracts
remain; a Windows client may interoperate with a qualified Linux daemon.
Portable backend trait/mock and mock-only server builds remain available.
On targets outside the admitted set, FfiBackend construction must return a
local platform-support error before loading, discovery or provider entry.
Windows compile CI and constructor-refusal/no-loader-attempt coverage are
required. Do not globally gate portable crates, remove all Windows CI, or
introduce an unsafe legacy-FFI feature or portable abort fallback.

## One provider chain per embedding process

The supported host supplies exactly one linked backend runtime instance and
grants it exclusive lifecycle/native access to one project-managed provider
chain: the selected module and all providers/dependencies it aggregates.
Every public FfiBackend constructor uses the same private reservation authority.
An independent second load fails locally even for a different module path.
Share the first backend through `Arc`; multiple logical clients and sessions
use that same native domain, lifecycle gate, waiter reservation and epoch.

Another linked backend runtime copy/version in a DSO, unmanaged provider calls,
or another aggregator sharing a downstream provider is outside this safety
contract. The runtime registry cannot detect or enforce those exclusions.
A second loader handle, alternate pathname, `RTLD_LOCAL` or separate Rust value
does not create a separate provider instance. Use separate processes for
independent chains. Direct embedders must also accept the whole-process stop
below, including its effect on unrelated application threads.

### Constructor reservation and retirement

Use a private short-held registry with metadata only, no owning `Arc`:
`Vacant(next_epoch)`, `Reserved(epoch)`, `Active(epoch)`, `Retiring(epoch)`,
`Poisoned(epoch)`. Registry state and the module lifecycle state below are
different authorities: occupancy prevents independent construction; it is not
a proof of native quiescence. Epoch allocation is checked and monotonic;
exhaustion rejects construction rather than wrapping or reusing an identity.
The registry epoch identifies a load reservation and is immutable until unload.
Within that reservation a separate checked lifecycle generation identifies each
initialization. Worker/wait/proof identities carry both; neither counter wraps.
Reinitialization advances the lifecycle generation only after complete old
generation settlement, without releasing the load reservation or permitting
another constructor. A new load after unload receives a new registry epoch.

1. Validate platform/configuration locally, then reserve `Vacant -> Reserved`
   before `Library::new`/`dlopen`, discovery, callbacks or initialization.
   Competing constructors in every occupied state return a documented local
   construction error through the constructor's `Result`, with zero loader or
   provider attempts. They do not fabricate a provider `CK_RV`.
2. Release the registry mutex immediately. Never hold it across loading,
   discovery, native calls, waits, callbacks, retirement or unload. Preallocate
   the domain shell/guard and constructor bookkeeping before exposing project
   storage to native code. Transfer the reservation into that actual common
   domain; it cannot reside only on an earlier-dropping public wrapper.
3. Publish `Active(epoch)` when construction hands out the managed backend.
   Every wrapper, native/control worker, retained frame and shutdown controller
   holds the same domain/epoch or a proven enclosing lifetime. No ownership
   cycle may keep a domain alive merely to evade final Drop.
4. A pre-native failure may roll back its reservation. Once loading/discovery
   has started, rollback requires the supported synchronous loading/discovery
   contract to establish no unresolved native user, safe dependent retirement
   and completed normal library close. An error RV or absence of Initialize
   alone does not prove constructor-created background activity has ended.
5. Invalidate the private destruction proof before initialization or any
   possible native retention attempt. Failed/unknown initialization, unwind
   after possible retention, failed Finalize or unknown unload completion never
   recycles the reservation. Retain ownership; if controlled termination cannot
   establish quiescence, use the selected abnormal stop. Reservation Drop must
   not invent Finalize, unload the library or free live native storage.
6. Handle mutex poison or inconsistent registry metadata without `unwrap`,
   replacement or treating it as Vacant: deny new loads until restart. A live
   domain remains owned and its stop/predicate needs no registry lock. Proven
   quiescent teardown may retire storage despite bookkeeping failure, but must
   leave future loading disabled.
7. After successful explicit Finalize and full settlement, remain occupied as
   `Retiring(epoch)` throughout dependent retirement and library close. Only
   the exact epoch owner may publish the next Vacant epoch after completed
   normal unload. Old library destructors, late workers and controllers cannot
   overlap a new load. Safe never-initialized rollback obeys the same retirement
   rule. Stale release or failed retirement cannot publish a reusable slot.

## Module lifecycle and native storage

The private module states are `LoadedUninitialized`, `Initializing`, `Open`,
`Draining`, `Finalizing`, `Finalized` and `Uncertain`. Initialize is exclusive;
only Open admits ordinary work. Admission checks the module state/epoch under
the same short authority that seals it. Every admitted ordinary invocation
holds lifecycle read exclusion through actual native return, validation and
settlement; session calls also hold their generation-qualified session guard.
Finalize seals admission, drains ordinary workers, then uses exclusive native
access. Its own native call runs in a tracked worker.

Retain all project-owned native graphs, actual nested/attribute buffers,
input/output cells, library and control contexts through their termination
receipts. A pointer may not be retained to a local stack cell. Park complete
frames before native entry and publish successful Init ownership infallibly
before fallible readback. Snapshot under the same guard into owned output;
snapshotting does not retire or reborrow a retained native root. Wiping/freeing
requires proof that native retention ended.

The five existing retained classic families (Encrypt, Decrypt, Digest, Sign,
Verify) keep separate owners. Dual operations retain both. Message, recovery,
VerifySignature and one-shot migration does not claim new arbitrary post-Init
retention support. The parameter of a single message call (`pParameter`), also if
it is the structure of a classic call, is a copy for that call. The daemon frees it
after the provider returned. A `CKR_PENDING` result, unknown entry or unwind after entry
keeps the complete frame and affected owners; zero running counters or empty
maps are insufficient.

`C_AsyncComplete` is implemented for the session calls that return bytes in one
output buffer: `C_Digest`, `C_Sign`, `C_Encrypt`, `C_Decrypt`, their `Final` and
`Update` calls, the recover and the dual calls. In a
session opened with `CKF_ASYNC_SESSION` the daemon gives the provider its own copy
of the input, an output buffer and a length cell that do not depend on the call.
On `CKR_PENDING` it keeps them until the provider completes the operation,
cancels it, starts the next operation of that kind, or closes the session.

No other call has this: creating or deriving keys, wrapping, message and random
calls, `C_GetOperationState`, and calls that only take input, such as
`C_DigestUpdate` and `C_Verify`. If a provider answers `CKR_PENDING` there,
`C_AsyncComplete` gives `CKR_FUNCTION_NOT_SUPPORTED`, and the buffers of the call
are gone. Do not use asynchronous sessions through the proxy with a provider that
finishes such calls later.

Normal teardown issues a private epoch-qualified destruction proof only for a
safe never-initialized/unentered loading state under the loading contract, or
successful native Finalize plus actual settlement of every ordinary/control
worker and terminal memory-retention receipts for every frame/graph. Pending,
poisoned, failed-Finalize, stale-generation and returned-but-unsettled states
cannot satisfy it. New native exposure invalidates it first. Reinitialize only
after successful old-epoch Finalize and all old work, observations, controls
and roots settle, using a new checked lifecycle generation; never reinitialize
automatically after timeout, failed Finalize or uncertainty. Registry occupancy
remains held while the same loaded chain is reused; only completed unload frees
that slot.

Explicit shutdown performs native cleanup. Final-domain Drop checks its private
proof before any dependent field can drop, without allocation, panic or waiting
on registry/lifecycle/session locks. A false predicate invokes the abnormal
stop. No initialized-but-idle shortcut, reusable public proof, implicit native
cleanup in Drop, second Finalize, leak or `mem::forget` is a substitute.
Safe ordinary pre-entry failures retain normal wiping/unwinding behavior.
Memory retirement is not proof of deletion of a persistent token object.

## Slot-event scope, precedence and output

v0.2 supports `C_WaitForSlotEvent` only with `CKF_DONT_BLOCK` set. Blocking
mode returns local `CKR_FUNCTION_NOT_SUPPORTED` before native entry, with no
caller output. Retain the exported ABI/function-list entry. This is a deliberate
capability limit relative to providers supporting blocking waits. No repeated
polling, automatic retry, rewritten flags or blocking facade is selected.

Logical clients share the one native application's per-slot pending-event
flags. A successful wait consumes a native pending flag; clients compete for
that source. Logical Initialize does not create or clear a fresh independent
per-client bitmap. There is no lossless event queue, chronological ordering or
one-delivery-per-physical-event promise. This shared-source limit remains even
for nonblocking calls and prevents full native per-application event equivalence.
Logical Finalize removes that client's context and arranges session cleanup;
it is not native module Finalize or a blocking-wait cancellation mechanism.

Backend objects outlive logical Finalize by design (issue #27, known
issue; canonical entry in the
[support matrix](beta-support-matrix.md)): teardown closes only sessions
unreferenced by live contexts plus best-effort last-holder logout — no
native provider `C_Finalize` runs on the client path (native retirement
happens only at daemon shutdown) and backend objects are never
enumerated or destroyed. A memory-store token object therefore survives
the client's Finalize/Initialize cycle through the proxy (direct
Finalize drops the memory store), exactly as SQLite-backed token
objects already persist for the daemon's lifetime. Client Finalize is
not a volatile-store reset or erasure boundary — even the same client
must not depend on it to clear token state. The v0.2 scope is one
logical client per daemon ("restart both before switching"), so no
supported deployment shares a daemon across mutually untrusting
clients. With `provider_mode = "separate"` the provider process ends with the
client, so a memory store ends with it, too. Locked by
`memory_token_object_survives_client_restart_by_design`.

The following ordering is mandatory. Existing transport authentication,
authenticated ownership, quota and logical-context checks remain ahead of
backend capability results; they cannot be bypassed to reveal module state.

| Boundary / ordered check | Result; provider attempts |
| --- | --- |
| Shim `pSlot == NULL` or `pReserved != NULL` | Local `CKR_ARGUMENTS_BAD`, even before shim initialization; no RPC/native entry. |
| Valid pointer classes, uninitialized shim | Local `CKR_CRYPTOKI_NOT_INITIALIZED`; no RPC. |
| Absent server logical context | `CKR_CRYPTOKI_NOT_INITIALIZED`; no backend entry. Wrong authenticated owner retains its existing transport rejection. |
| Module LoadedUninitialized, Initializing, Draining, Finalizing or Finalized | Local `CKR_CRYPTOKI_NOT_INITIALIZED`; zero native attempts. |
| Module Uncertain | Local `CKR_DEVICE_ERROR`; zero native attempts. |
| Open, flags do not fit native `CK_FLAGS` | Checked `narrow_wire_ulong` failure: local `CKR_FUNCTION_FAILED`; zero native attempts. |
| Open, representable flags, DONT_BLOCK clear | Local `CKR_FUNCTION_NOT_SUPPORTED`, even if a supported waiter is busy; zero native attempts. |
| Open, representable DONT_BLOCK, waiter already reserved | Local `CKR_FUNCTION_FAILED`; zero native attempts. |
| Open, representable DONT_BLOCK, sole reservation acquired | One native invocation preserving every original flag bit, or existing missing-function refusal with no native entry. |

Thus lifecycle precedes width, width precedes mode, and mode precedes contention.
On an Open i686 backend `2^32` and `2^32 | CKF_DONT_BLOCK` fail narrowing;
`0` is unsupported. Sealed state refuses either before narrowing; busy state
does not override narrowing. A representable unknown flag bit is forwarded
unchanged with DONT_BLOCK, leaving the provider to determine its result.
The service must enforce the same mode boundary for older clients and custom
backends; direct FfiBackend calls also use the native-width check. Service
admission and the FFI check must preserve this ordering, not introduce an early
service mode refusal that masks native-width or module-state errors.

One domain-owned waiter record holds a checked wait ID/epoch, original flags,
preallocated native output cell, module ownership and completion observation.
Its states are Reserved, NativeCallCommitted, Returned and Settled. Acquire
ordinary lifecycle access before reservation and retain it through settlement,
including after RPC cancellation/timeout. Hold the sole waiter reservation
until settlement too. A short record mutex is never held while waiting for a
native call or lifecycle drain.

Admission and seal have one linearization point. If seal wins before admission,
refuse with zero native entry. If admission wins, even a worker preempted just
before C keeps ordinary exclusion through actual completion; Finalize cannot
overtake it. No native wait overlaps native Finalize. A wrapper commitment is
not proof of provider enrollment, and this design does not rely on the OASIS
exception for a thread already blocking in Wait. A provider ignoring DONT_BLOCK
may hang; retain its frame/gate and let the independent grace controller stop
the process without calling Finalize over it.

Check response RV against caller `CK_RV` before returning it; check an authorized
successful virtual slot against caller `CK_SLOT_ID` before writing `pSlot`.
Unrepresentable RV or successful slot produces local `CKR_FUNCTION_FAILED` and
leaves `pSlot` unchanged. Never truncate a nonzero wide error into `CKR_OK`.
Preserve the original provider RV in the completion observation. Representable
provider errors pass through unchanged. NO_EVENT, any error, local refusal or
width failure writes no caller slot, even if the fixture changed its native
output cell. Slot zero may be valid; a protobuf error's zero slot is not a write
instruction. Do not read an output-only caller buffer to preserve its canary.

Unmapped or policy-suppressed events retain `CKR_NO_EVENT`. Native authorization
follow-up must acquire ordinary admission too. If an otherwise successful wait
needs a native policy query after seal, return local NOT_INITIALIZED with no
slot output and retain the wait's actual OK observation; issue no late query.
An already safely authorized/mapped result may publish without another native
call. A disappeared context gets NOT_INITIALIZED. Native success does not
guarantee event delivery; timeout response and actual completion remain distinct.

## Abnormal native-lifetime stop

The private `native_stop::abnormal_stop_native_lifetime(reason) -> !` uses
a direct, return-aware `exit_group(70)` loop on admitted Linux targets.
Windows and macOS use the platform-specific arms described below.
It applies both when controlled shutdown cannot establish native quiescence
and when the final native owner lacks its proof. It is unconditional native
lifetime protection, not an opt-in gateway capability. Grace/stuck settings
control proactive stopping; disabling them never permits unsafe final Drop.
The release panic strategy remains unwinding everywhere else.

The Linux instruction contract is:

| Linux target ABI | One raw attempt |
| --- | --- |
| x86_64 / 64-bit pointers, GNU or musl | `syscall`, number 231 in RAX, status 70 in RDI; RAX is return-clobbered, RCX and R11 are clobbered; `nostack` is permitted. |
| x86 / 32-bit pointers (i686), GNU or musl | `int 0x80`, number 252 in EAX; save EBX, move status 70 from ECX into EBX, then restore EBX on hypothetical return, with balanced push/pop preserving PIC use. No `nostack`. |
| aarch64 / 64-bit pointers, GNU or musl | `svc #0`, number 94 in X8, status 70 in X0; X0 is return-clobbered, X8 is clobbered; `nostack` is permitted. |

All three stubs model a possible return, preserve required registers/stack and
default assembly memory effects, and return to the outer retry loop. No
`noreturn` asm option, `pure`, `nomem`, `readonly`, `unreachable_unchecked`,
libc call, abort instruction or signal fallback is permitted. A returning or
intercepted syscall never reaches caller fallthrough or dependent destruction.
The loop is containment on return, not proof of termination under a denied
syscall. Bind constants to reviewed Linux UAPI and review final linked code,
including debug/release/MSRV and LTO configuration, before qualification.

The stop initiates no Rust unwind, panic hook, user-space destructor, C exit
handler, ELF finalizer, native Finalize/session cleanup, provider callback,
logging, formatting, allocation, wiping or flush. It is not normal process
exit through libc/std, nor raw thread-only Linux `exit`. The predicate and
stop must not wait for a constructor, native/session/lifecycle lock, worker
pool or stalled runtime. An independent shutdown deadline controller must
remain able to stop a stuck native call or stuck Finalize worker.

### Environment and operational limits

Every possible invoking thread, including after later-installed filters, must
be allowed to execute its architecture's actual `exit_group(70)`. Strict
seccomp is unsupported. Errno denial, SIGSYS handlers, thread-only killing,
tracing, syscall emulation or user notification do not satisfy that contract.
`Seccomp: 2` and a startup child probe do not prove future per-thread permission.
No protection is promised against a hostile in-process provider changing code,
memory, stacks, signal state or thread policy, nor external forced exec or
kernel failure. This is not a general signal-handler-safe shutdown API.

When allowed and completed, the kernel ends the calling thread group with
ordinary exit status 70; this is not SIGABRT. A concurrent fatal signal/exit
may win the observed status. The path initiates no signal handler but cannot
stop callbacks or unrelated handlers already running before group exit takes
effect. Scheduling, kernel resource release, device drivers and uninterruptible
tasks prevent a strict wall-clock disappearance bound. Kernel cleanup and
external HSM operations may have effects after user-space work ends.

Supervise the actual daemon and propagate its status through entrypoints.
systemd `Restart=on-failure` or `always` can cover exit 70;
`on-abnormal`/`on-abort` alone do not. Success/restart-prevention settings,
rate limits and explicit operator stops can prevent restart. Docker likewise
requires an appropriate policy; restart is not promised after manual stops.
PID-namespace init termination affects the container's other processes; global
host init is outside this deployment contract. Use separate daemons to limit
cross-client failure impact.

No wiping, complete audit tail, provider cleanup, token deletion or global
core-dump suppression is promised. No audit flush or diagnostic work may delay
the mandatory stop; an earlier metadata notice is best effort and status 70 is
the selected terminal status channel. This path does not intentionally trigger
a core, but other signals, crash paths, tracing and system collectors remain.
`RLIMIT_CORE=0` alone does not disable piped core collectors. Operators own the
complete dump/storage/inspection policy; see [privacy.md](privacy.md). The
stop cannot retroactively prevent destructors that ran before its guard, so
placement and pre-entry publication are part of the implementation proof.

### Windows abnormal-stop contract

On admitted Windows targets (MSVC, x86_64 with 64-bit pointers or x86 with
32-bit pointers — the Windows leg of `NATIVE_FFI_QUALIFIED`), the
backstop's one raw attempt is
`TerminateProcess(GetCurrentProcess(), 70)` via a hand-declared
`#[link(name = "kernel32")] unsafe extern "system"` block with
`type HANDLE = *mut c_void` (no new crate; see the Windows `mod arch`
arm in `crates/backend/src/ffi/native_stop.rs`), followed by a modeled
non-return spin: `TerminateProcess` never returns on success, and a
hypothetical return must spin rather than fall through to dependent
destruction. This is the faithful `exit_group` analog: whole-process,
immediate, with no DLL detach routines, C exit handlers, or Rust
destructors running, and it preserves status 70 for supervisor
`Restart=on-failure` handling with identical receipt criteria. `abort()`
is excluded: it risks provider-handler interference and
loses the 70 channel (SIGABRT/abnormal instead of a plain exit status),
so `on-abnormal`/`on-abort`-only supervision would be required instead
of `on-failure`.

This arm has a weaker contract than the Linux raw syscall. No seccomp or
per-thread permission model applies on Windows. It performs no memory wiping,
audit flush or core-dump suppression, and changes no WER policy. Status 70 is
the terminal status channel; no audit tail is promised. The shutdown-deadline
controller and final-owner guard remain lock-free, with no registry or
lifecycle waits; only the raw attempt differs.

Receipt criteria (supervisor side, no in-process observation): the
process dies (reaped, no lingering threads); no hang (a supervisor
timeout bounds the stop); exit-70 evidence is captured from the
supervisor side (exit code 70 observed by the parent via wait status).

### macOS abnormal-stop contract

On admitted macOS targets (aarch64 or x86_64 with 64-bit pointers — the macOS
leg of `NATIVE_FFI_QUALIFIED`), the backstop's one raw attempt is
libSystem `_exit(70)` via a hand-declared `unsafe extern "C"` block (no
new crate; see the macOS `mod arch` arm in
`crates/backend/src/ffi/native_stop.rs`). The call diverges (`__dead2`):
a return is unrepresentable, so no spin loop is needed — the Windows
arm's trailing `loop {}` exists only because `TerminateProcess` returns
`BOOL`. This is the faithful `exit_group` analog macOS allows:
whole-process, immediate, with no atexit handlers, stdio flush,
dyld-registered terminators, or Rust destructors running, and it
preserves status 70 for supervisor handling with identical receipt
criteria. Raw macOS syscalls are excluded because they have no stable ABI;
libSystem is the stable interface. `std::process::exit` is excluded because
it runs atexit handlers and flushes stdio; `abort()` loses the status-70 channel.

This arm has a weaker contract than the Linux raw syscall: it traverses
libSystem userspace, which a hostile in-process provider could interpose.
No seccomp or per-thread permission model applies on macOS. It performs no
memory wiping, audit flush or core-dump suppression. Status 70 is the terminal
status channel; no audit tail is promised. The shutdown-deadline controller
and final-owner guard remain lock-free, with no registry or lifecycle waits;
only the raw attempt differs.

The stub runs only in re-spawned children during tests: running it in the
unit-test process would end the runner. STOP-C1 and the S8 controller-deadline
child tests assert normal exit 70, no signal/core, pipe EOF, and reaping.
They are `cfg(unix)` and compile on macOS.

Historical runtime evidence covers aarch64: the macOS leg built the backend and
shim crates and passed the STOP-C1/S8 child tests in the backend library suite.
The x86_64 target has load coverage only; there is no `macos-15-intel` runtime
leg. Neither record qualifies a later candidate without fresh evidence.

Receipt criteria (supervisor side, no in-process observation): the
process dies (reaped, no lingering threads); no hang (a supervisor
timeout bounds the stop); exit-70 evidence is captured from the
supervisor side (exit code 70 observed by the parent via wait status).

### Controller and guard on unqualified targets

Where no stop arm exists, the final-owner guard cfg-compiles out and
the `Drop` body keeps the poison path (retain ownership, deny new loads
until restart). The fallback `unimplemented!()` in `native_stop.rs` has
no production path to it: `check_native_platform` refuses construction
before any deadline can arm. Its only reachability is test-only
unmanaged backends arming an expired deadline, in which case the
controller thread panics loudly on the fallback. That panic is
contained to the controller thread (the default hook prints, the thread
unwinds to its start; no FFI crossing, no UB); the process survives
with the deadline unenforced — the same best-effort posture as a
controller spawn failure.

The stop arms cover exactly the admitted native-construction set. The code
names this set `NATIVE_FFI_QUALIFIED`; that constant records target admission,
not release qualification. Its complement is:

- Linux with a non-GNU/musl `target_env` (any arch), or with an
  arch/width outside x86_64-64/x86-32/aarch64-64 — s390x, riscv64, ... (the
  s390x BE tier stays load-refused; live-BE-FFI remains BLOCKED-scope);
- Windows with a non-MSVC `target_env`, or with an arch/width outside
  x86_64-64/x86-32 (notably aarch64 Windows);
- macOS with an arch outside aarch64/x86_64 or non-64-bit pointers (no
  such Rust target in practice);
- every other `target_os`.

## Daemon shutdown coordination (T10 design)

This section is the exact integration design for bounded complete
shutdown. It was ACCEPTED by an independent native-ownership reviewer
before any stop-API change (T10 gate 1; verdict recorded 2026-09-22
after two CHANGES_REQUESTED rounds, all findings resolved against code
reality). Implementation: the shutdown coordinator in the server
binary (`main.rs`, factored for testing), `finalize_with_grace` on the
backend trait, and `crates/server/tests/shutdown_lifetime_test.rs`.

### Authority: who requests, who owns

- The shutdown coordinator OWNS eviction cancellation/join, listener
  drain, audit-flush completion and native retirement sequencing. It
  requests stop; it never claims native quiescence.
- The native domain (FFI lifecycle + seal/drain + shutdown-deadline
  controller + final-owner guard) OWNS native state and is the SOLE
## Daemon shutdown coordination

The coordinator in `crates/server/src/server/shutdown.rs` sequences shutdown
through the backend trait's `finalize_with_grace` method. Child tests live in
`crates/server/tests/shutdown_lifetime_test.rs`. The design received independent
native-ownership review on 2026-09-22.

### Authority: who requests, who owns

- The shutdown coordinator owns eviction cancellation/join, listener
  drain, audit-flush completion and native retirement sequencing. It
  requests stop; it never claims native quiescence.
- The native domain (FFI lifecycle + seal/drain + shutdown-deadline
  controller + final-owner guard) owns native state and is the sole
  authority for native retirement. Only its deadline-enforcement
  family may end the process over outstanding native work, and only
  through the reviewed raw arm (`abnormal_stop_native_lifetime`,
  status 70) on qualified targets: three logical callers at four
  sites — the final-owner guard (two `Drop` legs in `loading.rs`),
  the shutdown-deadline controller (`native_stop.rs`), and the seal
  arm-1 suicide (`native_domain.rs` `begin_finalize_with_deadline`).
  This design
  adds NO callers. No server path may `std::process::exit`, return
  past unresolved native work, or finalize "anyway".
- Ordinary graceful errors (listener error, audit-flush failure,
  eviction overrun, backend `C_Finalize` error return) and unresolved
  native-lifetime stops are DISTINCT outcomes with distinct statuses
  No other caller is permitted. No server path may `std::process::exit`, return
  past unresolved native work, or finalize "anyway".
- Ordinary graceful errors (listener error, audit-flush failure,
  eviction overrun, backend `C_Finalize` error return) and unresolved
  native-lifetime stops have distinct statuses
  (table below). A graceful error never triggers the raw arm; an
  unresolved native stop never runs destructors, logging, allocation,
  flushing or wiping after commitment.

### The single overall deadline

One absolute deadline bounds the whole post-signal shutdown:
`D = signal receipt + proxy.shutdown_grace_secs` (default 30s; the knob
keeps its name but now budgets the ENTIRE shutdown, not just the
listener drain — `config.rs` docs and k8s guidance are updated at
implementation). Phases run in order, each awaiting at most
`D - now` (saturating; an exhausted budget means phases 1–3 are
skipped/abandoned immediately, never granted a fresh grace):

1. Listener drain (existing `serve_with_grace`, now passed the
   remaining budget instead of the full knob). On expiry the serve
   futures drop, aborting in-flight connections; detached backend
`D = signal receipt + proxy.shutdown_grace_secs` (default 30s). This budget
covers the entire shutdown. Phases run in order, each awaiting at most
`D - now` (saturating; an exhausted budget means phases 1–3 are
skipped/abandoned immediately, never granted a fresh grace):

1. Listener drain (`serve_with_grace`) within the remaining budget. On expiry
   the serve futures drop, aborting in-flight connections; detached backend
   workers keep their admission guards.
2. Eviction stop: cancel new ticks (watch/cancellation channel), then
   join the retained task within the remaining budget. Cancellation
   never cancels an already-running native call; a joining tick is
   itself bounded (per-call teardown timeouts). On join expiry the
   coordinator proceeds; the still-running tick's workers hold their
   guards into phase 4's seal/drain.
3. Audit completion within the remaining budget: `drop(svc)` first
   to release the service's sender (no handler can emit past this
   point), then bounded audit completion — flush (ack-based, works
   on the open channel), abort the checkpoint timer task (its
   `AbortHandle` is retained at spawn), drop the coordinator's sink,
   and join the retained writer thread. The writer exits only on
   channel close, so all three sender releases precede the join; on
   flush/join expiry (or flush error) the coordinator logs and
   proceeds: no complete audit tail is promised on this path (same
   non-claim as the abnormal path), and a lost tail never blocks
   native retirement. In-flight handlers are already gone (phase 1
   drained or aborted them with their sender clones), so no emitter
   can wedge the close.
4. Native retirement: ALWAYS runs, never skipped (skipping it would
   return past unresolved native work — forbidden above).
   `backend.finalize_with_grace(remaining)` on a blocking worker,
   attempted ONCE (no retry: a failed attempt proves nothing and a
4. Native retirement always runs, even with no budget left: skipping it would
   return past unresolved native work.
   `backend.finalize_with_grace(remaining)` on a blocking worker,
   attempted once (no retry: a failed attempt proves nothing and a
   retry would re-enter an uncertain incarnation). The FFI override
   arms the shutdown-deadline controller with exactly the saturating
   `remaining` and seals through a deadline-parameterized
   `begin_finalize_with_deadline(now + remaining)` (the fixed-30s
   `begin_finalize()` arm-1 read stays for direct `finalize()`
   callers only), then runs seal/drain and the exclusive native
   `C_Finalize`. Unresolved work routes through the existing
   seal/drain/deadline authority — never "finalize anyway". At ~0
   remaining the arm is hair-trigger (likely immediate 70 on
   remaining the arm can fire immediately (likely exit 70 on
   qualified targets); at exact 0 a benign race decides between an
   instant orderly return and 70 — both honest, since the budget is
   exhausted either way.

No general stop callback is exposed. The only new surface is the grace
parameter on the existing finalize path plus one pure predicate (see
Target qualification); the stop predicate (deadline expiry with
outstanding work) stays inside the native controller, and
`abnormal_stop_native_lifetime` keeps its existing callers (no additions).
No general stop callback is exposed. The finalize path takes a grace parameter
and exposes one pure predicate (see Target qualification). The stop predicate
— deadline expiry with outstanding work — stays inside the native controller.

### How the independent deadlines remain live

- The native controller arm (phase 4) is the enforcement mechanism
  for the tail of the overall deadline on qualified targets: at `D`
  with native work outstanding, the controller — not the coordinator
  — ends the process via the raw arm. The coordinator awaits the
  finalize worker WITHOUT its own timeout there; the worker either
  returns (orderly) or the process dies (70). After the overall
  deadline expires with native outstanding, the coordinator performs
  no logging, allocation, flushing or destructors — it only awaits
  death, so the "final stop performs nothing" rule holds end to end.
  Boundedness holds modulo controller-spawn success (pre-existing
  best-effort posture: if the controller thread failed to spawn, the
  no-timeout await can hang past `D`; the seal arm-1 local check
  covers only its own spin).
- The per-call request timeouts, teardown timeouts and the seal/drain
  spin-then-block discipline are unchanged and stay live underneath:
  they bound every phase except a truly stuck provider, which only
  the controller can bound. The seal's arm-1 local suicide on the
  coordinator path uses the same parameterized deadline
  (`begin_finalize_with_deadline`): the implementation computes ONE
  absolute `Instant` for the seal and passes the same `grace` to the
  controller arm (which re-samples its own clock at arm time), so
  arm-1 and the controller agree on `D` within scheduling jitter.
- `PKCS11_PROXY_NATIVE_STOP_GRACE_MS` still overrides only the
  proactive (direct-`finalize()`: fixed arm + fixed arm-1 read) path,
  never the coordinator-driven arm (controller arm and seal deadline
  both come from `remaining`) and never the final-owner guard.

### Stuck-call path

The eviction loop's `max_stuck_backend_calls` trip no longer calls
`std::process::exit` (which runs atexit handlers and flushes stdio).
Instead it requests coordinator shutdown immediately (same channel as
the OS signal, with the stuck reason recorded) and the eviction task
The eviction loop's `max_stuck_backend_calls` trip requests coordinator
shutdown immediately (same channel as the OS signal, with the stuck reason
recorded) and the eviction task
returns. The coordinator then runs phases 1–4: a wedged native call
drains through seal into the controller arm and ends 70 on qualified
targets; settled work finalizes orderly. The pre-commit stuck warning
log is retained; nothing runs after abnormal-stop commitment.
Operators note: a stuck trip now takes up to the full remaining grace
to resolve (lifecycle stop) instead of exiting immediately — bounded,
supervised, and status-preserving (70 still means native-lifetime).
A stuck trip can take the full remaining grace to resolve; status 70 still
identifies an abnormal native-lifetime stop.

### Target qualification

The coordinator branches the finalize wait on one backend predicate,
`finalize_is_natively_bounded()` (trait default `false`; FFI override
returns `NATIVE_STOP_QUALIFIED`, pin-tested to cover exactly the load-
qualified set; mock/test backends keep the default):
returns `NATIVE_STOP_QUALIFIED`, pin-tested to cover exactly the admitted
native-construction set; mock/test backends keep the default):

| Backend / target | Phase-4 wait | Unresolved outcome |
| --- | --- | --- |
| FFI on a stop arm (`NATIVE_STOP_QUALIFIED`) | Await worker, no coordinator timeout; native arm = remaining | Raw `exit_group(70)`/`_exit(70)`/`TerminateProcess(70)` by the controller; no destructor/log/flush after commitment. Worker panic/`JoinError` on this await → coordinator returns → final-owner guard backstop fires 70 (reliable: a panicked finalize implies poison or initialized-without-fresh-finalize, both `Poison`) |
| FFI off every stop arm | `timeout(remaining)` around the worker | Timeout/error/`JoinError` → coordinator error → bounded runtime shutdown (below) → exit 2; backend drop takes the poison path (retain ownership, deny reloads) if dropped — a still-stuck worker `Arc` is leaked at runtime shutdown and the process exits regardless. NO new stop claim: no raw arm is added for these targets |
| Mock/test backends (no native work) | `timeout(remaining)`; a wedged mock finalize (test hook) yields coordinator error → exit 2 | Coordinator error only on wedge/timeout; exit 2 |

Suggested-but-REJECTED alternative: a server-side unconditional
timeout around finalize plus a raw-stop fallback in the server. It
would duplicate the stop predicate outside native authority and need a
general stop callback — both forbidden by this contract.

### Runtime-shutdown ownership

`async_main` returning does NOT prove process exit: tokio's
The server must not wrap finalize in an unconditional timeout with its own
raw-stop fallback: that would duplicate the stop predicate outside native
authority and require a forbidden general stop callback.

### Runtime-shutdown ownership

Returning from `async_main` does not prove process exit: tokio's
`Runtime::Drop` waits forever for blocking threads (tokio 1.50.0 per
`Cargo.lock`; `runtime.rs` module docs: "The `Drop` implementation
waits forever"; `BlockingPool::drop` joins with no timeout). A wedged
audit writer or a stuck native worker would pin process teardown.
Therefore `main` shuts the runtime down explicitly with
`shutdown_timeout(SHUTDOWN_RUNTIME_TIMEOUT)` pinned at 10s — an
additive bounded tail AFTER `D`, not a phase budget: it must cover
healthy worker-shutdown + writer close-flush latency (normally
milliseconds; child tests assert prompt exit far below it), and on
expiry the stuck thread is leaked per tokio semantics and the process
exits. Total process-exit bound on non-abnormal paths: `D + 10s`
(+ kernel/driver tail, per the no-strict-bound rule above).
Order at teardown: coordinator completes → `async_main` locals drop
→ bounded runtime shutdown → process exit with the coordinator's
status. The backend drop is a final-owner guard backstop, not a path:
on a qualified target it fires 70 if the coordinator ever returned
with unproven retirement (worker `JoinError`, or a bug); in-flight
`Arc`s (eviction task after join expiry, finalize worker abandoned on
the non-bounded path) may defer that drop onto a scheduler worker
during runtime shutdown — or leak it, in which case the process still
exits. The audit timer task is aborted explicitly in phase 3 (retained
`AbortHandle`); if phase 3 was skipped or its abort failed, the
scheduler close during `shutdown_timeout` still drops the timer, so
the writer observes channel close inside that window — only a
genuinely stuck writer outlives it and gets leaked.

### Exit-status table

| Outcome | Status |
| --- | --- |
| Orderly shutdown (drain/eviction/flush/finalize complete; flush may have logged a bounded error) | 0 |
| `C_Finalize` error return, mock/test backends (no native uncertainty: the scripted error returns without state change and the child exits) | 1 (existing `C_Finalize failed` error propagation) |
| `C_Finalize` error return, qualified FFI: the failure proves nothing (incarnation uncertain, `abandon_finalize`), so `retirement_decision` is `Poison` and the final-owner guard stop-fires during unwind — a DESIGNED 70 path with the same no-post-commitment-marker proofs, not an accident | 70 (raw arm; supervisor `Restart=on-failure`) |
| Listener bind/serve error, config error | 1 (unchanged) |
| Coordinator error: phase-4 timeout/error/`JoinError` on a non-natively-bounded backend, or unrecoverable coordinator failure | 2 (via `main() -> ExitCode` mapping — never `std::process::exit`, which would run atexit handlers and flush stdio) |
| Abnormal native-lifetime stop (qualified targets): overall deadline expired with native outstanding, or final-owner guard unproven | 70 (raw arm; supervisor `Restart=on-failure`) |

`main()` returns `ExitCode` over a three-variant error enum:
`Startup` (config/load/bind/serve errors) → 1,
`Finalize(CkRv)` (provider error return on a backend without native
uncertainty) → 1, `Coordinator` (phase-4 timeout/`JoinError` on a
non-natively-bounded backend, or unrecoverable coordinator failure) →
2 (`Termination` runs no atexit handlers beyond normal main-return
teardown — unlike `std::process::exit`, which is forbidden here).
Mock/test hooks needed for the matrix: `set_next_finalize_outcome`
(one-shot finalize result, checked before any state change, mirroring
`set_next_wait_outcome`) and `inject_finalize_park` /
`release_finalize` (gate the mock finalize worker; the parked worker
is a child-contained leak on the exit-2 path).

### Test plan (`shutdown_lifetime_test.rs`)
### Child scenarios (`shutdown_lifetime_test.rs`)

Parent-watched child scenarios (re-spawned test binary, marker files
+ pipes, bounded parent waits, child killed on parent failure; no
immortal blocking task stays in the test runner):

- `normal`: real coordinator + audit sink (temp dir, signer) + mock
  backend; SIGTERM-equivalent → exit 0; audit flushed exactly once
  (checkpoint present, no duplicate final markers); backend finalized
  exactly once; no stuck/wedged threads (prompt exit proves the
  runtime-shutdown ordering).
- `wedge_audit`: writer parked on flush (test hook) → bounded flush
  expiry → finalize still runs once → exit 0 with the flush error
  logged; process exits within the overall budget (proves the flush
  bound + runtime-shutdown leak path).
- `wedge_native_call`: FFI backend with a parked native call, overall
  budget short → seal/drain cannot complete → controller fires →
  exit 70; marker proof of NO native `C_Finalize` entry over the
  outstanding call and NO provider finalizer/destructor markers after
  commitment.
- `wedge_native_finalize`: FFI backend whose `C_Finalize` parks →
  exit 70 within budget + controller tail; same no-entry/no-marker
  proofs for post-commitment work.
- `wedge_eviction` (mock): teardown call parked past the remaining
  budget → join expiry → coordinator proceeds; phase 4 finds an
  exhausted budget → exact exit 2. Exactly one close attempt (no
  runaway re-ticking). Cancellation responsiveness itself is a fast
  lib unit test (`spawn_eviction_task` + cancel → prompt task end).
- `wedge_eviction_ffi`: teardown close parked NATIVELY (guard held)
  → same join expiry → qualified phase-4 seal cannot drain → exact
  exit 70 with NO native Finalize entry (unqualified → exit 2).
- `wedge_mock_finalize`: mock finalize parked (test hook) past the
  remaining budget → phase-4 `timeout(remaining)` expires →
  coordinator error → exact exit 2; bounded exit well under the
  parent backstop; no runner-stranded tasks (the wedge lives in the
  child, leaked at its runtime shutdown).
- `failed_finalize_mock`: mock `C_Finalize` returns an error RV →
  recorded, retired, exact exit 1.
- `failed_finalize_ffi`: FFI `C_Finalize` returns an error RV →
  incarnation uncertain → final-owner guard stop-fires during unwind
  → exact exit 70 with the same no-post-commitment-marker proofs as
  the wedge cases (qualified targets; on unqualified targets the
  poison path yields exit 1 — asserted per-target).
- `stuck_trip`: stuck counter over the limit → coordinator shutdown
  requested (no direct exit) → exact status per branch (0 settled /
  70 natively stuck on qualified targets).

Each abnormal case asserts the EXACT status (70 vs 0/1/2), pipe EOF +
reaping, and absence of post-commitment provider markers.

## Required acceptance evidence

Historical acceptance records and their source revisions are in the
[ownership inventory](native-ownership-inventory.md#historical-acceptance-records).
New runs must use synthetic canaries, deterministic gates, actual production
owner paths, and immutable binaries built from the same source. Retain binary hashes,
ELF widths, commands, test counts, toolchains, environment details, and child
wait/marker results.

The required cases are:

- Constructor races/second loads: identical, relative, symlink, hardlink and
  genuinely different paths; Reserved/Active/Retiring contention; no second
  loader/discovery/Initialize attempt, including while Finalize is held.
  Arc clones share the domain. Test safe pre-entry rollback, proven discovery
  failure unload before reuse, fresh-epoch reload, stale-release rejection,
  epoch exhaustion, mutex poison, unknown initialization and failed Finalize.
  Uncertain paths cannot unload or reopen construction. Singleton tests do not
  prove cross-DSO enforcement.
- Wait direct-backend, gRPC and actual loaded-shim cases: every pairwise
  precedence conflict; `0`, DONT_BLOCK, DONT_BLOCK plus a representable unknown
  bit, `2^32`, `2^32 | DONT_BLOCK`; successful slot zero, wide slot/RV, NO_EVENT
  with modified native output and a sentinel provider error. Check original
  bits, exact native counts, output canaries, local origin/provider observations
  and policy output. Seal before admission, after admission before C, inside C
  and after return before settlement; no Finalize overlap. Abort/timeout keeps
  the ordinary owner; no policy query crosses seal; stale epochs cannot enter.
- All four Linux caller/daemon pairs: x86_64/x86_64, i686/i686,
  i686/x86_64 and x86_64/i686. Launch a matching-width daemon with the oracle
  loaded in that process and a private feature-enabled control channel; do not
  load a separate oracle in the caller to pretend to control the daemon.
  A normal production build has no test hook/listener. Cross-compilation,
  simulated widths or backend-only tests do not replace loaded-shim receipts.
- Stop child tests from main and nonleader worker: multiple live threads,
  normal exit 70, no signal/core wait status, pipe closure and process reaping.
  Test actual never-initialized/quiescent normal Drop and abnormal final-owner
  cases: retained/poisoned/pending graphs, unknown entry, failed Finalize,
  returned-but-unsettled work, proof invalidation and a gated DONT_BLOCK waiter.
  A fixture hang under DONT_BLOCK is fault injection, not provider qualification.
- Absent Rust stack/domain/TLS Drop, panic hook, C atexit/on-exit where
  available, ELF unload, provider Finalize and callback markers on stop.
  Positive normal-drop/join/finalize/unload/exit controls must prove each marker
  works. A stuck native call and stuck Finalize cannot block the independent
  stop controller. Track prior Finalize count so no extra cleanup is measurable.
- A returning SIGABRT-handler control, actual wait status and recorded core
  policy; no host sysctl changes. Controlled seccomp errno-denial negatives must
  never fall through to Drop, but require external parent termination and are
  labeled unsupported-environment failures of the termination guarantee.
- Exact debug/release/MSRV code-generation and final-link review plus native
  x86_64 and i686 execution for the release's GNU/musl variants. Static assembly
  probes are not native receipts. Native provider neighbors/parity classify
  blocking Wait as excluded scope and separately qualify nonblocking events;
  crypto-only success or a provider's own unsupported Wait proves no event path.

The full per-variant/consumer ownership inventory
(`doc/release/native-ownership-inventory.md`), associated exact-output
effects (`exact_output_contract_tests`, `retained_owner_contract_tests`,
loaded `exact_output_error_test` 15/15), created-object cleanup
(`object_cleanup`, retained-owner contracts) and cancellation/retirement
tests (cancel/fence retirement suites, server close taxonomy) are
covered by those historical receipts.
Independent review remains required. Those receipts did not accept the common
owner repair, async completion, later lifecycle/privacy/budget integration,
Windows native loading or a release; later platform evidence has the limited
scope described above.
