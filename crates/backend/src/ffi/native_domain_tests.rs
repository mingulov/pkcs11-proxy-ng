// W1-L12-03: test diagnostics (skip notices, progress, summaries) go to
// stderr by design; the workspace lint table denies this sink elsewhere.
#![allow(clippy::print_stderr)]
//! Row-19 constructor-domain gates (C3M.6 order item 19, in-process subset).
//!
//! One live project-managed provider chain per embedding process: a second
//! reservation while one is held must fail locally with zero loader or
//! provider attempts, and a failed `dlopen` must roll back so later loads
//! can still proceed. State-transition coverage runs against local
//! registries so parallel test threads cannot observe each other; exactly
//! one test touches the process-global registry, serialized by
//! [`serial_domain_test_guard`]. Subprocess contention/epoch/isolation proofs
//! arrive with the topology runner.

use super::FfiBackend;
use super::native_domain::*;
use pkcs11_proxy_ng_types::CkRv;

fn fresh() -> DomainRegistry {
    DomainRegistry::fresh_for_tests()
}

#[test]
fn native_domain_second_reservation_fails_without_loader_attempt() {
    let mut registry = fresh();
    let first = registry.reserve().expect("first reservation succeeds");
    match registry.reserve() {
        Err(DomainError::AlreadyReserved { .. }) => {}
        Err(other) => panic!("second reservation must report AlreadyReserved, got {other:?}"),
        Ok(_) => panic!("second reservation must fail while the first is held"),
    }
    registry.rollback(first.epoch);
    registry.reserve().expect("rollback frees the reservation");
}

#[test]
fn native_domain_full_lifecycle_advances_epochs() {
    let mut registry = fresh();
    let first = registry.reserve().expect("first reservation succeeds");
    assert_eq!(first.epoch, 0, "epochs start at zero");
    registry.activate(first.epoch).expect("owner activates");
    assert!(registry.release_if_owner(first.epoch), "owner retires its slot");
    let second = registry.reserve().expect("slot is reusable after release");
    assert_eq!(second.epoch, 1, "epochs advance monotonically");
}

#[test]
fn native_domain_stale_handles_change_nothing() {
    let mut registry = fresh();
    let first = registry.reserve().expect("first reservation succeeds");
    let stale_epoch = first.epoch.wrapping_add(1);
    assert!(!registry.release_if_owner(stale_epoch), "stale release takes nothing");
    assert!(registry.activate(stale_epoch).is_err(), "stale handle cannot activate");
    registry.rollback(stale_epoch);
    assert!(
        matches!(registry.reserve(), Err(DomainError::AlreadyReserved { .. })),
        "stale rollback must not free the live epoch"
    );
    registry.poison(stale_epoch);
    assert!(
        matches!(registry.reserve(), Err(DomainError::AlreadyReserved { .. })),
        "stale poison must not deny the live epoch"
    );
}

#[test]
fn native_domain_poison_denies_until_restart() {
    let mut registry = fresh();
    let first = registry.reserve().expect("first reservation succeeds");
    registry.poison(first.epoch);
    assert!(
        matches!(registry.reserve(), Err(DomainError::Poisoned)),
        "poisoned registry denies new chains"
    );
}

#[test]
fn native_domain_exhaustion_rejects_without_wrapping() {
    let mut registry = DomainRegistry::at_epoch_for_tests(u64::MAX);
    assert!(
        matches!(registry.reserve(), Err(DomainError::EpochExhausted)),
        "exhausted epochs reject instead of wrapping"
    );
}

#[test]
fn native_domain_global_serial_second_load_rejected_and_rollback() {
    if cfg!(miri) {
        eprintln!("skipping: real dlopen is unsupported under Miri; covered natively");
        return;
    }
    let _serial = serial_domain_test_guard();
    let first = reserve_for_construction().expect("first reservation succeeds");
    let missing = std::path::Path::new("/nonexistent-pkcs11-proxy-ng-test-module.so");
    let err = FfiBackend::load(missing).map(|_| ()).expect_err("held reservation rejects load");
    if NATIVE_FFI_QUALIFIED {
        assert!(
            err.contains("already reserved"),
            "held reservation must reject before any loader attempt, got: {err}"
        );
    } else {
        // Deliberately unqualified hosts (e.g. win-ARM64, excluded from
        // NATIVE_FFI_QUALIFIED) refuse at the platform check before the
        // contention logic runs: `load` checks the platform before the
        // reservation, so even a held slot reports the platform refusal.
        assert!(
            err.contains("native FFI unavailable on this platform"),
            "unqualified hosts must refuse before the contention logic, got: {err}"
        );
    }
    first.rollback_before_native();
    let retry_err =
        FfiBackend::load(missing).map(|_| ()).expect_err("retry after rollback still fails");
    if NATIVE_FFI_QUALIFIED {
        assert!(
            retry_err.contains("native module load failed"),
            "rolled-back registry must attempt loading again, got: {retry_err}"
        );
        // Without the loader's reason an operator cannot tell a wrong path
        // from a missing dependency of the module.
        #[cfg(unix)]
        assert!(
            retry_err.contains(&missing.display().to_string()),
            "the error must have the reason of the loader, got: {retry_err}"
        );
    } else {
        // Refusal precedes even `dlopen`: a loader attempt on this
        // nonexistent path would fail as "native module load failed".
        assert!(
            retry_err.contains("native FFI unavailable on this platform"),
            "unqualified hosts must refuse before any loader attempt, got: {retry_err}"
        );
    }
}

/// TO26a group 1: every pathname spelling of a second load — identical,
/// relative, symlink, hardlink and genuinely different paths — fails with
/// the local AlreadyReserved refusal BEFORE any loader attempt. Proof is by
/// error identity: a loader attempt on these (mostly nonexistent or
/// non-ELF) paths would fail as "native module load failed", and the
/// loadable-lib control (libc, refused identically) proves refusal
/// precedes even a `dlopen` that would succeed. Discovery is unreachable
/// past this refusal for the same reason: any discovery attempt would
/// surface its own error, never AlreadyReserved. On deliberately
/// unqualified hosts (e.g. win-ARM64) the platform refusal preempts the
/// contention logic instead, and is asserted explicitly per spelling.
#[test]
fn native_domain_global_serial_path_variants_refused_before_loader() {
    if cfg!(miri) {
        eprintln!("skipping: real dlopen is unsupported under Miri; covered natively");
        return;
    }
    let _serial = serial_domain_test_guard();
    let first = reserve_for_construction().expect("first reservation succeeds");
    let missing = std::path::Path::new("/nonexistent-pkcs11-proxy-ng-test-module.so");
    let other_missing = std::path::Path::new("/nonexistent-pkcs11-proxy-ng-other-module.so");
    let relative = std::path::Path::new("relative-pkcs11-proxy-ng-test-module.so");
    let mut variants: Vec<std::path::PathBuf> =
        vec![missing.into(), missing.into(), relative.into(), other_missing.into()];
    // A loadable library is refused identically: refusal precedes `dlopen`.
    #[cfg(all(unix, target_env = "gnu"))]
    variants.push(std::path::PathBuf::from("libc.so.6"));
    #[cfg(all(unix, target_env = "musl"))]
    variants.push(std::path::PathBuf::from("libc.musl-x86_64.so.1"));
    // Unix link spellings: a symlink to a missing target and a hardlink to
    // a (non-ELF) temp file. Both would fail differently past the refusal
    // (missing target / ELF error), so AlreadyReserved proves pre-loader
    // denial for every spelling.
    #[cfg(unix)]
    let link_dir = {
        let dir = std::env::temp_dir().join(format!(
            "pkcs11-path-variants-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("wall clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create link dir");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"not an elf module").expect("write link target");
        let hardlink = dir.join("hardlink.so");
        std::fs::hard_link(&target, &hardlink).expect("create hardlink");
        variants.push(hardlink);
        let symlink = dir.join("symlink.so");
        std::os::unix::fs::symlink(dir.join("missing-target.so"), &symlink)
            .expect("create symlink");
        variants.push(symlink);
        dir
    };
    for path in &variants {
        let err = FfiBackend::load(path).map(|_| ()).expect_err("held slot rejects every spelling");
        if NATIVE_FFI_QUALIFIED {
            assert!(
                err.contains("already reserved"),
                "path {} must be refused before any loader attempt, got: {err}",
                path.display()
            );
        } else {
            // Deliberately unqualified hosts (e.g. win-ARM64, excluded
            // from NATIVE_FFI_QUALIFIED) refuse at the platform check
            // before the contention logic runs, for every spelling.
            assert!(
                err.contains("native FFI unavailable on this platform"),
                "path {} must be refused at the platform check, got: {err}",
                path.display()
            );
        }
    }
    first.rollback_before_native();
    #[cfg(unix)]
    let _ = std::fs::remove_dir_all(&link_dir);
    let retry_err =
        FfiBackend::load(missing).map(|_| ()).expect_err("retry after rollback still fails");
    if NATIVE_FFI_QUALIFIED {
        assert!(
            retry_err.contains("native module load failed"),
            "rolled-back registry must attempt loading again, got: {retry_err}"
        );
    } else {
        // Refusal precedes even `dlopen`: a loader attempt on this
        // nonexistent path would fail as "native module load failed".
        assert!(
            retry_err.contains("native FFI unavailable on this platform"),
            "unqualified hosts must refuse before any loader attempt, got: {retry_err}"
        );
    }
}

/// TO26a group 1: an Active slot refuses a second constructor before any
/// loader attempt. Restores Vacant afterwards so later serial tests start
/// clean (Retiring window, then exact-epoch release).
#[test]
fn native_domain_global_serial_active_contention_denies_load() {
    if cfg!(miri) {
        eprintln!("skipping: real dlopen is unsupported under Miri; covered natively");
        return;
    }
    let _serial = serial_domain_test_guard();
    let first = reserve_for_construction().expect("first reservation succeeds");
    first.activate().expect("owner activates");
    let missing = std::path::Path::new("/nonexistent-pkcs11-proxy-ng-test-module.so");
    let err = FfiBackend::load(missing).map(|_| ()).expect_err("Active slot rejects load");
    if NATIVE_FFI_QUALIFIED {
        assert!(
            err.contains("already reserved"),
            "Active contention must refuse before any loader attempt, got: {err}"
        );
    } else {
        // Deliberately unqualified hosts (e.g. win-ARM64, excluded from
        // NATIVE_FFI_QUALIFIED) refuse at the platform check before the
        // contention logic runs.
        assert!(
            err.contains("native FFI unavailable on this platform"),
            "unqualified hosts must refuse before the contention logic, got: {err}"
        );
    }
    assert!(first.begin_retirement(), "owner enters Retiring");
    assert!(ConstructionPermit::release_if_owner(first.epoch), "completed unload publishes Vacant");
    first.rollback_before_native();
    reserve_for_construction().expect("slot reusable").rollback_before_native();
}

/// TO26a group 1: a Retiring slot (dependent retirement / library close
/// window) still refuses a second constructor before any loader attempt.
/// Restores Vacant afterwards.
#[test]
fn native_domain_global_serial_retiring_contention_denies_load() {
    if cfg!(miri) {
        eprintln!("skipping: real dlopen is unsupported under Miri; covered natively");
        return;
    }
    let _serial = serial_domain_test_guard();
    let first = reserve_for_construction().expect("first reservation succeeds");
    first.activate().expect("owner activates");
    assert!(first.begin_retirement(), "owner enters Retiring");
    let missing = std::path::Path::new("/nonexistent-pkcs11-proxy-ng-test-module.so");
    let err = FfiBackend::load(missing).map(|_| ()).expect_err("Retiring slot rejects load");
    if NATIVE_FFI_QUALIFIED {
        assert!(
            err.contains("already reserved"),
            "Retiring contention must refuse before any loader attempt, got: {err}"
        );
    } else {
        // Deliberately unqualified hosts (e.g. win-ARM64, excluded from
        // NATIVE_FFI_QUALIFIED) refuse at the platform check before the
        // contention logic runs.
        assert!(
            err.contains("native FFI unavailable on this platform"),
            "unqualified hosts must refuse before the contention logic, got: {err}"
        );
    }
    assert!(ConstructionPermit::release_if_owner(first.epoch), "completed unload publishes Vacant");
    first.rollback_before_native();
    reserve_for_construction().expect("slot reusable").rollback_before_native();
}

/// TO26a group 1: racing constructors admit exactly one winner; every
/// loser reports AlreadyReserved for the live epoch (never a second
/// reservation, never a loader attempt — losers never reach `dlopen`
/// because `reserve_for_construction` is the gate `load` checks first).
#[test]
fn native_domain_global_serial_constructor_race_exactly_one_wins() {
    // The reservation race is platform-independent; on deliberately
    // unqualified hosts (e.g. win-ARM64, excluded from
    // NATIVE_FFI_QUALIFIED) first pin the explicit platform refusal,
    // then run the identical race below. (This test failed on win-ARM64
    // only via the AlreadyReserved cascade from siblings that panicked
    // mid-state-machine.)
    if !NATIVE_FFI_QUALIFIED {
        assert!(
            matches!(check_native_platform(), Err(DomainError::UnsupportedPlatform { .. })),
            "unqualified hosts must refuse at the platform check"
        );
    }
    let _serial = serial_domain_test_guard();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut winners = 0u32;
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..8 {
            let gate = barrier.clone();
            handles.push(scope.spawn(move || {
                gate.wait();
                reserve_for_construction()
            }));
        }
        // Join every racer BEFORE rolling the winner back: an early
        // rollback would reopen Vacant and admit a second winner.
        let mut outcomes = Vec::new();
        for handle in handles {
            outcomes.push(handle.join().expect("racer joins"));
        }
        let mut winner_epochs = Vec::new();
        let mut loser_epochs = Vec::new();
        for outcome in outcomes {
            match outcome {
                Ok(permit) => {
                    winners += 1;
                    winner_epochs.push(permit.epoch);
                    permit.rollback_before_native();
                }
                Err(DomainError::AlreadyReserved { epoch }) => loser_epochs.push(epoch),
                Err(other) => panic!("losers must report AlreadyReserved, got {other:?}"),
            }
        }
        // TO26b Integrity-Minor-1: every loser names the winner's epoch,
        // pinned independently of join order (even when the winner
        // sorts last — unreachable by construction, pinned anyway).
        assert_eq!(winner_epochs.len(), 1, "exactly one winner epoch recorded");
        for epoch in &loser_epochs {
            assert_eq!(*epoch, winner_epochs[0], "losers name the winner's epoch");
        }
    });
    assert_eq!(winners, 1, "exactly one racing constructor wins");
    reserve_for_construction().expect("slot reusable after race").rollback_before_native();
}

/// TO26a group 1: `Arc` clones share the one native domain — the same
/// lifecycle state, session count and generation are visible through every
/// handle (multiple logical clients, one native domain/epoch).
#[test]
fn native_domain_arc_clones_share_one_lifecycle_domain() {
    if cfg!(miri) {
        eprintln!("skipping: test backend needs dlopen; covered natively");
        return;
    }
    let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
    let backend = FfiBackend::test_backend_with_tables(
        functions.as_mut() as *mut cryptoki_sys::CK_FUNCTION_LIST,
        None,
        None,
    );
    let first = std::sync::Arc::new(backend);
    let second = std::sync::Arc::clone(&first);
    assert!(std::sync::Arc::ptr_eq(&first, &second), "clones share one allocation");
    first.lifecycle.note_initialized().expect("cycle opens through the first clone");
    first.lifecycle.note_session_opened();
    assert_eq!(second.lifecycle.current_generation(), 1, "generation shared across clones");
    assert_eq!(second.lifecycle.open_session_count_for_tests(), 1, "session count shared");
    assert_eq!(
        second.lifecycle.retirement_decision(),
        RetirementDecision::Poison,
        "retirement view shared across clones"
    );
    second.lifecycle.note_sessions_closed(1);
    second.lifecycle.note_finalized();
    assert_eq!(
        first.lifecycle.retirement_decision(),
        RetirementDecision::Release,
        "settlement through one clone visible through the other"
    );
}

#[test]
fn native_domain_holds_registry_slot_scopes_guard_to_managed() {
    let mut registry = fresh();
    let managed = registry.reserve().expect("vacant registry reserves");
    assert!(managed.holds_registry_slot(), "registry-issued permits must hold the slot");
    assert!(
        !ConstructionPermit::unmanaged_test_only().holds_registry_slot(),
        "unmanaged test permits must not hold the slot"
    );
}

#[test]
fn native_domain_lifecycle_fresh_backend_releases() {
    let tracker = LifecycleTracker::default();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
}

#[test]
fn native_domain_lifecycle_init_attempt_without_success_poisons() {
    // C3M steps 4-5: a recorded Initialize attempt without a later
    // success means native code may have run — never recycle. Only a
    // successful Finalize re-earns release.
    let tracker = LifecycleTracker::default();
    tracker.note_init_attempted();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Poison);
    tracker.note_initialized().expect("in-contract cycle records");
    assert_eq!(
        tracker.retirement_decision(),
        RetirementDecision::Poison,
        "initialized without finalize still poisons"
    );
    tracker.note_finalized();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
}

/// TO26a group 4 (proof invalidation): a new Initialize attempt after a
/// clean Finalize invalidates the destruction proof FIRST — even when the
/// attempt then fails natively, the reservation never recycles (ownership
/// step 5: failed/unknown initialization never recycles; new native
/// exposure invalidates the proof first).
#[test]
fn native_domain_lifecycle_init_attempt_after_finalize_invalidates_proof() {
    let tracker = LifecycleTracker::default();
    tracker.note_initialized().expect("cycle opens");
    tracker.note_finalized();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
    tracker.note_init_attempted();
    assert_eq!(
        tracker.retirement_decision(),
        RetirementDecision::Poison,
        "new native exposure invalidates the finalized proof first"
    );
    tracker.note_finalized();
    assert_eq!(
        tracker.retirement_decision(),
        RetirementDecision::Release,
        "a later successful Finalize re-earns release"
    );
}

#[test]
fn native_domain_lifecycle_initialized_without_finalize_poisons() {
    let tracker = LifecycleTracker::default();
    tracker.note_initialized().expect("in-contract cycle records");
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Poison);
}

#[test]
fn native_domain_lifecycle_finalize_restores_release() {
    let tracker = LifecycleTracker::default();
    tracker.note_initialized().expect("in-contract cycle records");
    tracker.note_session_opened();
    tracker.note_session_opened();
    tracker.note_finalized();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
}

#[test]
fn native_domain_lifecycle_open_sessions_block_release_until_closed() {
    let tracker = LifecycleTracker::default();
    tracker.note_initialized().expect("in-contract cycle records");
    tracker.note_finalized();
    tracker.note_session_opened();
    assert_eq!(
        tracker.retirement_decision(),
        RetirementDecision::Poison,
        "a live open session blocks release even after finalize"
    );
    tracker.note_sessions_closed(1);
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
    tracker.note_initialized().expect("in-contract cycle records");
    tracker.note_session_opened();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Poison);
    tracker.note_sessions_closed(1);
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Poison);
    tracker.note_finalized();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
}

#[test]
fn native_domain_lifecycle_completion_count_covers_both_arms_and_refusals() {
    // Codex R11 seal bound: every record presented after a native success
    // counts — new-cycle, re-affirm, and tracker-refused alike — because
    // each one's native call ran and may have left the provider live.
    let tracker = LifecycleTracker::default();
    assert_eq!(tracker.init_completion_count(), 0);
    tracker.note_initialized().expect("new cycle records");
    assert_eq!(tracker.init_completion_count(), 1);
    tracker.note_initialized().expect("re-affirm records");
    assert_eq!(tracker.init_completion_count(), 2, "re-affirm arm counts");
    tracker.note_finalize_failed();
    assert_eq!(tracker.note_initialized().unwrap_err(), LifecycleRefusal::FailedFinalizeUnresolved);
    assert_eq!(tracker.init_completion_count(), 3, "refused record still counts (fail-closed)");
}

#[test]
fn native_domain_lifecycle_bounded_finalize_unchanged_count_releases() {
    // Normal init→finalize: no completion after the seal snapshot, so the
    // bounded record clears the attempt exposure exactly like the plain
    // record and the cycle retires Release.
    let tracker = LifecycleTracker::default();
    tracker.note_init_attempted();
    tracker.note_initialized().expect("cycle opens");
    tracker.note_session_opened();
    let completions_at_seal = tracker.init_completion_count();
    tracker.note_finalized_bounded(completions_at_seal);
    assert_eq!(tracker.open_session_count_for_tests(), 0, "session reset stays unconditional");
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
}

#[test]
fn native_domain_lifecycle_bounded_finalize_post_seal_completion_poisons() {
    // Codex R11 at the tracker: a re-affirm completing after the seal
    // snapshot keeps its attempt exposure through the bounded publish.
    let tracker = LifecycleTracker::default();
    tracker.note_init_attempted();
    tracker.note_initialized().expect("cycle opens");
    let completions_at_seal = tracker.init_completion_count();
    // Stale initializer: attempted before the seal, native success (and
    // its re-affirm record) lands after it.
    tracker.note_init_attempted();
    tracker.note_initialized().expect("post-seal re-affirm records");
    tracker.note_finalized_bounded(completions_at_seal);
    assert_eq!(
        tracker.retirement_decision(),
        RetirementDecision::Poison,
        "post-seal completion must survive the bounded finalized record"
    );
    // A later unconditional successful Finalize still re-earns release.
    tracker.note_finalized();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
}

#[test]
fn native_domain_lifecycle_failed_completion_counts_and_poisons_bounded_publish() {
    // Codex R12 at the tracker: a FAILED native completion counts toward
    // the seal bound exactly like a success — attempt flags plus one
    // count, counted exactly once — so a failure landing after the seal
    // snapshot keeps its exposure through the bounded publish.
    let tracker = LifecycleTracker::default();
    tracker.note_init_attempted();
    tracker.note_initialized().expect("cycle opens");
    assert_eq!(tracker.init_completion_count(), 1);
    let completions_at_seal = tracker.init_completion_count();
    // Stale initializer: attempted before the seal, native FAILURE lands
    // after it (production records this inside the abandon write section).
    tracker.note_init_native_failed();
    assert_eq!(tracker.init_completion_count(), 2, "failed completion counts");
    tracker.note_finalized_bounded(completions_at_seal);
    assert_eq!(
        tracker.retirement_decision(),
        RetirementDecision::Poison,
        "post-seal failure must survive the bounded finalized record"
    );
    // A later unconditional successful Finalize still re-earns release.
    tracker.note_finalized();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
}

#[test]
fn native_domain_lifecycle_generation_advances_per_initialization_cycle() {
    // C3M.4/row 10: each initialization cycle gets a fresh generation so
    // stale work cannot publish into a reinitialized domain. Re-affirming
    // an already-open incarnation is not a new cycle.
    let tracker = LifecycleTracker::default();
    assert_eq!(tracker.current_generation(), 0);
    tracker.note_initialized().expect("in-contract cycle records");
    assert_eq!(tracker.current_generation(), 1);
    tracker.note_initialized().expect("in-contract cycle records");
    assert_eq!(tracker.current_generation(), 1);
    tracker.note_finalized();
    tracker.note_initialized().expect("in-contract cycle records");
    assert_eq!(tracker.current_generation(), 2);
}

#[test]
fn native_domain_lifecycle_generation_exhaustion_refuses_without_wrapping() {
    // F-08/MISS 1: the lifecycle generation is checked — at `u64::MAX` no
    // new cycle opens, and the counter never wraps back to the pre-initial
    // identity 0. Precedent: `native_domain_exhaustion_rejects_without_wrapping`.
    // Exhaustion blocks only NEW cycles: re-affirming the live `u64::MAX`
    // incarnation needs no fresh identity, so it still records.
    let tracker = LifecycleTracker::default();
    tracker.set_generation_for_tests(u64::MAX - 1);
    tracker.note_initialized().expect("MAX-1 advances to MAX");
    assert_eq!(tracker.current_generation(), u64::MAX);
    tracker.check_reinitialize().expect("live MAX incarnation re-affirms");
    tracker.note_initialized().expect("re-affirm needs no fresh identity");
    assert_eq!(tracker.current_generation(), u64::MAX);
    tracker.note_finalized();
    assert_eq!(tracker.check_reinitialize().unwrap_err(), LifecycleRefusal::GenerationExhausted);
    assert_eq!(tracker.note_initialized().unwrap_err(), LifecycleRefusal::GenerationExhausted);
    assert_eq!(tracker.current_generation(), u64::MAX, "exhausted counter never wraps");
    assert_eq!(
        tracker.retirement_decision(),
        RetirementDecision::Release,
        "refused cycle consumes no finalized evidence"
    );
}

#[test]
fn native_domain_lifecycle_reinitialize_after_failed_finalize_is_refused() {
    // F-08/MISS 2 at the tracker: a failed Finalize can never satisfy a new
    // cycle — the gate and the recorder both refuse, and the retained
    // evidence (generation, open count) is untouched. Recovery stays
    // possible: a later successful Finalize satisfies re-init again.
    let tracker = LifecycleTracker::default();
    tracker.note_initialized().expect("first cycle opens");
    tracker.note_session_opened();
    tracker.note_finalize_failed();
    assert_eq!(
        tracker.check_reinitialize().unwrap_err(),
        LifecycleRefusal::FailedFinalizeUnresolved
    );
    assert_eq!(tracker.note_initialized().unwrap_err(), LifecycleRefusal::FailedFinalizeUnresolved);
    assert_eq!(tracker.current_generation(), 1);
    assert_eq!(tracker.open_session_count_for_tests(), 1);
    tracker.note_finalized();
    tracker.check_reinitialize().expect("successful finalize re-satisfies re-init");
    tracker.note_initialized().expect("new cycle opens after successful finalize");
    assert_eq!(tracker.current_generation(), 2);
    assert_eq!(tracker.open_session_count_for_tests(), 0);
}

#[test]
fn native_domain_lifecycle_close_surprise_never_hides_sessions() {
    let tracker = LifecycleTracker::default();
    tracker.note_initialized().expect("in-contract cycle records");
    tracker.note_session_opened();
    tracker.note_sessions_closed(5);
    assert_eq!(
        tracker.retirement_decision(),
        RetirementDecision::Poison,
        "underflow surprise keeps the count high"
    );
    tracker.note_sessions_closed(1);
    tracker.note_finalized();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
}

#[test]
fn native_domain_lifecycle_reinitialize_clears_finalized() {
    let tracker = LifecycleTracker::default();
    tracker.note_initialized().expect("in-contract cycle records");
    tracker.note_finalized();
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Release);
    tracker.note_initialized().expect("in-contract cycle records");
    assert_eq!(tracker.retirement_decision(), RetirementDecision::Poison);
}

#[test]
fn native_domain_begin_retirement_occupies_until_vacant() {
    // C3M step 7: the Release path publishes `Retiring` (still occupied)
    // for the dependent-retirement window; only the completed unload
    // publishes the next `Vacant`.
    let mut registry = fresh();
    let first = registry.reserve().expect("first reservation succeeds");
    registry.activate(first.epoch).expect("owner activates");
    assert!(registry.begin_retirement(first.epoch), "owner enters Retiring");
    match registry.reserve() {
        Err(DomainError::AlreadyReserved { epoch }) => {
            assert_eq!(epoch, first.epoch, "Retiring denies for the live epoch");
        }
        Err(other) => panic!("Retiring must deny with AlreadyReserved, got {other:?}"),
        Ok(_) => panic!("Retiring must stay occupied until Vacant"),
    }
    assert!(registry.release_if_owner(first.epoch), "completed unload publishes Vacant");
    let second = registry.reserve().expect("slot is reusable after Vacant");
    assert_eq!(second.epoch, 1, "epochs advance monotonically");
}

#[test]
fn native_domain_stale_begin_retirement_changes_nothing() {
    let mut registry = fresh();
    assert!(!registry.begin_retirement(0), "Vacant has no epoch to retire");
    let first = registry.reserve().expect("first reservation succeeds");
    assert!(!registry.begin_retirement(first.epoch), "Reserved is not Active");
    registry.activate(first.epoch).expect("owner activates");
    let stale = first.epoch.wrapping_add(1);
    assert!(!registry.begin_retirement(stale), "stale epoch changes nothing");
    assert!(
        matches!(registry.reserve(), Err(DomainError::AlreadyReserved { .. })),
        "stale begin_retirement must not free the live epoch"
    );
    registry.poison(first.epoch);
    assert!(!registry.begin_retirement(first.epoch), "Poisoned never re-enters Retiring");
    assert!(
        matches!(registry.reserve(), Err(DomainError::Poisoned)),
        "poisoned registry denies new chains"
    );
}

#[test]
fn native_domain_unmanaged_sentinel_drop_touches_nothing() {
    // The unmanaged sentinel pairs with unmanaged test backends: its
    // epoch matches no live reservation, so dropping it never mutates
    // the registry (a stale release is a pure no-op).
    // On deliberately unqualified hosts (e.g. win-ARM64, excluded from
    // NATIVE_FFI_QUALIFIED) first pin the explicit platform refusal.
    // (This test failed on win-ARM64 only via the AlreadyReserved
    // cascade from siblings that panicked mid-state-machine.)
    if !NATIVE_FFI_QUALIFIED {
        assert!(
            matches!(check_native_platform(), Err(DomainError::UnsupportedPlatform { .. })),
            "unqualified hosts must refuse at the platform check"
        );
    }
    let _serial = serial_domain_test_guard();
    drop(RetirementSentinel::unmanaged_test_only());
    reserve_for_construction().expect("slot untouched").rollback_before_native();
}

#[test]
fn native_domain_global_serial_release_drop_recycles_after_full_retirement() {
    // C3M step 7 end-state pin: dropping a never-initialized managed
    // backend (Release path) leaves the slot Vacant and reusable once
    // every field — dependent graphs, `dlclose`, permit, lifecycle,
    // sentinel — has retired.
    if cfg!(miri) {
        eprintln!("skipping: managed backend needs dlopen/dlclose; covered natively");
        return;
    }
    // Reservation/retirement is platform-independent; on deliberately
    // unqualified hosts (e.g. win-ARM64, excluded from
    // NATIVE_FFI_QUALIFIED) first pin the explicit platform refusal,
    // then run the identical retirement proof below. (This test failed
    // on win-ARM64 only via the AlreadyReserved cascade from siblings
    // that panicked mid-state-machine.)
    if !NATIVE_FFI_QUALIFIED {
        assert!(
            matches!(check_native_platform(), Err(DomainError::UnsupportedPlatform { .. })),
            "unqualified hosts must refuse at the platform check"
        );
    }
    let _serial = serial_domain_test_guard();
    let permit = reserve_for_construction().expect("first reservation succeeds");
    permit.activate().expect("owner activates");
    let first_epoch = permit.epoch;
    {
        let mut functions = Box::new(cryptoki_sys::CK_FUNCTION_LIST::default());
        // Deliberately NOT `test_backend_with_tables` (W1-L11-13): this
        // test owns a real managed construction permit + sentinel pair.
        let backend = FfiBackend {
            _lib: super::loading::test_library_handle(),
            func_list: functions.as_mut() as *mut cryptoki_sys::CK_FUNCTION_LIST,
            func_list_3_0: None,
            func_list_3_0_explicit: false,
            func_list_3_1: None,
            func_list_3_2: None,
            initialize_args: None,
            mech_cache: dashmap::DashMap::new(),
            async_calls: Default::default(),
            last_init_family: dashmap::DashMap::new(),
            session_slot_map: dashmap::DashMap::new(),
            slot_sessions: dashmap::DashMap::new(),
            object_cleanup: Default::default(),
            retirement_sentinel: RetirementSentinel::for_permit(&permit),
            construction: permit,
            lifecycle: Default::default(),
            lifecycle_domain: Default::default(),
            session_fences: Default::default(),
            object_lifetimes: Default::default(),
        };
        drop(backend);
    }
    let second = reserve_for_construction().expect("slot is reusable after full retirement");
    assert_eq!(second.epoch, first_epoch + 1, "epochs advance monotonically");
    second.rollback_before_native();
}

#[test]
fn native_domain_unsupported_platform_display_names_macos_hosts() {
    // M-3: macOS aarch64/x86_64 joined the v0.2 native-FFI qualification
    // boundary; the refusal message must name it alongside the Linux and
    // Windows arms.
    let msg = DomainError::UnsupportedPlatform { detail: "test-detail" }.to_string();
    assert!(
        msg.contains("macOS on aarch64 or x86_64"),
        "Display must name macOS hosts, got: {msg}"
    );
    assert!(msg.contains("test-detail"), "Display must carry the detail, got: {msg}");
}

#[test]
fn native_domain_unsupported_platform_display_names_linux_aarch64_hosts() {
    // Linux aarch64 joined the v0.2 native-FFI qualification boundary;
    // the refusal message must name it alongside the other Linux arms.
    let msg = DomainError::UnsupportedPlatform { detail: "test-detail" }.to_string();
    assert!(
        msg.contains("Linux GNU/musl on x86_64 or aarch64 (64-bit)"),
        "Display must name Linux aarch64 hosts, got: {msg}"
    );
}

/// TO26b group 2: the domain holds exactly one waiter reservation — a
/// second admission's reservation fails locally (FUNCTION_FAILED) while
/// the first is outstanding, and the slot frees on settlement.
#[test]
fn native_domain_waiter_second_reservation_refused_until_settled() {
    use std::sync::mpsc::channel;
    let domain = LifecycleDomain::default();
    domain.open_for_tests();
    assert!(!domain.waiter_held_for_tests(), "no waiter outstanding initially");

    // Contention is cross-thread in production (one thread cannot hold
    // two admissions — the conc-M2 tripwire — so the holder lives on a
    // scoped worker while this thread races it).
    std::thread::scope(|scope| {
        let (reserved_tx, reserved_rx) = channel();
        let (release_tx, release_rx) = channel();
        let domain_ref = &domain;
        scope.spawn(move || {
            let first = domain_ref.admit_ordinary().expect("first admission");
            let waiter = domain_ref.reserve_waiter(&first, 1).expect("sole reservation granted");
            assert_eq!(waiter.phase_for_tests(), WaiterPhase::Reserved);
            reserved_tx.send(()).expect("signal reservation held");
            release_rx.recv().expect("wait for release");
            drop(waiter);
        });
        reserved_rx.recv().expect("holder reserved");
        assert!(domain.waiter_held_for_tests(), "reservation held through settlement");

        // A second waiter is refused locally — never queued, never a
        // second native wait.
        let second = domain.admit_ordinary().expect("second admission");
        assert_eq!(
            domain.reserve_waiter(&second, 1).unwrap_err(),
            CkRv::FUNCTION_FAILED,
            "waiter contention must refuse locally"
        );
        assert!(domain.waiter_held_for_tests(), "refusal keeps the first waiter");
        release_tx.send(()).expect("release holder");
    });
    assert!(!domain.waiter_held_for_tests(), "settlement frees the slot");
    let third = domain.admit_ordinary().expect("third admission");
    let _reuse = domain.reserve_waiter(&third, 1).expect("slot reusable after settlement");
}

/// TO26b group 2: the commit check bars stale epochs and sealed states —
/// the linearization point between admission and native entry. Held
/// ordinary exclusion makes seal-win-after-admission unreachable through
/// the public path (the sealer drains instead of overtaking), so the
/// stale/sealed arms are pinned directly on the pure helper.
#[test]
fn native_domain_waiter_commit_bars_stale_and_sealed() {
    use ModuleState::*;
    assert!(waiter_commit_allowed(Open, 5, 5).is_ok(), "fresh Open reservation commits");
    assert_eq!(
        waiter_commit_allowed(Open, 6, 5).unwrap_err(),
        CkRv::CRYPTOKI_NOT_INITIALIZED,
        "stale epoch cannot enter native"
    );
    assert_eq!(
        waiter_commit_allowed(Draining, 5, 5).unwrap_err(),
        CkRv::CRYPTOKI_NOT_INITIALIZED,
        "sealed state cannot enter native"
    );
    assert_eq!(
        waiter_commit_allowed(Finalizing, 5, 5).unwrap_err(),
        CkRv::CRYPTOKI_NOT_INITIALIZED,
        "sealed state cannot enter native"
    );
    assert_eq!(
        waiter_commit_allowed(Finalized, 5, 5).unwrap_err(),
        CkRv::CRYPTOKI_NOT_INITIALIZED,
        "sealed state cannot enter native"
    );
    assert_eq!(
        waiter_commit_allowed(Uncertain, 5, 5).unwrap_err(),
        CkRv::DEVICE_ERROR,
        "uncertain domain fails closed with DEVICE_ERROR"
    );
    assert_eq!(
        waiter_commit_allowed(LoadedUninitialized, 5, 5).unwrap_err(),
        CkRv::CRYPTOKI_NOT_INITIALIZED,
        "sealed state cannot enter native"
    );
    assert_eq!(
        waiter_commit_allowed(Initializing, 5, 5).unwrap_err(),
        CkRv::CRYPTOKI_NOT_INITIALIZED,
        "sealed state cannot enter native"
    );
}

/// TO26b-fix1 F1: the commit re-check fails closed behind a queued
/// sealer write instead of self-deadlocking (the blocking `read` it
/// replaced would hang here: this thread holds the admission read, and
/// the queued writer cannot drain until that same read releases).
/// Deterministic with no timing assumption: the poll proves the sealer
/// is queued (a queued writer blocks new readers, so the failed
/// `try_read` IS the proof), and the writer cannot drain until the
/// explicit drops below, so the commit races a queued writer.
/// Linux-only: the proof rests on writer-preference; the fix itself
/// (`try_read`, never blocking `read`) is unconditional.
#[test]
#[cfg(target_os = "linux")]
fn native_domain_waiter_commit_queued_writer_fails_closed() {
    let domain = LifecycleDomain::default();
    domain.open_for_tests();
    std::thread::scope(|scope| {
        let admission = domain.admit_ordinary().expect("admission");
        let mut waiter = domain.reserve_waiter(&admission, 1).expect("reservation");
        // A sealer queuing its blocking write behind the live admission
        // (the Finalize arm-2 shape); it drains once the test releases.
        scope.spawn(|| {
            domain.set_state_for_tests(ModuleState::Finalized, 9);
        });
        let start = std::time::Instant::now();
        while domain.try_state_for_tests().is_some() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "sealer must queue behind the live admission"
            );
            std::thread::yield_now();
        }
        assert_eq!(
            waiter.commit_native().unwrap_err(),
            CkRv::GENERAL_ERROR,
            "a commit racing a queued writer must fail closed, never block"
        );
        assert!(!domain.waiter_held_for_tests(), "refusal frees the reservation");
        let observed =
            domain.last_waiter_observation_for_tests().expect("refusal publishes an observation");
        assert_eq!(observed.native_rv, None, "no native return happened");
        assert!(!observed.slot_written, "no slot value was produced");
        drop(waiter);
        drop(admission);
    });
    // The sealer drained on scope exit: the write it queued landed.
    assert_eq!(domain.state_for_tests(), ModuleState::Finalized);
}

/// TO26b group 2: settlement publishes the completion observation —
/// wait ID, epoch, original flags, original provider RV — and IDs never
/// wrap or repeat.
#[test]
fn native_domain_waiter_settlement_publishes_observation() {
    let domain = LifecycleDomain::default();
    domain.open_for_tests();
    assert_eq!(domain.last_waiter_observation_for_tests(), None);

    let first = domain.admit_ordinary().expect("admission");
    let epoch = first.epoch_for_tests();
    let mut waiter = domain.reserve_waiter(&first, 0x8000_0001).expect("reservation");
    waiter.commit_native().expect("fresh Open reservation commits");
    waiter.note_returned(0x12, false);
    assert_eq!(waiter.phase_for_tests(), WaiterPhase::Returned);
    drop(waiter);

    let observed =
        domain.last_waiter_observation_for_tests().expect("settlement publishes the observation");
    assert_eq!(observed.id, 0, "wait IDs start at zero");
    assert_eq!(observed.epoch, epoch);
    assert_eq!(observed.flags, 0x8000_0001, "original flag bits preserved");
    assert_eq!(observed.native_rv, Some(0x12), "original provider RV preserved");
    assert!(!observed.slot_written, "error return writes no slot");

    // A second cycle advances the ID and overwrites the observation.
    let mut second = domain.reserve_waiter(&first, 1).expect("slot reusable");
    second.commit_native().expect("commit");
    second.note_returned(0, true);
    drop(second);
    let observed = domain.last_waiter_observation_for_tests().expect("second observation");
    assert_eq!(observed.id, 1, "wait IDs advance monotonically");
    assert_eq!(observed.native_rv, Some(0));
    assert!(observed.slot_written);
}

#[test]
fn native_domain_current_host_reports_qualified_or_refuses() {
    let reported = check_native_platform();
    assert_eq!(
        reported.is_ok(),
        NATIVE_FFI_QUALIFIED,
        "platform gate and build-time qualifier must agree"
    );
    if !reported.is_ok() {
        assert!(
            matches!(reported, Err(DomainError::UnsupportedPlatform { .. })),
            "platform gate must only pass or refuse by platform, got {reported:?}"
        );
    }
}
