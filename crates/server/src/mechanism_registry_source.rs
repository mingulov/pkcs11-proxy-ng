//! Server-side loader for the mechanism registry served to shims.
//!
//! The daemon reads its mechanism config TOML at startup (and on
//! `SIGHUP`), computes a short content-derived revision string, and
//! pre-renders the proto payload. The payload is held in an
//! [`std::sync::RwLock`] so SIGHUP can swap it atomically while
//! readers serving `GetBackendInterfaces` are in flight.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use pkcs11_proxy_ng_proto::MechanismRegistryPayload;
use pkcs11_proxy_ng_types::{EMBEDDED_DEFAULT_REVISION, MechanismRegistry};
use sha2::{Digest, Sha256};

/// Holds the registry payload the daemon serves, plus the file path it
/// was loaded from (so a SIGHUP reload knows where to re-read).
#[derive(Clone)]
pub struct MechanismRegistrySource {
    snapshot: Arc<RwLock<Arc<RegistrySnapshot>>>,
    config_path: Option<PathBuf>,
    /// R13 single-snapshot property: counts `current_registry()` calls so
    /// handler tests can prove one snapshot per request. Test-only —
    /// zero production overhead or behavior.
    #[cfg(test)]
    current_registry_calls: Arc<std::sync::atomic::AtomicUsize>,
}

struct RegistrySnapshot {
    registry: Arc<MechanismRegistry>,
    payload: Arc<MechanismRegistryPayload>,
}

impl MechanismRegistrySource {
    /// Load the registry from the configured file path (or the embedded
    /// default if `config_path` is `None`).
    pub fn load(config_path: Option<&Path>) -> Result<Self, String> {
        Ok(Self::with(load_snapshot(config_path)?, config_path))
    }

    /// Start with a registry that was read elsewhere, and use `config_path`
    /// only for a reload.
    pub fn given(registry: MechanismRegistry, config_path: Option<&Path>) -> Self {
        let payload = Arc::new((&registry).into());
        Self::with(RegistrySnapshot { registry: Arc::new(registry), payload }, config_path)
    }

    fn with(snapshot: RegistrySnapshot, config_path: Option<&Path>) -> Self {
        Self {
            snapshot: Arc::new(RwLock::new(Arc::new(snapshot))),
            config_path: config_path.map(Path::to_path_buf),
            #[cfg(test)]
            current_registry_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// Return a cheap clone of the current payload — suitable for
    /// returning in a gRPC response.
    ///
    /// W1-C3-26: a poisoned lock fails closed with an error, never an
    /// expect-panic on the request path.
    pub fn current(&self) -> Result<Arc<MechanismRegistryPayload>, String> {
        self.snapshot
            .read()
            .map(|snapshot| snapshot.payload.clone())
            .map_err(|_| "mechanism registry lock poisoned; failing closed".to_string())
    }

    /// Return the parsed registry from the same atomic snapshot as `current`.
    ///
    /// W1-C3-26: a poisoned lock fails closed with an error, never an
    /// expect-panic on the request path.
    pub fn current_registry(&self) -> Result<Arc<MechanismRegistry>, String> {
        #[cfg(test)]
        self.current_registry_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.snapshot
            .read()
            .map(|snapshot| snapshot.registry.clone())
            .map_err(|_| "mechanism registry lock poisoned; failing closed".to_string())
    }

    /// R13 single-snapshot probe: how many `current_registry()` calls this
    /// source has served. Test-only.
    #[cfg(test)]
    pub fn current_registry_calls(&self) -> usize {
        self.current_registry_calls.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Reload the registry from disk. Used by the daemon's SIGHUP
    /// handler. On failure the current payload is retained and the
    /// error is returned for logging — the daemon must not crash if
    /// the operator ships a malformed registry.
    pub fn reload(&self) -> Result<Arc<MechanismRegistryPayload>, String> {
        let snapshot = Arc::new(load_snapshot(self.config_path.as_deref())?);
        let payload = snapshot.payload.clone();
        // W1-C3-26: a poisoned lock fails closed with an error, never a panic.
        let mut guard = self
            .snapshot
            .write()
            .map_err(|_| "mechanism registry lock poisoned; failing closed".to_string())?;
        *guard = snapshot;
        Ok(payload)
    }

    /// The file path the daemon will re-read on SIGHUP, or `None` if
    /// the embedded default is being served.
    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }
}

fn load_snapshot(config_path: Option<&Path>) -> Result<RegistrySnapshot, String> {
    let registry = match config_path {
        Some(path) => {
            // W1-C3-02: read the file ONCE. Both the revision hash and the
            // parsed registry derive from this single snapshot, so a
            // concurrent edit (or a SIGHUP racing an operator write) cannot
            // pair a hash of content A with a parse of content B.
            let content = std::fs::read_to_string(path).map_err(|e| {
                format!("failed to read mechanism registry {}: {e}", path.display())
            })?;
            let mut registry = MechanismRegistry::load_from_content(
                &content,
                path.parent().unwrap_or_else(|| Path::new(".")),
            )?;
            registry.set_revision(compute_revision(&content));
            registry
        }
        None => {
            // Embedded default; revision is set automatically by load().
            let registry = MechanismRegistry::load(None)?;
            debug_assert_eq!(registry.revision(), EMBEDDED_DEFAULT_REVISION);
            registry
        }
    };
    let payload = Arc::new((&registry).into());
    Ok(RegistrySnapshot { registry: Arc::new(registry), payload })
}

fn compute_revision(content: &str) -> String {
    let digest = Sha256::digest(content.as_bytes());
    let mut s = String::with_capacity(16);
    for &byte in &digest[..8] {
        const HEX: &[u8] = b"0123456789abcdef";
        s.push(HEX[(byte >> 4) as usize] as char);
        s.push(HEX[(byte & 0x0f) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn embedded_default_when_no_path() {
        let src = MechanismRegistrySource::load(None).unwrap();
        let payload = src.current().unwrap();
        assert_eq!(payload.revision, EMBEDDED_DEFAULT_REVISION);
        assert!(!payload.parameterless.is_empty());
        assert!(!payload.params.is_empty());
    }

    #[test]
    fn file_path_revision_is_content_hash() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(
            f,
            r#"
            discovery_mode = "filtered"
            [[params]]
            shape = "gcm"
            mechanisms = [0x80000001]
        "#
        )
        .unwrap();
        let src = MechanismRegistrySource::load(Some(f.path())).unwrap();
        let payload = src.current().unwrap();
        assert_eq!(payload.revision.len(), 16);
        assert_ne!(payload.revision, EMBEDDED_DEFAULT_REVISION);
        assert_eq!(payload.discovery_mode, "filtered");
    }

    #[test]
    fn reload_picks_up_new_content() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(
            f,
            r#"
            [[params]]
            shape = "gcm"
            mechanisms = [0x80000001]
        "#
        )
        .unwrap();
        let src = MechanismRegistrySource::load(Some(f.path())).unwrap();
        let first_rev = src.current().unwrap().revision.clone();

        // Overwrite with new content.
        let path = f.path().to_path_buf();
        std::fs::write(
            &path,
            r#"
            [[params]]
            shape = "iv"
            mechanisms = [0x80000002]
        "#,
        )
        .unwrap();

        let reloaded = src.reload().unwrap();
        assert_ne!(reloaded.revision, first_rev);
        assert!(
            reloaded.params.iter().any(|e| e.shape == "iv" && e.mechanisms.contains(&0x80000002))
        );
    }

    /// W1-C3-02: revision hash and parsed registry must come from a single
    /// snapshot read. A writer atomically swapping the file between two
    /// valid registries (rename is atomic, so readers never see torn
    /// content) must never produce a snapshot whose revision names content
    /// A while the payload parses content B.
    #[test]
    fn revision_and_payload_always_pair_from_single_snapshot() {
        use sha2::Digest;
        use std::sync::atomic::{AtomicBool, Ordering};

        fn rev_of(bytes: &[u8]) -> String {
            let digest = sha2::Sha256::digest(bytes);
            let mut s = String::with_capacity(16);
            for &byte in &digest[..8] {
                const HEX: &[u8] = b"0123456789abcdef";
                s.push(HEX[(byte >> 4) as usize] as char);
                s.push(HEX[(byte & 0x0f) as usize] as char);
            }
            s
        }

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("registry.toml");
        // Vendor-range mechanism IDs that the embedded default does not
        // define, so each marker proves which file content was parsed.
        let content_a = "[[params]]\nshape = \"gcm\"\nmechanisms = [0x8000C302]\n";
        let content_b = "[[params]]\nshape = \"iv\"\nmechanisms = [0x8000C303]\n";
        let rev_a = rev_of(content_a.as_bytes());
        let rev_b = rev_of(content_b.as_bytes());
        assert_ne!(rev_a, rev_b);
        std::fs::write(&target, content_a).unwrap();

        // Windows file semantics make two transient errors possible
        // that POSIX rename never produces (observed on win32-2025):
        // - the writer's rename can fail with PermissionDenied while a
        //   reader holds the target open (sharing violation: readers
        //   open without delete-sharing);
        // - the reader's open can land in the non-atomic replace gap
        //   (MoveFileEx delete+move exposes a transient NotFound).
        // Both clear within microseconds; retry them boundedly with the
        // repo's condition-based-waiting discipline (deadline + 1ms
        // sleep, never an unbounded spin). Anything else — parse
        // errors, pairing mismatches — still fails loudly: that is
        // what this test proves.
        fn rename_for_swap(tmp: &Path, target: &Path) {
            let start = std::time::Instant::now();
            let timeout = std::time::Duration::from_secs(10);
            loop {
                match std::fs::rename(tmp, target) {
                    Ok(()) => return,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                        if start.elapsed() > timeout {
                            panic!(
                                "rename {tmp:?} -> {target:?} still sharing-violated \
                                 after {timeout:?}: {e}"
                            );
                        }
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Err(e) => panic!("rename {tmp:?} -> {target:?} failed: {e}"),
                }
            }
        }

        const ITERATIONS: usize = 1500;
        // Consecutive NotFound cap: the replace gap is microseconds, so
        // a longer streak means the file is really gone (fail loudly,
        // never spin forever).
        const NOT_FOUND_STREAK_CAP: usize = 1000;
        let stop = Arc::new(AtomicBool::new(false));
        let writer_stop = stop.clone();
        let writer_target = target.clone();
        let writer = std::thread::spawn(move || {
            let tmp = writer_target.with_extension("toml.tmp");
            for i in 0..ITERATIONS {
                let content = if i % 2 == 0 { content_b } else { content_a };
                std::fs::write(&tmp, content).unwrap();
                rename_for_swap(&tmp, &writer_target);
                if writer_stop.load(Ordering::Relaxed) {
                    break;
                }
            }
        });

        let mut checked = 0usize;
        let mut not_found_streak = 0usize;
        while checked < ITERATIONS {
            let src = match MechanismRegistrySource::load(Some(target.as_path())) {
                Ok(src) => src,
                // A rename landing mid-read can only yield complete A or B
                // on POSIX (atomic rename). On Windows the replace gap can
                // additionally surface as NotFound ("(os error 2)" — the
                // locale-independent raw-code suffix of the io::Error
                // Display); retry those, fail loudly on anything else so a
                // pairing violation is never masked by a skip.
                Err(e) if e.contains("(os error 2)") => {
                    not_found_streak += 1;
                    assert!(
                        not_found_streak <= NOT_FOUND_STREAK_CAP,
                        "load hit NotFound {not_found_streak} times in a row; \
                         the swapped file is really gone: {e}"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    continue;
                }
                Err(e) => panic!("load must succeed on atomically-swapped valid files: {e}"),
            };
            not_found_streak = 0;
            let payload = src.current().unwrap();
            let has_a = payload.params.iter().any(|e| e.mechanisms.contains(&0x8000C302));
            let has_b = payload.params.iter().any(|e| e.mechanisms.contains(&0x8000C303));
            if payload.revision == rev_a {
                assert!(
                    has_a && !has_b,
                    "W1-C3-02: revision names content A but payload parsed differently"
                );
            } else if payload.revision == rev_b {
                assert!(
                    has_b && !has_a,
                    "W1-C3-02: revision names content B but payload parsed differently"
                );
            } else {
                panic!("W1-C3-02: revision {} matches neither swapped content", payload.revision);
            }
            checked += 1;
        }
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        assert_eq!(checked, ITERATIONS);
    }

    // W1-C3-26: a poisoned registry lock fails closed with an error on
    // every accessor — never an expect-panic on the request path.
    #[test]
    fn poisoned_lock_fails_closed_without_panic() {
        let src = MechanismRegistrySource::load(None).unwrap();
        // Poison the RwLock: panic while holding the write guard.
        let snapshot = src.snapshot.clone();
        let poisoning = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = snapshot.write().expect("write guard");
            panic!("intentional poison for W1-C3-26");
        }));
        assert!(poisoning.is_err(), "poisoning panic must have fired");
        assert!(src.snapshot.is_poisoned());
        let err = src.current().unwrap_err();
        assert!(err.contains("poisoned"), "current() must fail closed: {err}");
        let err = src.current_registry().unwrap_err();
        assert!(err.contains("poisoned"), "current_registry() must fail closed: {err}");
        let err = src.reload().unwrap_err();
        assert!(err.contains("poisoned"), "reload() must fail closed: {err}");
    }

    #[test]
    fn reload_failure_retains_current_payload() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(f, "[[params]]\nshape=\"gcm\"\nmechanisms=[1]\n").unwrap();
        let src = MechanismRegistrySource::load(Some(f.path())).unwrap();
        let before = src.current().unwrap();

        // Delete the file so reload fails.
        let path = f.path().to_path_buf();
        drop(f);
        std::fs::remove_file(&path).ok();
        // Re-create directly to remove (NamedTempFile drop already may unlink, but be sure).
        let _ = std::fs::remove_file(&path);

        let err = src.reload().expect_err("reload must fail without file");
        assert!(err.contains("failed to read mechanism registry"), "actual: {err}");

        let after = src.current().unwrap();
        // Same Arc instance: payload was not replaced on failure.
        assert!(Arc::ptr_eq(&before, &after), "payload must not change on reload failure");
    }
}
