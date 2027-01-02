//! Tamper-evident audit sink (ADR-0012, G1 Task 5).
//!
//! A bounded MPSC channel feeds a background writer task that writes tamper-evident
//! JSONL audit logs to disk with rotation, an anchor file, and Ed25519-signed
//! checkpoints.
//!
//! Audit is off by default (`[audit]` section absent or `dir` unset). When off,
//! `spawn_audit_sink` returns `Ok(None)` with zero behaviour change for existing
//! deployments.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use pkcs11_proxy_ng_audit::chain::record_hash;
use pkcs11_proxy_ng_audit::record::{from_jsonl, to_jsonl};
use pkcs11_proxy_ng_audit::sign::{Checkpoint, Signer};
use pkcs11_proxy_ng_audit::{AuditRecord, ChainState};

use crate::config::AuditConfig;
use crate::server::transport::check_private_file_perms;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Outcome of a single [`AuditSink::emit`] call.
///
/// Replaces the old `Result<(), AuditDropped>` so that fail-open drops are
/// distinguishable from fail-closed rejections at the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmitOutcome {
    /// Record was accepted and queued for writing.
    Queued,
    /// Record was silently dropped (fail-open class; channel at or below
    /// `fail_closed_reserve`, or channel was full).  The drop counter was
    /// incremented.  The calling operation SHOULD proceed normally.
    DroppedFailOpen,
    /// Record was rejected because the channel is full, the writer has exited,
    /// or the writer's last write failed (fail-closed class).  The calling operation MUST be aborted.
    RejectedFailClosed,
}

/// Clonable handle to the background audit writer task.
///
/// Obtained from [`spawn_audit_sink`]. All clones share the same underlying
/// channel and dropped counter.
#[derive(Clone)]
pub struct AuditSink {
    /// `None` in a worker process, whose records go to the front process.
    tx: Option<tokio::sync::mpsc::Sender<WriterMsg>>,
    /// In a worker until it serves calls: the records of its start.
    startup: Arc<std::sync::Mutex<Option<Vec<AuditRecord>>>>,
    dropped: Arc<AtomicU64>,
    /// Slots reserved exclusively for fail-closed record classes.
    /// When `tx.capacity() <= fail_closed_reserve`, DataPlane records are
    /// rejected fail-open WITHOUT occupying a slot (C1 invariant).
    fail_closed_reserve: usize,
    /// Mirror of `AuditConfig::data_plane`. When `false`, handlers skip
    /// DataPlane emission entirely — zero overhead beyond a single bool check.
    data_plane: bool,
    /// Set by the writer while records cannot be written; see
    /// [`WriterState::record`].
    write_failed: Arc<AtomicBool>,
}

impl AuditSink {
    /// The sink of a worker process: the record of a call goes to the front
    /// process together with the answer (ADR-0017).
    pub fn for_worker(data_plane: bool) -> Self {
        Self {
            tx: None,
            startup: Arc::new(std::sync::Mutex::new(Some(Vec::new()))),
            dropped: Arc::default(),
            fail_closed_reserve: 0,
            data_plane,
            write_failed: Arc::default(),
        }
    }

    /// The records of a worker's start. After this only calls make records.
    pub fn take_startup_records(&self) -> Vec<AuditRecord> {
        self.startup.lock().unwrap_or_else(|e| e.into_inner()).take().unwrap_or_default()
    }

    fn hand_to_front_process(&self, rec: AuditRecord) -> EmitOutcome {
        #[cfg(unix)]
        if let Some(notes) = super::separate::Notes::current() {
            notes.record(rec);
            return EmitOutcome::Queued;
        }
        match &mut *self.startup.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(startup) => {
                startup.push(rec);
                EmitOutcome::Queued
            }
            None => {
                tracing::error!(method = %rec.method, "audit record outside of a call");
                EmitOutcome::RejectedFailClosed
            }
        }
    }

    /// Returns `true` when DataPlane-class emission is enabled for this sink.
    ///
    /// Handlers gate their DataPlane `emit_auth_event` calls on this check so
    /// that, when data-plane audit is off (the default), there is zero overhead
    /// beyond a single bool read — no record is constructed, no channel send is
    /// attempted.
    pub fn data_plane_enabled(&self) -> bool {
        self.data_plane
    }

    /// Build a sink backed by a saturated channel (capacity 1, already full,
    /// no reader) with `data_plane = true`. Every `emit` call for a DataPlane
    /// record returns `DroppedFailOpen` immediately. Used in handler unit tests
    /// that verify the fail-open contract without requiring direct access to the
    /// private `WriterMsg` type.
    #[cfg(test)]
    pub(crate) fn new_saturated_for_test() -> Self {
        use pkcs11_proxy_ng_audit::EventClass;
        let (tx, _rx) = tokio::sync::mpsc::channel::<WriterMsg>(1);
        // Fill the one slot so every subsequent send fails with Full.
        let _ = tx.try_send(WriterMsg::Record(Box::new(AuditRecord {
            schema_version: pkcs11_proxy_ng_audit::AUDIT_SCHEMA_VERSION,
            seq: 0,
            ts_unix_ms: 0,
            ts_monotonic_ns: 0,
            prev_hash: String::new(),
            request_id: String::new(),
            identity: None,
            method: "__TEST_SATURATE__".into(),
            class: EventClass::System,
            slot: None,
            session: None,
            object_ref: None,
            ck_rv: 0,
            latency_us: 0,
            dropped_count: None,
        })));
        Self {
            tx: Some(tx),
            startup: Arc::default(),
            dropped: Arc::new(AtomicU64::new(0)),
            fail_closed_reserve: 0,
            data_plane: true,
            write_failed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Emit one audit record to the writer task.
    ///
    /// Returns an [`EmitOutcome`] describing what happened:
    ///
    /// - **DataPlane** (fail-open): if available capacity is at or below the
    ///   configured `fail_closed_reserve`, the record is dropped immediately
    ///   without touching the channel (`DroppedFailOpen`); the drop counter is
    ///   incremented.  This reserves those slots for fail-closed classes even
    ///   under a data-plane flood (C1).  If capacity is above the reserve,
    ///   `try_send` is attempted; Full or Closed → `DroppedFailOpen`.
    ///
    /// - **Fail-closed** (Auth, KeyMgmt, Admin, System, Deny): `try_send` is
    ///   attempted directly.  Full, Closed, or a writer whose last write
    ///   failed (e.g. disk full) → `RejectedFailClosed`; the
    ///   caller MUST abort the operation.  The `dropped` counter is NOT
    ///   incremented here — callers map `RejectedFailClosed` to
    ///   `record_audit_dropped()` themselves so that the resilience metric
    ///   remains accurate regardless of call site.
    pub fn emit(&self, rec: AuditRecord) -> EmitOutcome {
        let class = rec.class;
        let Some(tx) = &self.tx else { return self.hand_to_front_process(rec) };

        if !class.fail_closed() {
            // DataPlane: enforce the fail-closed capacity reserve first.
            if tx.capacity() <= self.fail_closed_reserve {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return EmitOutcome::DroppedFailOpen;
            }
            return match tx.try_send(WriterMsg::Record(Box::new(rec))) {
                Ok(()) => EmitOutcome::Queued,
                Err(_) => {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    EmitOutcome::DroppedFailOpen
                }
            };
        }

        // Fail-closed path: try to send; do not increment `dropped` here.
        // While writes fail the record is still queued, because writing it
        // is what detects recovery, but the operation is refused.
        match tx.try_send(WriterMsg::Record(Box::new(rec))) {
            Ok(()) if !self.write_failed.load(Ordering::Relaxed) => EmitOutcome::Queued,
            _ => EmitOutcome::RejectedFailClosed,
        }
    }

    /// Signal the writer task to fsync + write a final checkpoint, then wait
    /// for the acknowledgement before returning.
    pub async fn flush(&self) -> io::Result<()> {
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        // If send fails the writer is gone; that is not an error for the flusher.
        let Some(tx) = &self.tx else { return Ok(()) };
        let _ = tx.send(WriterMsg::Flush(ack_tx)).await;
        ack_rx.await.unwrap_or(Ok(()))
    }

    /// T10 shutdown-lifetime fault injection (hook builds only): arm a
    /// one-shot park on the next writer `Flush`, simulating a wedged
    /// writer. The parked flush never acks; the thread stays parked
    /// until process exit (child-contained in tests).
    #[cfg(feature = "native-owner-test-hooks")]
    pub async fn arm_flush_park_for_test(&self) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(WriterMsg::ArmFlushPark).await;
        }
    }

    /// Number of records silently dropped due to a full channel.
    /// Only fail-open (DataPlane) records are counted here.
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Internal channel message
// ---------------------------------------------------------------------------

enum WriterMsg {
    Record(Box<AuditRecord>),
    Flush(tokio::sync::oneshot::Sender<io::Result<()>>),
    /// A2: time-triggered checkpoint request from the periodic timer task.
    ///
    /// The writer seals the current log tail with a signed checkpoint when
    /// `records_since_checkpoint > 0` and a signer is configured, ensuring
    /// low-volume auth-only logs get sealed even if they never reach 100
    /// records (the count-based trigger).
    Checkpoint,
    /// T10 shutdown-lifetime fault injection (hook builds only): arm a
    /// one-shot park on the next `Flush`, simulating a wedged writer.
    #[cfg(feature = "native-owner-test-hooks")]
    ArmFlushPark,
}

// ---------------------------------------------------------------------------
// Public constructor
// ---------------------------------------------------------------------------

/// Owner of the audit background tasks' join handles (T10 phase 3).
///
/// The writer thread exits only on channel close, and the checkpoint
/// timer holds a sender clone — so an orderly join needs the timer
/// aborted first (see [`AuditShutdown::shutdown`]). Created only by
/// [`spawn_managed_audit_sink`].
pub struct AuditShutdown {
    writer: Option<tokio::task::JoinHandle<()>>,
    timer: Option<tokio::task::AbortHandle>,
}

/// Failure of a bounded audit-shutdown step (T10 phase 3). The
/// coordinator logs the reason and proceeds — a lost tail never blocks
/// native retirement.
#[derive(Debug)]
pub enum AuditShutdownError {
    /// `flush()` did not ack within the budget (wedged writer).
    FlushTimeout,
    /// `flush()` failed with an I/O error.
    FlushIo(io::Error),
    /// The writer thread did not exit within the budget after the
    /// channel closed (wedged writer).
    JoinTimeout,
    /// The writer thread panicked.
    WriterPanicked,
}

impl std::fmt::Display for AuditShutdownError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FlushTimeout => write!(f, "audit flush timed out"),
            Self::FlushIo(e) => write!(f, "audit flush failed: {e}"),
            Self::JoinTimeout => write!(f, "audit writer join timed out"),
            Self::WriterPanicked => write!(f, "audit writer panicked"),
        }
    }
}

impl AuditShutdown {
    /// T10 phase 3: bounded audit completion. `sink` is the
    /// coordinator's own sender clone, taken by value (still open: the
    /// flush ack needs the channel open); the caller must already have
    /// dropped the service (`svc`) so no handler can emit past this
    /// point.
    ///
    /// Order: flush within `budget`, abort the timer, drop `sink`
    /// (last sender → channel closes), join the writer within the
    /// leftover budget. Any step may fail with [`AuditShutdownError`];
    /// the coordinator logs and proceeds on every variant.
    pub async fn shutdown(
        mut self,
        sink: AuditSink,
        budget: std::time::Duration,
    ) -> Result<(), AuditShutdownError> {
        let start = std::time::Instant::now();
        let flush_outcome = tokio::time::timeout(budget, sink.flush()).await;
        match flush_outcome {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(AuditShutdownError::FlushIo(e)),
            Err(_) => return Err(AuditShutdownError::FlushTimeout),
        }
        // Release the timer's sender clone so the channel can close (the
        // audit.rs A2 prescription: an explicit cancel for the joining
        // path). `abort()` is idempotent and sync.
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
        drop(sink);
        let leftover = budget.saturating_sub(start.elapsed());
        let writer = self.writer.take().expect("shutdown consumes the writer once");
        match tokio::time::timeout(leftover, writer).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) if e.is_panic() => Err(AuditShutdownError::WriterPanicked),
            Ok(Err(_)) => Err(AuditShutdownError::JoinTimeout),
            Err(_) => Err(AuditShutdownError::JoinTimeout),
        }
    }
}

/// An audit sink plus its background-task shutdown owner (T10).
/// Production entry point; tests that only emit keep using
/// [`spawn_audit_sink`].
pub struct ManagedAuditSink {
    /// Clonable emitter handle (shared with the service).
    pub sink: AuditSink,
    /// Phase-3 shutdown owner (writer join + timer abort).
    pub shutdown: AuditShutdown,
}

/// Build and start an audit sink.
///
/// Returns `Ok(None)` when `cfg.dir` is `None` (audit disabled — zero behaviour
/// change for existing deployments).
///
/// When `cfg.dir` is `Some`, spawns the background writer (blocking
/// thread) and the checkpoint timer exactly like
/// [`spawn_managed_audit_sink`], but detaches both handles: for emitters
/// that never join (unit tests). Production shutdown uses the managed
/// form.
pub fn spawn_audit_sink(cfg: &AuditConfig) -> io::Result<Option<AuditSink>> {
    Ok(spawn_managed_audit_sink(cfg)?.map(|managed| managed.sink))
}

/// Build and start an audit sink, retaining the background tasks'
/// shutdown handles for the T10 coordinator.
///
/// When `cfg.dir` is `Some`:
/// 1. Creates the directory (mode 0700 on Unix) if missing.
/// 2. Validates `cfg.signing_key` private-key file permissions and loads the
///    32-byte seed.
/// 3. Reconstructs the chain tip deterministically from the active log tail
///    (falling back to the anchor, then genesis) — see [`reconstruct_chain_state`].
/// 4. Spawns the background writer on a blocking thread and the checkpoint
///    timer, retaining both handles in [`AuditShutdown`].
pub fn spawn_managed_audit_sink(cfg: &AuditConfig) -> io::Result<Option<ManagedAuditSink>> {
    let Some(ref dir) = cfg.dir else {
        return Ok(None);
    };

    create_audit_dir(dir)?;

    let signer = load_signer(cfg)?;
    // A2: only the signer-present path needs the periodic checkpoint task;
    // an unsigned checkpoint has no cryptographic value.
    let has_signer = signer.is_some();

    let (tx, rx) = tokio::sync::mpsc::channel(cfg.channel_capacity);
    let dropped = Arc::new(AtomicU64::new(0));

    let writer = WriterState::open(
        dir.clone(),
        signer,
        cfg.rotate_max_bytes,
        cfg.rotate_keep_files,
        cfg.checkpoint_interval_records,
        Arc::clone(&dropped),
    )?;
    let write_failed = Arc::clone(&writer.write_failed);
    // The writer does blocking `std::fs` I/O with `sync_all()`; keep it off the
    // async worker threads by running the loop on the blocking pool and draining
    // the tokio mpsc via `blocking_recv()`. The JoinHandle is retained for
    // the T10 phase-3 join (detached by `spawn_audit_sink` callers).
    let writer_handle = tokio::task::spawn_blocking(move || writer_task(writer, rx));

    // A2: spawn a time-based checkpoint task so low-volume auth-only logs get
    // sealed even if they never reach `checkpoint_interval_records`.
    // The task holds a Sender clone and exits when `send` fails, i.e. once the
    // WRITER side of the channel is gone. That clone keeps the channel open,
    // so the T10 phase-3 join aborts this task explicitly first (retained
    // AbortHandle); if phase 3 is skipped, runtime teardown still drops the
    // task while the blocking-pool join runs, so the writer observes the
    // close there instead.
    let mut timer_handle = None;
    if has_signer && cfg.checkpoint_interval_secs > 0 {
        let tx_timer = tx.clone();
        let interval_secs = cfg.checkpoint_interval_secs;
        let timer = tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;
                if tx_timer.send(WriterMsg::Checkpoint).await.is_err() {
                    // Writer channel closed — daemon shutting down.
                    break;
                }
            }
        });
        timer_handle = Some(timer.abort_handle());
    }

    Ok(Some(ManagedAuditSink {
        sink: AuditSink {
            tx: Some(tx),
            startup: Arc::default(),
            dropped,
            fail_closed_reserve: cfg.fail_closed_reserve,
            data_plane: cfg.data_plane,
            write_failed,
        },
        shutdown: AuditShutdown { writer: Some(writer_handle), timer: timer_handle },
    }))
}

// ---------------------------------------------------------------------------
// Directory creation
// ---------------------------------------------------------------------------

fn create_audit_dir(dir: &Path) -> io::Result<()> {
    if dir.exists() {
        // H3: reject a pre-existing group/world-writable directory — an
        // adversary-controllable write surface.  The signing key (0o077)
        // and config (0o022) are already checked by their own paths; keep
        // the audit directory to the same standard.
        #[cfg(unix)]
        {
            crate::config::check_not_group_or_world_writable(dir, "audit directory")
                .map_err(io::Error::other)?;
        }
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).recursive(true).create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

// ---------------------------------------------------------------------------
// Signing key loader
// ---------------------------------------------------------------------------

/// Read the audit signing seed into a bounded wiping owner (T15).
/// The read is capped at 33 bytes (one past valid) so a huge key file
/// can never balloon the daemon; anything but exactly 32 bytes is a
/// loud error that names no path or length. Every exit drops the
/// `Zeroizing` owner (mid-read I/O errors wipe the partial seed).
fn read_signer_seed(reader: impl std::io::Read) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let mut seed = zeroize::Zeroizing::new(Vec::with_capacity(33));
    reader.take(33).read_to_end(&mut seed)?;
    if seed.len() != 32 {
        return Err(std::io::Error::other("audit signing seed must contain exactly 32 bytes"));
    }
    Ok(seed)
}

fn load_signer(cfg: &AuditConfig) -> io::Result<Option<Signer>> {
    let Some(ref key_path) = cfg.signing_key else {
        return Ok(None);
    };
    check_private_file_perms(key_path, "audit.signing_key").map_err(io::Error::other)?;
    let seed = read_signer_seed(std::fs::File::open(key_path)?)?;
    Signer::from_seed_bytes(&seed).map(Some).map_err(|e| io::Error::other(e.to_string()))
}

// ---------------------------------------------------------------------------
// Anchor file (chain tip seal + verification aid)
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
struct AnchorFile {
    last_hash: String,
    /// The NEXT seq to assign (== the last written record's seq + 1), matching
    /// [`ChainState::last_seq`].
    last_seq: u64,
    /// W1-C2-09: byte length of the active file covered by this anchor. The
    /// anchor is written between records, so bytes `[0, active_bytes)` hold
    /// exactly the anchor-covered records and recovery only scans forward
    /// from this offset instead of parsing the whole (up to 64MiB) file.
    /// `#[serde(default)]` keeps pre-upgrade anchors readable: offset 0 is
    /// the full-scan fallback, i.e. the pre-fix behavior.
    #[serde(default)]
    active_bytes: u64,
}

/// Deterministically reconstruct the chain tip at startup (Critical #2).
///
/// The periodic anchor is written only on checkpoint/rotation/flush, so after a
/// crash it may lag behind the records already durable in `audit.jsonl`. Trusting
/// the anchor for the resume seq would then **re-issue** sequence numbers. Resume
/// order:
/// 1. Seek the active file to the anchor's persisted `active_bytes` tail
///    pointer (W1-C2-09; 0 for legacy/missing anchors) and take the LAST
///    valid record `r` at/after the offset, resuming at `last_seq = r.seq + 1`,
///    `last_hash = record_hash(&r.prev_hash, &r)`. The active file tail is
///    authoritative. Recovery reads only the post-checkpoint suffix —
///    O(records since the last checkpoint), not O(active file).
/// 2. Else if a usable anchor exists, resume from it — this covers the "just
///    rotated, new active file empty" case (where the anchor holds the last
///    rotated file's head) and the "no post-anchor records" case (where the
///    anchor-covered prefix is the tip).
/// 3. Else start from genesis.
fn reconstruct_chain_state(active_path: &Path, dir: &Path) -> io::Result<ChainState> {
    let (offset, anchored) = read_anchor_tail(dir);
    // T28-M1: an offset past EOF is only reachable via out-of-band
    // truncate/replace of the active file (in-band, offset <= len always).
    // Clamp to the full-scan fallback instead of returning the stale
    // anchor without scanning the real content.
    let offset = match std::fs::metadata(active_path) {
        Ok(meta) if offset > meta.len() => 0,
        _ => offset,
    };
    if let Ok(suffix) = read_active_suffix(active_path, offset) {
        let mut last_valid: Option<AuditRecord> = None;
        for line in suffix.lines() {
            if line.trim().is_empty() {
                continue;
            }
            // Tolerate a torn final line from a crash: keep the last line that
            // parses cleanly as the resume point.
            if let Ok(rec) = from_jsonl(line) {
                last_valid = Some(rec);
            }
        }
        if let Some(r) = last_valid {
            let last_hash = record_hash(&r.prev_hash, &r);
            return Ok(ChainState { last_hash, last_seq: r.seq + 1 });
        }
        // No valid record at/after the offset: with a real anchor the
        // anchor-covered prefix is the tip (records only append; the anchor
        // is written between records), matching the full scan's outcome.
        if let Some(chain) = anchored {
            return Ok(chain);
        }
    }
    load_chain_state(dir)
}

/// Read only the active-file bytes at/after `offset` (W1-C2-09).
///
/// A missing active file yields an empty tail (the caller falls through to
/// the anchor/genesis path, as before); a seek past EOF (truncated or
/// replaced file) likewise yields nothing. Other I/O and UTF-8 errors
/// propagate so the caller takes the loud anchor/genesis fallback.
fn read_active_suffix(active_path: &Path, offset: u64) -> io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match std::fs::File::open(active_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(e),
    };
    file.seek(SeekFrom::Start(offset))?;
    let mut suffix = String::new();
    file.read_to_string(&mut suffix)?;
    Ok(suffix)
}

/// Best-effort tail pointer plus the anchor's chain tip (W1-C2-09).
///
/// Returns `(0, None)` when the anchor is absent or unparseable — recovery
/// then scans from the start and [`load_chain_state`] stays the fail-loud
/// path for a corrupt anchor, exactly as before. Deliberately separate
/// from [`load_chain_state`]: that path errors loudly, this one must not.
fn read_anchor_tail(dir: &Path) -> (u64, Option<ChainState>) {
    let data = match std::fs::read(dir.join("audit.anchor.json")) {
        Ok(d) => d,
        Err(_) => return (0, None),
    };
    let anchor: AnchorFile = match serde_json::from_slice(&data) {
        Ok(a) => a,
        Err(_) => return (0, None),
    };
    let chain = ChainState { last_hash: anchor.last_hash, last_seq: anchor.last_seq };
    (anchor.active_bytes, Some(chain))
}

/// Anchor fallback for the resume path (empty/absent active file): resume the
/// chain tip from `audit.anchor.json`, or genesis if it is absent.
fn load_chain_state(dir: &Path) -> io::Result<ChainState> {
    let anchor_path = dir.join("audit.anchor.json");
    if !anchor_path.exists() {
        return Ok(ChainState::genesis());
    }
    let data = std::fs::read(&anchor_path)?;
    let anchor: AnchorFile = serde_json::from_slice(&data)
        .map_err(|e| io::Error::other(format!("malformed audit anchor: {e}")))?;
    Ok(ChainState { last_hash: anchor.last_hash, last_seq: anchor.last_seq })
}

/// Fsync a directory so a preceding `rename` is durable across power loss (#5).
///
/// On unix, renaming a file makes the new name visible but the directory entry
/// is not guaranteed on stable storage until the directory itself is fsynced.
/// No-op on non-unix (opening a directory as a file is not portable).
fn fsync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let dir_file = std::fs::File::open(dir)?;
        dir_file.sync_all()?;
    }
    let _ = dir;
    Ok(())
}

/// Atomically update the anchor file: write to `.tmp` → fsync file → rename →
/// fsync directory (so the rename survives power loss).
fn write_anchor(dir: &Path, chain: &ChainState, active_bytes: u64) -> io::Result<()> {
    let anchor =
        AnchorFile { last_hash: chain.last_hash.clone(), last_seq: chain.last_seq, active_bytes };
    let data = serde_json::to_vec(&anchor).map_err(|e| io::Error::other(e.to_string()))?;
    let tmp_path = dir.join("audit.anchor.json.tmp");
    {
        let mut f = audit_open_options().write(true).truncate(true).open(&tmp_path)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp_path, dir.join("audit.anchor.json"))?;
    fsync_dir(dir)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Rotation helpers
// ---------------------------------------------------------------------------

/// Returns the highest N from any `audit.<N>.jsonl` in `dir`, or 0 if none.
fn find_max_rotation_n(dir: &Path) -> io::Result<u64> {
    let mut max_n = 0u64;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(n) = parse_rotation_n(&name.to_string_lossy())
            && n > max_n
        {
            max_n = n;
        }
    }
    Ok(max_n)
}

/// Returns `Some(N)` for `audit.<N>.jsonl` names where N is all ASCII digits.
fn parse_rotation_n(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("audit.")?;
    let digits = rest.strip_suffix(".jsonl")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Prune rotated files, keeping only the `keep` newest (by N).
fn prune_rotated_files(dir: &Path, keep: u32) -> io::Result<()> {
    if keep == 0 {
        return Ok(());
    }
    let mut rotated: Vec<(u64, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(n) = parse_rotation_n(&name.to_string_lossy()) {
            rotated.push((n, entry.path()));
        }
    }
    if rotated.len() <= keep as usize {
        return Ok(());
    }
    rotated.sort_by_key(|(n, _)| *n);
    let to_delete = rotated.len() - keep as usize;
    for (_, path) in rotated.into_iter().take(to_delete) {
        let _ = std::fs::remove_file(path);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Checkpoint writer
// ---------------------------------------------------------------------------

fn write_checkpoint_line(
    dir: &Path,
    chain: &ChainState,
    ts_unix_ms: u64,
    record_count: u64,
    signer: &Signer,
) -> io::Result<()> {
    // seq = last assigned seq = last_seq - 1 (last_seq points to the NEXT slot).
    let seq = chain.last_seq.saturating_sub(1);
    let cp = Checkpoint { seq, chain_head_hash: chain.last_hash.clone(), ts_unix_ms, record_count };
    let sig = signer.sign_checkpoint(&cp);
    let line = serde_json::json!({
        "seq": cp.seq,
        "chain_head_hash": cp.chain_head_hash,
        "ts_unix_ms": cp.ts_unix_ms,
        "record_count": cp.record_count,
        "signature": sig,
    });
    let mut line_str = serde_json::to_string(&line).map_err(|e| io::Error::other(e.to_string()))?;
    line_str.push('\n');

    let cp_path = dir.join("audit.checkpoints.jsonl");
    let mut f = audit_open_options().append(true).open(&cp_path)?;
    f.write_all(line_str.as_bytes())?;
    Ok(())
}

/// Make an existing log end on a line boundary, so that the next record is not
/// glued to a line that a crash left unfinished. A final record that lacks only
/// its newline is kept, as [`reconstruct_chain_state`] resumes after it; any
/// other partial line is removed.
fn finish_last_line(active_path: &Path, file: &mut std::fs::File) -> io::Result<()> {
    use std::io::{Read as _, Seek as _};
    let mut reader = std::fs::File::open(active_path)?;
    let len = reader.metadata()?.len();
    if len == 0 {
        return Ok(());
    }
    let mut last = [0u8; 1];
    reader.seek(io::SeekFrom::Start(len - 1))?;
    reader.read_exact(&mut last)?;
    if last == *b"\n" {
        return Ok(());
    }

    let mut log = Vec::new();
    reader.rewind()?;
    reader.read_to_end(&mut log)?;
    let line_start = log.iter().rposition(|byte| *byte == b'\n').map_or(0, |newline| newline + 1);
    let complete =
        std::str::from_utf8(&log[line_start..]).is_ok_and(|line| from_jsonl(line).is_ok());
    if complete {
        return file.write_all(b"\n");
    }
    tracing::warn!(
        bytes = log.len() - line_start,
        "audit log ends in an unfinished record, probably from a crash; removing it"
    );
    truncate_log(file, active_path, line_start as u64)
}

/// Cut the active log back to its first `len` bytes.
#[cfg(not(windows))]
fn truncate_log(file: &std::fs::File, _path: &Path, len: u64) -> io::Result<()> {
    file.set_len(len)
}

/// Cut the active log back to its first `len` bytes. Windows does not let a
/// handle opened for appending change the length, so this takes a second one.
/// The path may name another file by now; never extend that one.
#[cfg(windows)]
fn truncate_log(_file: &std::fs::File, path: &Path, len: u64) -> io::Result<()> {
    let log = std::fs::OpenOptions::new().write(true).open(path)?;
    if log.metadata()?.len() < len {
        return Err(io::Error::other("the active audit log was replaced"));
    }
    log.set_len(len)
}

/// Options for creating an audit file. The files name principals, keys and
/// operations, so new ones are owner-only whatever the umask; a file that
/// already exists keeps the mode its operator gave it.
fn audit_open_options() -> std::fs::OpenOptions {
    let mut options = std::fs::OpenOptions::new();
    options.create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

// ---------------------------------------------------------------------------
// Writer task state
// ---------------------------------------------------------------------------

struct WriterState {
    dir: PathBuf,
    chain: ChainState,
    file: std::fs::File,
    /// Length of the complete records in `file`.
    file_bytes: u64,
    /// A failed write may have left part of a line after `file_bytes`.
    torn_tail: bool,
    signer: Option<Signer>,
    rotate_max_bytes: u64,
    rotate_keep_files: u32,
    /// Records between two signed checkpoints.
    checkpoint_interval: u64,
    /// Process-local count of records written since THIS sink was started. It is
    /// reset to 0 on every restart (it is not persisted or resumed), so it is an
    /// informational field in checkpoints, not a chain-wide total.
    record_count: u64,
    /// Records written since the last checkpoint (resets to 0 at each checkpoint).
    records_since_checkpoint: u64,
    /// Shared fail-open drop counter (same Arc as `AuditSink::dropped`).
    /// Read by the writer to detect gaps and emit gap-sentinel records.
    dropped: Arc<AtomicU64>,
    /// The value of `dropped` as of the last gap-sentinel (or zero at start).
    /// Used to compute the delta for each new sentinel.
    last_seen_dropped: u64,
    /// Shared with every [`AuditSink`] clone.
    write_failed: Arc<AtomicBool>,
}

impl WriterState {
    fn open(
        dir: PathBuf,
        signer: Option<Signer>,
        rotate_max_bytes: u64,
        rotate_keep_files: u32,
        checkpoint_interval: u64,
        dropped: Arc<AtomicU64>,
    ) -> io::Result<Self> {
        let active_path = dir.join("audit.jsonl");
        // Resume the chain tip from the active-file tail (never the periodic
        // anchor seq) so a crash cannot re-issue sequence numbers (Critical #2).
        let chain = reconstruct_chain_state(&active_path, &dir)?;
        let mut file = audit_open_options().append(true).open(&active_path)?;
        finish_last_line(&active_path, &mut file)?;
        let file_bytes = file.metadata()?.len();
        Ok(Self {
            dir,
            chain,
            file,
            file_bytes,
            torn_tail: false,
            signer,
            rotate_max_bytes,
            rotate_keep_files,
            checkpoint_interval,
            record_count: 0,
            records_since_checkpoint: 0,
            dropped,
            last_seen_dropped: 0,
            write_failed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// If any fail-open drops have accumulated since the last sentinel, write a
    /// gap-sentinel record into the chain before the real record.
    ///
    /// The sentinel is a normal `AuditRecord` with `method = "__AUDIT_GAP__"`,
    /// `class = System`, and `dropped_count = Some(delta)`.  It is chained
    /// normally, making the drop run visible and tamper-evident.
    fn maybe_write_gap_sentinel(&mut self) -> io::Result<()> {
        let current = self.dropped.load(Ordering::Relaxed);
        if current <= self.last_seen_dropped {
            return Ok(());
        }
        let delta = current - self.last_seen_dropped;

        let ts_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let mut sentinel = AuditRecord {
            schema_version: pkcs11_proxy_ng_audit::AUDIT_SCHEMA_VERSION,
            seq: 0,
            ts_unix_ms,
            ts_monotonic_ns: 0,
            prev_hash: String::new(),
            request_id: String::new(),
            identity: None,
            method: "__AUDIT_GAP__".to_string(),
            class: pkcs11_proxy_ng_audit::EventClass::System,
            slot: None,
            session: None,
            object_ref: None,
            ck_rv: 0,
            latency_us: 0,
            dropped_count: Some(delta),
        };
        self.append(&mut sentinel)?;
        self.last_seen_dropped = current;
        self.checkpoint_if_due()
    }

    /// Append one record to the log. The chain advances only once the whole
    /// line is written, so after an error the next record takes its place.
    fn append(&mut self, rec: &mut AuditRecord) -> io::Result<()> {
        use std::io::Seek as _;
        if self.torn_tail {
            truncate_log(&self.file, &self.dir.join("audit.jsonl"), self.file_bytes)?;
            // A rotated log is not opened in append mode.
            self.file.seek(io::SeekFrom::Start(self.file_bytes))?;
            self.torn_tail = false;
        }

        let mut next =
            ChainState { last_hash: self.chain.last_hash.clone(), last_seq: self.chain.last_seq };
        next.append(rec);
        let line = to_jsonl(rec);
        let line_bytes = line.len() as u64;

        // Rotate before writing if the new line would push the active file over the limit.
        // Never rotate an empty file (avoids infinite loop on a single oversized record).
        if self.file_bytes > 0 && self.file_bytes + line_bytes > self.rotate_max_bytes {
            self.rotate()?;
        }

        self.file.write_all(line.as_bytes()).inspect_err(|_| self.torn_tail = true)?;
        self.chain = next;
        self.file_bytes += line_bytes;
        self.record_count += 1;
        self.records_since_checkpoint += 1;
        Ok(())
    }

    fn checkpoint_if_due(&mut self) -> io::Result<()> {
        if self.records_since_checkpoint >= self.checkpoint_interval {
            self.do_checkpoint()?;
        }
        Ok(())
    }

    /// Write one record, after a sentinel for any gap before it. A record that
    /// cannot be written counts as dropped, so the next sentinel reports it.
    fn write_record(&mut self, mut rec: AuditRecord) -> io::Result<()> {
        self.maybe_write_gap_sentinel().and_then(|()| self.append(&mut rec)).inspect_err(|_| {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        })?;
        self.checkpoint_if_due()
    }

    /// Write one queued record and publish whether it worked, so that
    /// [`AuditSink::emit`] refuses fail-closed classes while the sink
    /// cannot record them (ADR-0012). The next successful write reopens it.
    fn record(&mut self, rec: AuditRecord) {
        let result = self.write_record(rec);
        self.write_failed.store(result.is_err(), Ordering::Relaxed);
        if let Err(e) = result {
            tracing::error!(error = %e, "audit writer: failed to write record");
        }
    }

    /// Rotate the active log: fsync + rename audit.jsonl → audit.<N>.jsonl,
    /// open a fresh audit.jsonl, prune old rotated files, update the anchor.
    fn rotate(&mut self) -> io::Result<()> {
        self.file.sync_all()?;
        let next_n = find_max_rotation_n(&self.dir)? + 1;
        let rotated_path = self.dir.join(format!("audit.{next_n}.jsonl"));
        // Rename while holding the fd is safe on Unix: the fd still references
        // the old inode; the new path gets a fresh inode.
        std::fs::rename(self.dir.join("audit.jsonl"), &rotated_path)?;
        // Make the rotation rename durable before continuing (#5).
        fsync_dir(&self.dir)?;
        self.file =
            audit_open_options().write(true).truncate(true).open(self.dir.join("audit.jsonl"))?;
        self.file_bytes = 0;
        prune_rotated_files(&self.dir, self.rotate_keep_files)?;
        write_anchor(&self.dir, &self.chain, self.file_bytes)?;
        Ok(())
    }

    /// Write a signed checkpoint (if signer is configured), reset the
    /// interval counter, and update the anchor.
    fn do_checkpoint(&mut self) -> io::Result<()> {
        if let Some(ref signer) = self.signer {
            write_checkpoint_line(
                &self.dir,
                &self.chain,
                now_unix_ms(),
                self.record_count,
                signer,
            )?;
        }
        self.records_since_checkpoint = 0;
        write_anchor(&self.dir, &self.chain, self.file_bytes)?;
        Ok(())
    }

    /// Fsync the active file, write a final checkpoint if there are uncheck-
    /// pointed records, and update the anchor.
    fn flush(&mut self) -> io::Result<()> {
        // Seal any trailing fail-open drop run into the chain BEFORE the fsync
        // so the sentinel is durable in the log (not left pending until the
        // next real record arrives).  This ensures verify_dir sees the correct
        // dropped_count even when no subsequent record follows the drop run.
        self.maybe_write_gap_sentinel()?;
        self.file.sync_all()?;
        if self.records_since_checkpoint > 0 {
            self.do_checkpoint()?; // do_checkpoint writes the anchor
        } else {
            write_anchor(&self.dir, &self.chain, self.file_bytes)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Background writer task
// ---------------------------------------------------------------------------

/// Blocking writer loop, run on the tokio blocking pool via `spawn_blocking`.
///
/// Uses `blocking_recv()` / `try_recv()` on the mpsc receiver so the blocking
/// `std::fs` writes and `sync_all()` calls never run on an async worker thread.
fn writer_task(mut state: WriterState, mut rx: tokio::sync::mpsc::Receiver<WriterMsg>) {
    #[cfg(feature = "native-owner-test-hooks")]
    let mut flush_park_armed = false;
    while let Some(msg) = rx.blocking_recv() {
        match msg {
            WriterMsg::Record(rec) => {
                state.record(*rec);
            }
            #[cfg(feature = "native-owner-test-hooks")]
            WriterMsg::ArmFlushPark => {
                flush_park_armed = true;
            }
            WriterMsg::Flush(ack) => {
                // T10 hook builds: a parked flush never acks, simulating a
                // wedged writer. The thread stays parked until process exit
                // (child-contained in tests).
                #[cfg(feature = "native-owner-test-hooks")]
                if flush_park_armed {
                    // Park forever: `park()` may wake spuriously, so loop.
                    // Child-contained by design; the coordinator's bounded
                    // flush proves the timeout path, and the child exits
                    // with this thread leaked at runtime shutdown.
                    loop {
                        std::thread::park();
                    }
                }
                // Drain any buffered records before flushing.
                loop {
                    match rx.try_recv() {
                        Ok(WriterMsg::Record(rec)) => {
                            state.record(*rec);
                        }
                        Ok(WriterMsg::Flush(inner_ack)) => {
                            // A concurrent flush; our flush covers it.
                            let _ = inner_ack.send(Ok(()));
                        }
                        Ok(WriterMsg::Checkpoint) => {
                            // A time-triggered checkpoint is superseded by the
                            // flush that follows — no-op here.
                        }
                        #[cfg(feature = "native-owner-test-hooks")]
                        Ok(WriterMsg::ArmFlushPark) => {
                            // Armed during the drain: applies to the next
                            // flush, not the one already being served.
                            flush_park_armed = true;
                        }
                        Err(_) => break,
                    }
                }
                let result = state.flush();
                let _ = ack.send(result);
            }
            WriterMsg::Checkpoint => {
                // A2: time-triggered checkpoint. Seal the tail when there are
                // un-checkpointed records and a signer is configured.
                if state.records_since_checkpoint > 0
                    && state.signer.is_some()
                    && let Err(e) = state.do_checkpoint()
                {
                    tracing::error!(
                        error = %e,
                        "audit writer: failed time-triggered checkpoint"
                    );
                }
            }
        }
    }
    // Channel closed (daemon shutdown) — do a best-effort final flush.
    let _ = state.flush();
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use pkcs11_proxy_ng_audit::sign::Signer;
    use pkcs11_proxy_ng_audit::{AuditRecord, EventClass};

    use super::*;
    use crate::config::AuditConfig;

    fn make_record(class: EventClass) -> AuditRecord {
        AuditRecord {
            schema_version: pkcs11_proxy_ng_audit::AUDIT_SCHEMA_VERSION,
            seq: 0,
            ts_unix_ms: 1,
            ts_monotonic_ns: 1,
            prev_hash: String::new(),
            request_id: "r".into(),
            identity: None,
            method: "C_Sign".into(),
            class,
            slot: None,
            session: None,
            object_ref: None,
            ck_rv: 0,
            latency_us: 1,
            dropped_count: None,
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("audit-sink-{}-{}", std::process::id(), tag))
    }

    // T15: the seed reader accepts exactly 32 bytes into a wiping owner.
    // The owner type is pinned at compile time (no freed-memory reads);
    // the signer borrow carries the same bytes as a direct load.
    #[test]
    fn signer_seed_accepts_exactly_32_bytes_in_wiping_owner() {
        fn assert_wiping(_: &zeroize::Zeroizing<Vec<u8>>) {}
        let seed = read_signer_seed(std::io::Cursor::new([0x5Au8; 32])).unwrap();
        assert_wiping(&seed);
        assert_eq!(seed.len(), 32);
        assert_eq!(seed.as_slice(), &[0x5Au8; 32]);
        let via_reader = Signer::from_seed_bytes(&seed).unwrap().public_hex();
        let direct = Signer::from_seed_bytes(&[0x5Au8; 32]).unwrap().public_hex();
        assert_eq!(via_reader, direct, "same seed must yield the same signer key");
    }

    // T15: 0/31/33/large inputs are a loud fixed error (no path, no
    // length, no bytes); the 33-byte cap keeps huge files cheap.
    #[test]
    fn signer_seed_rejects_short_long_and_large_inputs() {
        for len in [0usize, 31, 33, 4096] {
            let input = vec![0xA5u8; len];
            let err = read_signer_seed(std::io::Cursor::new(input)).unwrap_err().to_string();
            assert_eq!(err, "audit signing seed must contain exactly 32 bytes", "len {len}");
        }
    }

    // T15: a reader yielding a secret prefix then failing propagates the
    // I/O error (not the length error); the partial seed stays inside
    // the dropped wiping owner by construction.
    #[test]
    fn signer_seed_propagates_mid_read_io_error() {
        struct FailAfterPrefix {
            prefix: &'static [u8],
            failed: bool,
        }

        impl std::io::Read for FailAfterPrefix {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.failed {
                    return Err(std::io::Error::other("boom"));
                }
                self.failed = true;
                let len = self.prefix.len().min(buf.len());
                buf[..len].copy_from_slice(&self.prefix[..len]);
                Ok(len)
            }
        }

        let reader = FailAfterPrefix { prefix: &[0x5A; 16], failed: false };
        let err = read_signer_seed(reader).unwrap_err().to_string();
        assert_eq!(err, "boom");
    }

    // T15: an absent key keeps prior behavior (unsigned sink, no
    // filesystem touch); a wrong-length key file fails with the fixed
    // seed error after the permission check passes.
    #[tokio::test]
    async fn load_signer_keeps_absent_key_and_rejects_bad_length() {
        let cfg = AuditConfig { dir: None, signing_key: None, ..Default::default() };
        assert!(load_signer(&cfg).unwrap().is_none());

        let dir = temp_dir("seedlen");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Both sides of the 32-byte boundary, end to end through
        // `load_signer` (perm check → open → fixed seed error).
        for (tag, len) in [("short", 31usize), ("long", 33usize)] {
            let key_path = dir.join(format!("signing-{tag}.key"));
            std::fs::write(&key_path, vec![0x11u8; len]).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            let cfg = AuditConfig {
                dir: Some(dir.clone()),
                signing_key: Some(key_path),
                ..Default::default()
            };
            // (`unwrap_err` needs `Signer: Debug`; `.err()` does not.)
            let err = load_signer(&cfg).err().expect("bad length must fail").to_string();
            assert_eq!(err, "audit signing seed must contain exactly 32 bytes", "len {len}");
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Test 1: rotation + PRUNING + pruning-aware chain verification.
    ///
    /// A small `rotate_keep_files` forces old rotated files to be pruned, so the
    /// retained chain is a suffix (`first_seq > 0`). The pruning-aware verifier
    /// must still report `chain_ok` with no gaps in the retained range.
    #[tokio::test]
    async fn test_basic_rotation_and_verify() {
        let dir = temp_dir("basic");
        let _ = std::fs::remove_dir_all(&dir);

        let cfg = AuditConfig {
            dir: Some(dir.clone()),
            rotate_max_bytes: 512, // tiny limit → many rotations with ~250-byte records
            // Small keep value → the oldest rotated files ARE pruned, exercising
            // the pruning-aware verifier (a pruned prefix is not a gap).
            rotate_keep_files: 2,
            ..Default::default()
        };

        let sink = spawn_audit_sink(&cfg).unwrap().expect("sink should be created");

        let classes = [
            EventClass::Auth,
            EventClass::DataPlane,
            EventClass::KeyMgmt,
            EventClass::System,
            EventClass::Admin,
        ];
        for i in 0..50usize {
            // emit() returns EmitOutcome; any outcome is fine for this rotation test.
            let _ = sink.emit(make_record(classes[i % classes.len()]));
        }
        sink.flush().await.unwrap();

        let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, None).unwrap();
        assert!(report.chain_ok, "pruned chain must still verify after flush: {report:?}");
        assert!(report.gaps.is_empty(), "no seq gaps in the retained range: {:?}", report.gaps);
        assert!(report.head_matches_anchor, "anchor must seal the retained head");
        assert_eq!(report.last_seq, 49, "last seq is 49 (50 records emitted)");
        assert!(
            report.first_seq > 0,
            "pruning must have dropped the oldest records (first_seq={})",
            report.first_seq
        );
        assert!(report.records < 50, "pruning must have removed some records: {}", report.records);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Test 2: Ed25519-signed checkpoints round-trip through `verify_dir`.
    #[tokio::test]
    async fn test_signed_checkpoints() {
        let dir = temp_dir("signed");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let seed: [u8; 32] = [0x5Au8; 32];
        let key_path = dir.join("signing.key");
        std::fs::write(&key_path, seed).unwrap();
        // Private key material must be owner-only, or the sink refuses to load it.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let public_hex = Signer::from_seed_bytes(&seed).unwrap().public_hex();

        let cfg = AuditConfig {
            dir: Some(dir.clone()),
            signing_key: Some(key_path),
            rotate_max_bytes: 64 * 1024, // large enough to avoid rotation
            rotate_keep_files: 10,
            checkpoint_interval_records: 20,
            ..Default::default()
        };

        let sink = spawn_audit_sink(&cfg).unwrap().expect("signed sink should be created");

        // Emit more than `checkpoint_interval_records` to trigger at least one periodic checkpoint.
        for _ in 0..110 {
            assert_eq!(sink.emit(make_record(EventClass::DataPlane)), EmitOutcome::Queued);
        }
        sink.flush().await.unwrap();

        let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, Some(&public_hex)).unwrap();
        assert!(report.chain_ok, "chain must be valid");
        assert_eq!(report.records, 110);
        assert!(report.signature_checked, "signature checking must have been attempted");
        assert!(
            report.checkpoints_verified >= 5,
            "one signed checkpoint for 20 records: {report:?}"
        );
        assert_eq!(report.checkpoints_failed, 0, "no failed checkpoints");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Test 3: fail-closed vs fail-open policy on a saturated channel.
    ///
    /// We construct the sink directly with a channel of capacity 1 that is
    /// already full (no reader), avoiding any timing race.
    #[tokio::test]
    async fn test_fail_policy_saturated_channel() {
        let (tx, _rx) = tokio::sync::mpsc::channel::<WriterMsg>(1);
        let dropped = Arc::new(AtomicU64::new(0));

        // Fill the channel to capacity.
        tx.try_send(WriterMsg::Record(Box::new(make_record(EventClass::System)))).unwrap();

        // fail_closed_reserve = 0 so we test the try_send-full path rather than
        // the reserve-guard path for DataPlane.
        let sink = AuditSink {
            tx: Some(tx),
            startup: Arc::default(),
            dropped: dropped.clone(),
            fail_closed_reserve: 0,
            data_plane: true,
            write_failed: Arc::default(),
        };

        // Auth is fail-closed → RejectedFailClosed when channel is full.
        assert_eq!(
            sink.emit(make_record(EventClass::Auth)),
            EmitOutcome::RejectedFailClosed,
            "fail-closed Auth must return RejectedFailClosed on full channel"
        );

        // DataPlane is fail-open → DroppedFailOpen + dropped counter increments.
        assert_eq!(
            sink.emit(make_record(EventClass::DataPlane)),
            EmitOutcome::DroppedFailOpen,
            "fail-open DataPlane must return DroppedFailOpen on full channel"
        );
        assert_eq!(sink.dropped_count(), 1, "dropped counter must reflect the DataPlane drop");

        // A second fail-closed class also rejects without changing the dropped counter.
        assert_eq!(sink.emit(make_record(EventClass::KeyMgmt)), EmitOutcome::RejectedFailClosed);
        assert_eq!(
            sink.dropped_count(),
            1,
            "dropped counter must not increment for fail-closed rejects"
        );
    }

    /// ADR-0012: a fail-closed class must be refused while the sink cannot
    /// record it. `/dev/full` fails every write with a real `ENOSPC`. The
    /// first record is accepted (the failure is not known yet); once the
    /// writer has hit the error, fail-closed classes are refused until a
    /// write succeeds again.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn fail_closed_classes_are_refused_while_writes_fail() {
        let dir = temp_dir("write-failure");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dropped = Arc::new(AtomicU64::new(0));
        let mut state =
            WriterState::open(dir.clone(), None, u64::MAX, 1, 100, Arc::clone(&dropped)).unwrap();
        let healthy_file = std::mem::replace(
            &mut state.file,
            std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap(),
        );
        let (tx, mut rx) = tokio::sync::mpsc::channel::<WriterMsg>(8);
        let sink = AuditSink {
            tx: Some(tx),
            startup: Arc::default(),
            dropped,
            fail_closed_reserve: 0,
            data_plane: true,
            write_failed: Arc::clone(&state.write_failed),
        };

        assert_eq!(sink.emit(make_record(EventClass::Auth)), EmitOutcome::Queued);
        let WriterMsg::Record(rec) = rx.recv().await.unwrap() else { panic!("expected a record") };
        state.record(*rec);

        assert_eq!(sink.emit(make_record(EventClass::Auth)), EmitOutcome::RejectedFailClosed);
        assert_eq!(
            sink.emit(make_record(EventClass::DataPlane)),
            EmitOutcome::Queued,
            "fail-open classes keep their policy"
        );

        // The refused record is still queued: writing it once space is back
        // is what proves recovery and reopens the gate.
        state.file = healthy_file;
        let WriterMsg::Record(rec) = rx.recv().await.unwrap() else { panic!("expected a record") };
        state.record(*rec);
        assert_eq!(sink.emit(make_record(EventClass::KeyMgmt)), EmitOutcome::Queued);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A disk that fills up can take part of a line before the write fails.
    /// Once there is room again the log must verify, and say what it lost.
    #[cfg(target_os = "linux")]
    #[test]
    fn log_verifies_after_a_write_that_failed_midway() {
        let dir = temp_dir("write-midway");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut state =
            WriterState::open(dir.clone(), None, u64::MAX, 1, 100, Arc::new(AtomicU64::new(0)))
                .unwrap();
        state.record(make_record(EventClass::Auth));

        let mut log = std::mem::replace(
            &mut state.file,
            std::fs::OpenOptions::new().write(true).open("/dev/full").unwrap(),
        );
        state.record(make_record(EventClass::Auth));
        assert!(state.write_failed.load(Ordering::Relaxed));
        log.write_all(b"{\"schema_version\": 1, \"se").unwrap();
        state.file = log;

        state.record(make_record(EventClass::Auth));
        assert!(!state.write_failed.load(Ordering::Relaxed));
        state.flush().unwrap();

        let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, None).unwrap();
        assert!(report.chain_ok, "{report:?}");
        assert_eq!(report.records, 3, "two records and the gap sentinel");
        let log = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(log.contains("\"dropped_count\":1"), "the lost record is reported: {log}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The repair itself on every platform, for a log opened at startup and for
    /// one opened by rotation, which use different file access modes.
    #[test]
    fn unfinished_line_is_removed_before_the_next_record() {
        for rotated in [false, true] {
            let dir = temp_dir(if rotated { "torn-rotated" } else { "torn-opened" });
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let mut state =
                WriterState::open(dir.clone(), None, u64::MAX, 1, 100, Arc::new(AtomicU64::new(0)))
                    .unwrap();
            state.write_record(make_record(EventClass::Auth)).unwrap();
            if rotated {
                state.rotate().unwrap();
                state.write_record(make_record(EventClass::Auth)).unwrap();
            }
            state.file.write_all(b"{\"schema_version\": 1, \"se").unwrap();
            state.torn_tail = true;

            state.write_record(make_record(EventClass::Auth)).unwrap();
            state.flush().unwrap();

            let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, None).unwrap();
            assert!(report.chain_ok, "rotated {rotated}: {report:?}");
            assert_eq!(report.records, if rotated { 3 } else { 2 });
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// The same after a crash: the first record of the new process must not be
    /// glued to the line the old one left unfinished. A line that only lacks
    /// its newline is a complete record and stays.
    #[test]
    fn log_verifies_after_a_crash_midway_through_a_line() {
        for lost in ["\n", "\"}\n"] {
            let dir = temp_dir("crash-midway");
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let open = || {
                WriterState::open(dir.clone(), None, u64::MAX, 1, 100, Arc::new(AtomicU64::new(0)))
                    .unwrap()
            };
            let mut state = open();
            state.write_record(make_record(EventClass::Auth)).unwrap();
            state.write_record(make_record(EventClass::Auth)).unwrap();
            drop(state);
            let path = dir.join("audit.jsonl");
            let len = std::fs::metadata(&path).unwrap().len() - lost.len() as u64;
            std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(len).unwrap();

            let mut state = open();
            state.write_record(make_record(EventClass::Auth)).unwrap();
            state.flush().unwrap();
            let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, None).unwrap();
            assert!(report.chain_ok, "lost {lost:?}: {report:?}");
            assert_eq!(report.records, if lost == "\n" { 3 } else { 2 });
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// Audit files name identities and key operations, so they must not be
    /// readable by other local users even if the directory is.
    #[cfg(unix)]
    #[tokio::test]
    async fn audit_files_are_owner_only_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("file-modes");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let signer = Signer::from_seed_bytes(&[9u8; 32]).unwrap();
        let mut state =
            WriterState::open(dir.clone(), Some(signer), 1, 3, 100, Arc::new(AtomicU64::new(0)))
                .unwrap();
        // rotate_max_bytes = 1 rotates before the second record.
        state.write_record(make_record(EventClass::Auth)).unwrap();
        state.write_record(make_record(EventClass::Auth)).unwrap();
        state.flush().unwrap();

        let mut seen = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let mode = entry.metadata().unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{:?} has mode {mode:o}", entry.file_name());
            seen += 1;
        }
        assert!(seen >= 4, "expected active, rotated, checkpoint and anchor files, got {seen}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Test 4: audit disabled (dir = None) → Ok(None), no side effects.
    #[test]
    fn test_audit_off_returns_none() {
        let cfg = AuditConfig::default();
        let result = spawn_audit_sink(&cfg).unwrap();
        assert!(result.is_none(), "audit disabled must return Ok(None)");
    }

    /// Test 5 (fix Critical #2): after a crash the writer resumes from the file
    /// tail, NOT the (possibly stale) periodic anchor, so seqs are never
    /// re-issued.
    ///
    /// We reproduce a crash deterministically: 150 records are durable in
    /// `audit.jsonl`, but the anchor only advanced to the seq-99 checkpoint
    /// (`last_seq = 100`). A writer that trusted the anchor for its resume seq
    /// would re-issue seqs 100..149; a writer that resumes from the tail
    /// continues at 150.
    #[tokio::test]
    async fn restart_after_crash_no_duplicate_seqs() {
        let dir = temp_dir("crash-restart");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let mut st = ChainState::genesis();
        let mut lines = String::new();
        let mut stale = AnchorFile { last_hash: String::new(), last_seq: 0, active_bytes: 0 };
        for i in 0..150u64 {
            let mut r = make_record(EventClass::DataPlane);
            st.append(&mut r);
            lines.push_str(&to_jsonl(&r));
            if i == 99 {
                // Anchor as it would stand right after the seq-99 checkpoint
                // (W1-C2-09: including its active-file tail offset).
                stale = AnchorFile {
                    last_hash: st.last_hash.clone(),
                    last_seq: st.last_seq,
                    active_bytes: lines.len() as u64,
                };
            }
        }
        std::fs::write(dir.join("audit.jsonl"), lines).unwrap();
        std::fs::write(dir.join("audit.anchor.json"), serde_json::to_vec(&stale).unwrap()).unwrap();

        // Restart: resume + 20 more records, then flush.
        let cfg = AuditConfig {
            dir: Some(dir.clone()),
            rotate_max_bytes: 1 << 20, // no rotation
            rotate_keep_files: 10,
            ..Default::default()
        };
        let sink = spawn_audit_sink(&cfg).unwrap().expect("resumed sink");
        for _ in 0..20 {
            assert_eq!(sink.emit(make_record(EventClass::DataPlane)), EmitOutcome::Queued);
        }
        sink.flush().await.unwrap();

        let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, None).unwrap();
        assert!(report.chain_ok, "resumed chain must verify: {report:?}");
        assert_eq!(report.first_seq, 0);
        assert_eq!(
            report.last_seq, 169,
            "resume-from-tail must continue at seq 150 and end at 169"
        );
        assert!(report.gaps.is_empty(), "no gaps: {:?}", report.gaps);
        // No duplicate seqs: exactly 170 records over the contiguous range 0..=169.
        assert_eq!(
            report.records,
            report.last_seq - report.first_seq + 1,
            "record count must equal the contiguous range (no duplicate seqs)"
        );
        assert_eq!(report.records, 170);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Test 6 (security HIGH): a group/other-accessible signing key is refused;
    /// an owner-only (0600) key is accepted.
    #[cfg(unix)]
    #[tokio::test]
    async fn signing_key_rejected_if_group_readable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("keyperms");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // H3: audit dir must be owner-only for spawn_audit_sink to accept it.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let key_path = dir.join("signing.key");
        std::fs::write(&key_path, [0x11u8; 32]).unwrap();

        let cfg = AuditConfig {
            dir: Some(dir.clone()),
            signing_key: Some(key_path.clone()),
            rotate_max_bytes: 1 << 20,
            rotate_keep_files: 10,
            ..Default::default()
        };

        // Group-readable (0640) → refused.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            spawn_audit_sink(&cfg).is_err(),
            "group-readable (0640) signing key must be refused"
        );

        // Owner-only (0600) → accepted.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ok = spawn_audit_sink(&cfg);
        assert!(ok.is_ok(), "0600 signing key must be accepted: {:?}", ok.err());

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Test H3: a pre-existing group/world-writable audit directory is rejected;
    /// a 0700 directory is accepted.
    ///
    /// Before this fix, `create_audit_dir` returned `Ok(())` for any existing
    /// directory, allowing an adversary to pre-plant a group-writable dir.
    #[cfg(unix)]
    #[tokio::test]
    async fn existing_audit_dir_writable_by_group_is_rejected() {
        use std::os::unix::fs::PermissionsExt;

        let base = temp_dir("dirperms");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let cfg_for_dir = |dir: &std::path::PathBuf| AuditConfig {
            dir: Some(dir.clone()),
            rotate_max_bytes: 1 << 20,
            rotate_keep_files: 10,
            ..Default::default()
        };

        // 0777: group-writable + world-writable → refused.
        let dir_777 = base.join("audit_777");
        std::fs::create_dir_all(&dir_777).unwrap();
        std::fs::set_permissions(&dir_777, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            spawn_audit_sink(&cfg_for_dir(&dir_777)).is_err(),
            "0777 audit dir must be refused"
        );

        // 0772: group-writable + world-writable → refused.
        let dir_772 = base.join("audit_772");
        std::fs::create_dir_all(&dir_772).unwrap();
        std::fs::set_permissions(&dir_772, std::fs::Permissions::from_mode(0o772)).unwrap();
        assert!(
            spawn_audit_sink(&cfg_for_dir(&dir_772)).is_err(),
            "0772 audit dir must be refused"
        );

        // 0700: owner-only → accepted.
        let dir_700 = base.join("audit_700");
        std::fs::create_dir_all(&dir_700).unwrap();
        std::fs::set_permissions(&dir_700, std::fs::Permissions::from_mode(0o700)).unwrap();
        let result = spawn_audit_sink(&cfg_for_dir(&dir_700));
        assert!(result.is_ok(), "0700 audit dir must be accepted: {:?}", result.err());

        std::fs::remove_dir_all(&base).ok();
    }

    /// Test A2: time-based checkpoint fires for a sub-100-record log.
    ///
    /// With `checkpoint_interval_secs = 1` and only 5 records emitted (well
    /// below the 100-record count trigger), the periodic timer must fire and
    /// produce at least one signed checkpoint before the flush.
    #[tokio::test]
    async fn time_triggered_checkpoint_seals_small_log() {
        let dir = temp_dir("timed-cp");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let seed: [u8; 32] = [0xBBu8; 32];
        let key_path = dir.join("signing.key");
        std::fs::write(&key_path, seed).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let public_hex = Signer::from_seed_bytes(&seed).unwrap().public_hex();

        let cfg = AuditConfig {
            dir: Some(dir.clone()),
            signing_key: Some(key_path),
            rotate_max_bytes: 64 * 1024,
            rotate_keep_files: 10,
            checkpoint_interval_secs: 1, // very short for test determinism
            ..Default::default()
        };

        let sink = spawn_audit_sink(&cfg).unwrap().expect("timed-cp sink must be created");

        // Emit only 5 records — far below the 100-record count trigger.
        for _ in 0..5 {
            assert_eq!(
                sink.emit(make_record(pkcs11_proxy_ng_audit::EventClass::Auth)),
                EmitOutcome::Queued
            );
        }

        // Wait generously beyond the 1-second timer so the periodic task fires.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

        sink.flush().await.unwrap();

        let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, Some(&public_hex)).unwrap();
        assert!(report.chain_ok, "chain must be valid: {report:?}");
        assert_eq!(report.records, 5);
        assert!(
            report.checkpoints_verified >= 1,
            "time trigger must have produced at least one signed checkpoint; got: {report:?}"
        );
        assert_eq!(report.checkpoints_failed, 0, "no failed checkpoints");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // C1 + outcome tests (Task 1: reserved-capacity + gap sentinel)
    // -----------------------------------------------------------------------

    /// C1 reserve: DataPlane is blocked by the reserve while fail-closed can
    /// still enqueue.
    ///
    /// Build a sink with channel_capacity = 8, fail_closed_reserve = 4.
    /// Fill the channel until available capacity <= reserve (4 slots left).
    /// Then:
    ///   - further DataPlane `emit` must return `DroppedFailOpen` WITHOUT
    ///     sending (the reserve slots are untouched).
    ///   - a fail-closed emit must return `Queued` (reserve is available).
    #[tokio::test]
    async fn c1_reserve_blocks_data_plane_but_not_fail_closed() {
        const CAP: usize = 8;
        const RESERVE: usize = 4;

        let (tx, _rx) = tokio::sync::mpsc::channel::<WriterMsg>(CAP);
        let dropped = Arc::new(AtomicU64::new(0));

        // Fill until available capacity == RESERVE (send CAP - RESERVE messages).
        for _ in 0..(CAP - RESERVE) {
            tx.try_send(WriterMsg::Record(Box::new(make_record(EventClass::System)))).unwrap();
        }
        assert_eq!(tx.capacity(), RESERVE, "capacity must equal the reserve after filling");

        let sink = AuditSink {
            tx: Some(tx),
            startup: Arc::default(),
            dropped: dropped.clone(),
            fail_closed_reserve: RESERVE,
            data_plane: true,
            write_failed: Arc::default(),
        };

        // DataPlane is blocked by the reserve — must NOT occupy a slot.
        assert_eq!(
            sink.emit(make_record(EventClass::DataPlane)),
            EmitOutcome::DroppedFailOpen,
            "DataPlane must be blocked when capacity == reserve"
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 1, "drop counter must increment");
        // Channel capacity unchanged — the slot was NOT consumed.
        assert_eq!(
            sink.tx.as_ref().unwrap().capacity(),
            RESERVE,
            "reserve slots must remain untouched"
        );

        // Fail-closed Auth can still enqueue (reserve is available).
        assert_eq!(
            sink.emit(make_record(EventClass::Auth)),
            EmitOutcome::Queued,
            "Auth must still queue from the reserved slots"
        );
    }

    /// Config validation: fail_closed_reserve >= channel_capacity must be rejected.
    #[test]
    fn config_validate_reserve_must_be_less_than_capacity() {
        let bad = AuditConfig {
            channel_capacity: 10,
            fail_closed_reserve: 10, // equal → error
            ..Default::default()
        };
        assert!(bad.validate().is_err(), "reserve == capacity must fail validate()");

        let also_bad = AuditConfig {
            channel_capacity: 10,
            fail_closed_reserve: 11, // greater → error
            ..Default::default()
        };
        assert!(also_bad.validate().is_err(), "reserve > capacity must fail validate()");

        let good = AuditConfig {
            channel_capacity: 10,
            fail_closed_reserve: 9, // strictly less → OK
            ..Default::default()
        };
        assert!(good.validate().is_ok(), "reserve < capacity must pass validate()");
    }

    /// Config validation: zero rotation knobs must be rejected loudly.
    /// `rotate_keep_files = 0` disables pruning (unbounded disk growth) and
    /// `rotate_max_bytes = 0` rotates on every record (W1-C2-05).
    #[test]
    fn config_validate_rejects_zero_rotation_knobs() {
        let zero_bytes = AuditConfig { rotate_max_bytes: 0, ..Default::default() };
        let err = zero_bytes.validate().expect_err("rotate_max_bytes=0 must fail validate()");
        assert!(err.contains("rotate_max_bytes"), "error must name the field: {err}");

        let zero_keep = AuditConfig { rotate_keep_files: 0, ..Default::default() };
        let err = zero_keep.validate().expect_err("rotate_keep_files=0 must fail validate()");
        assert!(err.contains("rotate_keep_files"), "error must name the field: {err}");

        assert!(AuditConfig::default().validate().is_ok(), "defaults must pass validate()");
    }

    /// Gap sentinel: after fail-open drops, the next flushed record is preceded
    /// by a `__AUDIT_GAP__` System record with `dropped_count = Some(n)`.
    /// The overall chain must still verify.
    #[tokio::test]
    async fn gap_sentinel_written_after_fail_open_drops() {
        let dir = temp_dir("gap-sentinel");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Small channel (capacity 4) with reserve 2 so drops happen quickly.
        let cfg = AuditConfig {
            dir: Some(dir.clone()),
            channel_capacity: 4,
            fail_closed_reserve: 2,
            ..Default::default()
        };
        let sink = spawn_audit_sink(&cfg).unwrap().expect("gap-sentinel sink");

        // Emit one normal Auth record so the writer starts.
        assert_eq!(sink.emit(make_record(EventClass::Auth)), EmitOutcome::Queued);
        sink.flush().await.unwrap();

        // Artificially increment the drop counter to simulate fail-open drops.
        // (In production this is done by DataPlane emit; here we drive it directly
        // to avoid race conditions with the writer task.)
        sink.dropped.fetch_add(3, Ordering::Relaxed);

        // Emit another Auth record — the writer must prepend a gap sentinel.
        assert_eq!(sink.emit(make_record(EventClass::Auth)), EmitOutcome::Queued);
        sink.flush().await.unwrap();

        // Read back the log and verify: there must be a sentinel and chain_ok.
        let content = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        let records: Vec<pkcs11_proxy_ng_audit::AuditRecord> = content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| pkcs11_proxy_ng_audit::record::from_jsonl(l).expect("parseable record"))
            .collect();

        // Find the gap sentinel.
        let sentinel = records
            .iter()
            .find(|r| r.method == "__AUDIT_GAP__")
            .expect("gap sentinel must be present in the log");
        assert_eq!(sentinel.class, pkcs11_proxy_ng_audit::EventClass::System);
        assert_eq!(sentinel.dropped_count, Some(3), "sentinel must carry dropped_count = 3");

        // Chain must still verify end-to-end.
        let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, None).unwrap();
        assert!(report.chain_ok, "chain must verify after gap sentinel: {report:?}");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// FIX #4: trailing fail-open drops with NO subsequent record must be sealed
    /// by a gap sentinel when `flush()` is called — not left pending until the
    /// next real record arrives.
    ///
    /// Scenario:
    ///   1. Emit one real record so the writer starts.
    ///   2. Artificially increment the drop counter (simulates fail-open DataPlane
    ///      drops that never get a following record).
    ///   3. Call `flush()` without emitting any further real record.
    ///   4. `verify_dir` must report the sentinel's `dropped_count` in the log.
    #[tokio::test]
    async fn flush_seals_trailing_fail_open_drops_as_sentinel() {
        let dir = temp_dir("flush-sentinel");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let cfg = AuditConfig {
            dir: Some(dir.clone()),
            channel_capacity: 8,
            fail_closed_reserve: 2,
            ..Default::default()
        };
        let sink = spawn_audit_sink(&cfg).unwrap().expect("flush-sentinel sink");

        // One real Auth record to establish the chain.
        assert_eq!(sink.emit(make_record(EventClass::Auth)), EmitOutcome::Queued);
        sink.flush().await.unwrap();

        // Simulate 5 trailing fail-open drops with no subsequent real record.
        sink.dropped.fetch_add(5, Ordering::Relaxed);

        // flush() must seal the drops as a gap sentinel — no real record follows.
        sink.flush().await.unwrap();

        // Verify the log: the sentinel must be present in the file.
        let content = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        let records: Vec<pkcs11_proxy_ng_audit::AuditRecord> = content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| pkcs11_proxy_ng_audit::record::from_jsonl(l).expect("parseable record"))
            .collect();

        let sentinel = records
            .iter()
            .find(|r| r.method == "__AUDIT_GAP__")
            .expect("flush() must have written a gap sentinel for trailing drops");
        assert_eq!(
            sentinel.dropped_count,
            Some(5),
            "sentinel must carry dropped_count = 5, got {:?}",
            sentinel.dropped_count
        );

        // Chain must still verify.
        let report = pkcs11_proxy_ng_audit::verify::verify_dir(&dir, None).unwrap();
        assert!(report.chain_ok, "chain must verify after flush-sealed sentinel: {report:?}");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// W1-C2-09: the anchor must persist the active-file byte offset so a
    /// restart seeks to the tail instead of parsing the whole active file.
    #[test]
    fn anchor_persists_active_tail_offset() {
        let dir = temp_dir("tailptr");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 110 records force a checkpoint at 100, which writes the anchor.
        let dropped = Arc::new(AtomicU64::new(0));
        let mut writer =
            WriterState::open(dir.clone(), None, 64 * 1024 * 1024, 10, 100, dropped).unwrap();
        for _ in 0..110 {
            writer.write_record(make_record(EventClass::DataPlane)).unwrap();
        }
        drop(writer);

        let anchor_data = std::fs::read(dir.join("audit.anchor.json")).unwrap();
        let anchor_json: serde_json::Value = serde_json::from_slice(&anchor_data).unwrap();
        let active_bytes = anchor_json
            .get("active_bytes")
            .expect("W1-C2-09: anchor must persist the active-file tail offset");
        // The checkpoint fired at record 100, so the offset is a positive
        // prefix of the final 110-record file.
        let active_len = std::fs::metadata(dir.join("audit.jsonl")).unwrap().len();
        assert!(active_bytes.as_u64().unwrap() > 0, "offset must be positive");
        assert!(
            active_bytes.as_u64().unwrap() < active_len,
            "offset must precede the post-checkpoint tail"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// W1-C2-09: the tail reader returns only the bytes from the persisted
    /// offset (structural proof that recovery never reads the prefix).
    #[test]
    fn read_active_suffix_returns_bytes_from_offset() {
        let dir = temp_dir("suffix");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        std::fs::write(&path, b"aaa\nbbbbb\ncc\n").unwrap();
        assert_eq!(read_active_suffix(&path, 0).unwrap(), "aaa\nbbbbb\ncc\n");
        assert_eq!(read_active_suffix(&path, 4).unwrap(), "bbbbb\ncc\n");
        // An offset past EOF (truncated/replaced file) yields an empty tail.
        assert_eq!(read_active_suffix(&path, 999).unwrap(), "");
        // A missing active file yields an empty tail (genesis/anchor path).
        assert_eq!(read_active_suffix(&dir.join("absent.jsonl"), 0).unwrap(), "");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// W1-C2-09: restart recovery through the tail pointer resumes the exact
    /// chain tip, tolerating a torn final line from a crash.
    #[test]
    fn restart_recovery_through_tail_pointer_resumes_tip() {
        let dir = temp_dir("tailtip");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let dropped = Arc::new(AtomicU64::new(0));
        let mut writer =
            WriterState::open(dir.clone(), None, 64 * 1024 * 1024, 10, 100, dropped).unwrap();
        for _ in 0..250 {
            writer.write_record(make_record(EventClass::DataPlane)).unwrap();
        }
        drop(writer);

        // Simulate a crash-torn final line: unparseable bytes past the last
        // complete record must not move the resume point.
        let active_path = dir.join("audit.jsonl");
        let mut f = std::fs::OpenOptions::new().append(true).open(&active_path).unwrap();
        f.write_all(b"{\"torn\": ").unwrap();
        drop(f);

        let chain = reconstruct_chain_state(&active_path, &dir).unwrap();
        assert_eq!(chain.last_seq, 250, "250 records carry seqs 0..249");

        // The tip hash must match the last complete record's chain head.
        let content = std::fs::read_to_string(&active_path).unwrap();
        let mut last_valid: Option<AuditRecord> = None;
        for line in content.lines() {
            if let Ok(rec) = from_jsonl(line) {
                last_valid = Some(rec);
            }
        }
        let last = last_valid.expect("records must parse");
        assert_eq!(last.seq, 249);
        assert_eq!(chain.last_hash, record_hash(&last.prev_hash, &last));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// T28-M1: an anchor offset past EOF (only reachable via out-of-band
    /// truncate/replace of the active file) must fall back to scanning the
    /// real content, not return the stale anchor.
    #[test]
    fn anchor_offset_past_eof_falls_back_to_full_scan() {
        let dir = temp_dir("stale-anchor-clamp");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Establish an anchor with a large offset: 110 records force a
        // checkpoint at 100, which persists active_bytes > 0.
        let dropped = Arc::new(AtomicU64::new(0));
        let mut writer =
            WriterState::open(dir.clone(), None, 64 * 1024 * 1024, 10, 100, dropped).unwrap();
        for _ in 0..110 {
            writer.write_record(make_record(EventClass::DataPlane)).unwrap();
        }
        drop(writer);

        let anchor_data = std::fs::read(dir.join("audit.anchor.json")).unwrap();
        let anchor_json: serde_json::Value = serde_json::from_slice(&anchor_data).unwrap();
        let anchor_offset = anchor_json.get("active_bytes").unwrap().as_u64().unwrap();
        assert!(anchor_offset > 0, "anchor must persist a positive tail offset");

        // Out-of-band replace: swap the active file for short content whose
        // length is below the persisted anchor offset.
        let active_path = dir.join("audit.jsonl");
        let mut chain = ChainState::genesis();
        let mut text = String::new();
        for _ in 0..3 {
            let mut rec = make_record(EventClass::Auth);
            chain.append(&mut rec);
            text.push_str(&to_jsonl(&rec));
        }
        std::fs::write(&active_path, &text).unwrap();
        assert!(
            std::fs::metadata(&active_path).unwrap().len() < anchor_offset,
            "replacement must be shorter than the stale anchor offset"
        );

        // Recovery must scan the real content (3 records, seqs 0..2) and
        // resume at 3 — not return the stale anchor tip (last_seq 100).
        let resumed = reconstruct_chain_state(&active_path, &dir).unwrap();
        assert_eq!(resumed.last_seq, 3);
        assert_eq!(resumed.last_hash, chain.last_hash);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// W1-C2-09: a pre-upgrade anchor without the offset field still resumes
    /// correctly via the full-scan fallback.
    #[test]
    fn legacy_anchor_without_offset_falls_back_to_full_scan() {
        let dir = temp_dir("legacyanchor");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Hand-roll 5 chained records so no new-format anchor exists.
        let active_path = dir.join("audit.jsonl");
        let mut chain = ChainState::genesis();
        let mut text = String::new();
        for _ in 0..5 {
            let mut rec = make_record(EventClass::Auth);
            chain.append(&mut rec);
            text.push_str(&to_jsonl(&rec));
        }
        std::fs::write(&active_path, &text).unwrap();
        // Legacy anchor shape: no `active_bytes` field.
        std::fs::write(
            dir.join("audit.anchor.json"),
            serde_json::json!({"last_hash": ChainState::genesis().last_hash, "last_seq": 0})
                .to_string(),
        )
        .unwrap();

        let resumed = reconstruct_chain_state(&active_path, &dir).unwrap();
        assert_eq!(resumed.last_seq, 5);
        assert_eq!(resumed.last_hash, chain.last_hash);

        std::fs::remove_dir_all(&dir).ok();
    }
}
