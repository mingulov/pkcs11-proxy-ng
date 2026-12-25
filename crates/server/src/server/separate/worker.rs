//! Worker processes, seen from the front process.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Error;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use hyper_util::rt::TokioIo;
use pkcs11_proxy_ng_audit::AuditRecord;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tonic::body::Body;
use tonic::transport::{Channel, Endpoint};
use tower_service::Service as _;

use super::{
    CONNECTION_WINDOW, CONTEXT_HEADER, METRICS_HEADER, METRICS_PATH, READY, SESSION_HEADER,
    SLOT_HEADER, SLOT_PATH, STREAM_WINDOW, Start,
};
use crate::mechanism_registry_source::MechanismRegistrySource;
use crate::server::resilience::Snapshot;

/// Upper bound for the audit records of a worker's start.
const MAX_STARTUP_RECORDS: u32 = 1 << 20;
/// Room for the audit records of a call. They are part of the answer's headers.
const MAX_ANSWER_HEADERS: u32 = 1 << 20;

/// A worker that is slower keeps its last known metrics.
const METRICS_TIMEOUT: Duration = Duration::from_secs(1);

/// A running worker, and its metrics also after it has ended.
type Running = (Weak<Worker>, Arc<Mutex<Snapshot>>);

/// Starts workers and waits for their end.
pub struct Launcher {
    config: String,
    config_path: PathBuf,
    mechanisms: MechanismRegistrySource,
    start_timeout: Duration,
    /// A worker that is no longer needed gets this long to end.
    stop_timeout: Duration,
    ended: mpsc::UnboundedSender<u64>,
    /// When the last workers are killed, once the daemon stops.
    stop: watch::Sender<Option<Instant>>,
    supervisors: Mutex<JoinSet<()>>,
    /// The number of the next worker.
    next: AtomicU64,
    /// Running workers, by number.
    running: Mutex<HashMap<u64, Running>>,
    /// The metrics of workers that have ended.
    earlier: Mutex<Snapshot>,
}

/// A running worker. Dropping the last reference ends it.
#[derive(Debug)]
pub struct Worker {
    /// Unlike a process ID, it is never used again.
    pub number: u64,
    pub pid: u32,
    pub channel: Channel,
    ended: Arc<AtomicBool>,
    metrics: Arc<Mutex<Snapshot>>,
    _in_use: oneshot::Sender<()>,
}

impl Worker {
    pub fn has_ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }

    /// Read the metrics from an answer, if they are in it.
    pub fn note_metrics(&self, headers: &mut http::HeaderMap) {
        let Some(value) = headers.remove(METRICS_HEADER) else { return };
        let Ok(mut metrics) = serde_json::from_slice::<Snapshot>(value.as_bytes()) else { return };
        // This process counts them when it writes the records.
        (metrics.audit_emitted_total, metrics.audit_dropped_total) = (0, 0);
        *self.metrics.lock().unwrap_or_else(PoisonError::into_inner) = metrics;
    }

    async fn ask(
        &self,
        path: &'static str,
        headers: http::HeaderMap,
    ) -> Result<http::HeaderMap, tonic::transport::Error> {
        let mut request = http::Request::new(Body::empty());
        *request.uri_mut() = http::Uri::from_static(path);
        *request.headers_mut() = headers;
        let mut channel = self.channel.clone();
        std::future::poll_fn(|cx| channel.poll_ready(cx)).await?;
        Ok(channel.call(request).await?.into_parts().0.headers)
    }

    async fn ask_for_metrics(&self) {
        let answer = self.ask(METRICS_PATH, http::HeaderMap::new());
        if let Ok(Ok(mut headers)) = tokio::time::timeout(METRICS_TIMEOUT, answer).await {
            self.note_metrics(&mut headers);
        }
    }

    /// The slot of a session, as the provider and as clients know it.
    /// `None` if there is no such session.
    pub async fn slot_of(&self, context: &str, session: u64) -> Option<(u64, u64)> {
        let mut headers = http::HeaderMap::new();
        headers.insert(CONTEXT_HEADER, context.try_into().ok()?);
        headers.insert(SESSION_HEADER, session.into());
        let answer = self.ask(SLOT_PATH, headers).await.ok()?;
        let (slot, shown) = answer.get(SLOT_HEADER)?.to_str().ok()?.split_once(' ')?;
        Some((slot.parse().ok()?, shown.parse().ok()?))
    }
}

/// This program, also after an upgrade has replaced its file.
fn program() -> std::io::Result<PathBuf> {
    if cfg!(target_os = "linux") {
        Ok(PathBuf::from("/proc/self/exe"))
    } else {
        std::env::current_exe()
    }
}

impl Launcher {
    /// `ended` receives the number of every worker that has ended.
    pub fn new(
        config: String,
        config_path: PathBuf,
        mechanisms: MechanismRegistrySource,
        start_timeout: Duration,
        stop_timeout: Duration,
        ended: mpsc::UnboundedSender<u64>,
    ) -> Self {
        Self {
            config,
            config_path,
            mechanisms,
            start_timeout,
            stop_timeout,
            ended,
            stop: watch::Sender::new(None),
            supervisors: Mutex::default(),
            next: AtomicU64::new(1),
            running: Mutex::default(),
            earlier: Mutex::default(),
        }
    }

    /// To be called for each number that `ended` has received.
    pub fn forget(&self, number: u64) {
        let gone = self.running.lock().unwrap_or_else(PoisonError::into_inner).remove(&number);
        if let Some((_, metrics)) = gone {
            let metrics = metrics.lock().unwrap_or_else(PoisonError::into_inner).after_end();
            let mut earlier = self.earlier.lock().unwrap_or_else(PoisonError::into_inner);
            *earlier = earlier.plus(metrics);
        }
    }

    pub async fn ask_for_metrics(&self) {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let workers = running.values().filter_map(|(worker, _)| worker.upgrade());
        futures::future::join_all(
            workers.map(|worker| async move { worker.ask_for_metrics().await }),
        )
        .await;
    }

    /// The known metrics of all workers, also of those that have ended.
    pub fn metrics(&self) -> Snapshot {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        let earlier = *self.earlier.lock().unwrap_or_else(PoisonError::into_inner);
        running.values().fold(earlier, |sum, (_, metrics)| {
            sum.plus(*metrics.lock().unwrap_or_else(PoisonError::into_inner))
        })
    }

    /// Start a worker and wait until its provider is loaded.
    /// The audit records of its start come with it.
    pub async fn start(&self) -> std::io::Result<(Arc<Worker>, Vec<AuditRecord>)> {
        let mechanisms = self.mechanisms.current_registry().map_err(Error::other)?;
        let start = serde_json::to_vec(&Start {
            config: self.config.as_str().into(),
            mechanisms: Cow::Borrowed(&mechanisms),
        })?;
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
        let mut command = tokio::process::Command::new(program()?);
        command
            .arg("--worker")
            .arg(&self.config_path)
            // Instead of the name of the link that it is started from.
            .arg0(env!("CARGO_PKG_NAME"))
            // Also when nobody waits for its start any longer: a provider that
            // hangs does not notice that the connection has ended.
            .kill_on_drop(true)
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            // A Ctrl-C in the terminal is for the front process, which lets
            // running calls finish first.
            .process_group(0);
        let mut child = command.spawn()?;
        // Only the worker may hold its end, or neither side sees the other one end.
        drop(command);
        let pid = child.id().ok_or_else(|| Error::other("the worker ended at once"))?;

        ours.set_nonblocking(true)?;
        let mut stream = UnixStream::from_std(ours)?;
        let ready = tokio::time::timeout(self.start_timeout, async {
            let len = u32::try_from(start.len()).map_err(Error::other)?;
            stream.write_u32(len).await?;
            stream.write_all(&start).await?;
            if stream.read_u8().await? != READY {
                return Err(Error::other("unexpected answer"));
            }
            let len = stream.read_u32().await?;
            if len > MAX_STARTUP_RECORDS {
                return Err(Error::other("unexpected answer"));
            }
            let mut records = vec![0; len as usize];
            stream.read_exact(&mut records).await?;
            serde_json::from_slice::<Vec<AuditRecord>>(&records).map_err(Error::other)
        });
        let records = match ready.await {
            Ok(Ok(records)) => Ok(records),
            Ok(Err(e)) => Err(format!("{e}; the worker has logged the reason")),
            Err(_) => Err(format!("not ready after {:?}", self.start_timeout)),
        };
        let records = match records {
            Ok(records) => records,
            Err(reason) => {
                let _ = child.kill().await;
                return Err(Error::other(format!("worker {pid} did not start: {reason}")));
            }
        };

        let mut stream = Some(TokioIo::new(stream));
        let channel = Endpoint::from_static("http://worker")
            .initial_stream_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .http2_max_header_list_size(MAX_ANSWER_HEADERS)
            .connect_with_connector(tower::service_fn(move |_| {
                std::future::ready(
                    stream.take().ok_or_else(|| Error::other("the worker has ended")),
                )
            }))
            .await
            .map_err(Error::other)?;

        let (in_use, unused) = oneshot::channel();
        let ended = Arc::new(AtomicBool::new(false));
        let metrics = Arc::<Mutex<Snapshot>>::default();
        let number = self.next.fetch_add(1, Ordering::SeqCst);
        let worker = Arc::new(Worker {
            number,
            pid,
            channel,
            ended: ended.clone(),
            metrics: metrics.clone(),
            _in_use: in_use,
        });
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(number, (Arc::downgrade(&worker), metrics));
        // `reload` did not know this worker yet, if the file is new since then.
        let is_current = |now| Arc::ptr_eq(&now, &mechanisms);
        if !self.mechanisms.current_registry().is_ok_and(is_current) {
            tell_to_reload(&worker);
        }
        let (report, stop_timeout) = (self.ended.clone(), self.stop_timeout);
        let mut supervisors = self.supervisors.lock().unwrap_or_else(PoisonError::into_inner);
        while supervisors.try_join_next().is_some() {}
        let stop = self.stop.subscribe();
        supervisors.spawn(async move {
            supervise(child, unused, pid, stop_timeout, stop).await;
            ended.store(true, Ordering::SeqCst);
            let _ = report.send(number);
        });
        Ok((worker, records))
    }

    /// Wait for all workers. They end when nobody uses them any longer, and at
    /// `deadline` they are killed.
    pub async fn stop(&self, deadline: Instant) {
        self.stop.send_replace(Some(deadline));
        let mut all =
            std::mem::take(&mut *self.supervisors.lock().unwrap_or_else(PoisonError::into_inner));
        while all.join_next().await.is_some() {}
    }

    /// Tell every worker to read its files again.
    pub fn reload(&self) {
        let running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        for worker in running.values().filter_map(|(worker, _)| worker.upgrade()) {
            tell_to_reload(&worker);
        }
    }
}

fn tell_to_reload(worker: &Worker) {
    if worker.has_ended() {
        return;
    }
    let pid = nix::unistd::Pid::from_raw(worker.pid.cast_signed());
    if let Err(e) = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGHUP) {
        tracing::warn!(worker = worker.pid, error = %e, "worker cannot be told to reload");
    }
}

async fn supervise(
    mut child: tokio::process::Child,
    unused: oneshot::Receiver<()>,
    pid: u32,
    stop_timeout: Duration,
    mut stop: watch::Receiver<Option<Instant>>,
) {
    let not_needed = async {
        let _ = unused.await;
        tokio::time::sleep(stop_timeout).await;
    };
    let daemon_stops = async {
        let deadline = stop.wait_for(Option::is_some).await.ok().and_then(|deadline| *deadline);
        match deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            // The daemon is gone, and this task with it.
            None => std::future::pending().await,
        }
    };
    let status = tokio::select! {
        status = child.wait() => status,
        () = async { tokio::select! { () = not_needed => {}, () = daemon_stops => {} } } => {
            tracing::warn!(worker = pid, "worker does not end, killing it");
            let _ = child.kill().await;
            return;
        }
    };
    match status {
        Ok(status) if status.success() => tracing::debug!(worker = pid, "worker ended"),
        Ok(status) => tracing::error!(worker = pid, %status, "worker ended unexpectedly"),
        Err(e) => tracing::error!(worker = pid, error = %e, "worker cannot be waited for"),
    }
}
