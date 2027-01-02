//! The front process: gives each client a worker and forwards its calls.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use dashmap::DashMap;
use http::{HeaderValue, Request, Response};
use http_body_util::{BodyExt as _, Full};
use pkcs11_proxy_ng_audit::{AUDIT_SCHEMA_VERSION, AuditRecord, EventClass};
use pkcs11_proxy_ng_proto::{
    ByteOutputExactResponse, CloseSessionRequest, EncapsulateKeyExactResponse, FinalizeRequest,
    FinalizeResponse, InitializeRequest, InitializeResponse, LoginResponse, OutputAndHandleResult,
    OutputBufferResult, ParameterOutputExactResponse, ParameterRoundtripResult,
};
use pkcs11_proxy_ng_types::{CkRv, CkSlotId};
use prost::Message;
use tokio::sync::{mpsc, watch};
use tonic::Status;
use tonic::body::Body;
use tower_service::Service;
use tracing::Instrument as _;

use super::notes::Answered;
use super::worker::{Launcher, Worker};
use super::{CONTEXT_HEADER, IDENTITY_HEADER, LOCKED_SLOTS_HEADER, Notes, OTHER_SESSIONS_HEADER};
use crate::config::{TcpAuthMode, UnixAuthMode};
use crate::server::audit::{AuditSink, EmitOutcome};
use crate::server::auth::identity::AuthenticatedIdentity;
use crate::server::auth::request_identity::identity_from_request;
use crate::server::connection_state::{
    ConnectionRegistry, ConnectionState, connection_state_for_request,
};
use crate::server::context_manager::LogicalClientInstance;
use crate::server::grpc_service::{audit_clock_ns, check_init_throttle, refuse_initialize};
use crate::server::slot_map::BackendSlotId;
use crate::server::{rate_quota, resilience};

/// Flag and length before a gRPC message.
const FRAME_HEADER: usize = 5;

struct Client {
    worker: Arc<Worker>,
    /// Its identity and connections. The rest is only used in workers.
    context: LogicalClientInstance,
    calls: AtomicUsize,
    last_used: Mutex<Instant>,
    /// Its open sessions, after the number of the answer that says so.
    sessions: Mutex<(u64, usize)>,
    /// Running calls that open a session.
    opening: AtomicUsize,
}

/// A running call that opens a session.
struct Opening(Arc<Client>);

impl Drop for Opening {
    fn drop(&mut self) {
        self.0.opening.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Client {
    /// Whose limits it counts for. Clients without a name share theirs.
    fn principal(&self) -> &str {
        self.context.authenticated_identity.as_deref().unwrap_or_default()
    }

    fn idle(&self) -> Option<Duration> {
        let last = *self.last_used.lock().unwrap_or_else(PoisonError::into_inner);
        (self.calls.load(Ordering::SeqCst) == 0).then(|| last.elapsed())
    }
}

/// A running call of a client.
struct Call(Arc<Client>);

impl Call {
    fn begin(client: Arc<Client>) -> Self {
        client.calls.fetch_add(1, Ordering::SeqCst);
        Self(client)
    }
}

impl Drop for Call {
    fn drop(&mut self) {
        *self.0.last_used.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        self.0.calls.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Inner {
    launcher: Launcher,
    clients: DashMap<String, Arc<Client>>,
    ready: Mutex<Vec<Arc<Worker>>>,
    /// Held while a worker is started that will wait for a client.
    filling: tokio::sync::Mutex<()>,
    /// Clients whose worker is being started. Also the lock for admission.
    starting: Mutex<usize>,
    max_clients: usize,
    lease: Duration,
    connections: Arc<ConnectionRegistry>,
    tcp_auth: TcpAuthMode,
    unix_auth: UnixAuthMode,
    /// `None` without an audit log, `Some(None)` once the log is closed.
    audit: Mutex<Option<Option<AuditSink>>>,
    /// For each slot a lock that is held during a login. Some providers, such as
    /// SoftHSM2, fail when several processes log in at once. And while failed
    /// logins are limited, how many may still fail is known only when the
    /// earlier ones have ended.
    logins: DashMap<u64, Arc<tokio::sync::Mutex<()>>>,
    login_wait: Duration,
    /// The name of clients without one in the audit log.
    anonymous: Option<String>,
    /// Held while the sessions of a principal are counted.
    counting: Mutex<()>,
    /// Workers that are started before a client needs them.
    spare_workers: usize,
}

/// The gRPC service of the front process.
#[derive(Clone)]
pub struct Front(Arc<Inner>);

impl tonic::server::NamedService for Front {
    const NAME: &'static str = <pkcs11_proxy_ng_proto::Pkcs11ProxyServer<
        crate::server::grpc_service::Pkcs11ProxyService,
    > as tonic::server::NamedService>::NAME;
}

/// A place for a client whose worker is being started.
struct Place<'a>(&'a Inner);

impl Place<'_> {
    /// Give the place to `client`, which counts from now on.
    fn fill(self, client: Arc<Client>) {
        let mut starting = self.0.starting.lock().unwrap_or_else(PoisonError::into_inner);
        self.0.clients.insert(client.context.id.0.clone(), client);
        *starting -= 1;
        drop(starting);
        std::mem::forget(self);
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        *self.0.starting.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
    }
}

impl Inner {
    /// Take a place for a new client. A client that is gone gives way, and so
    /// does an idle context of the same client on the same connection.
    fn admit(
        &self,
        identity: &str,
        connection: Option<&Arc<ConnectionState>>,
    ) -> Option<Place<'_>> {
        let mut starting = self.starting.lock().unwrap_or_else(PoisonError::into_inner);
        let full = || self.max_clients > 0 && self.clients.len() + *starting >= self.max_clients;
        if full() {
            let replaceable = |client: &Client| {
                client.idle().is_some()
                    && (client.context.is_transport_dead()
                        || (client.context.authenticated_identity.as_deref() == Some(identity)
                            && client.context.same_connection_as(connection)))
            };
            let found =
                self.clients.iter().find(|c| replaceable(c.value())).map(|c| c.key().clone());
            if let Some(id) = found {
                self.clients.remove_if(&id, |_, client| replaceable(client));
            }
            if full() {
                tracing::error!(max = self.max_clients, "client limit reached");
                return None;
            }
        }
        *starting += 1;
        Some(Place(self))
    }

    fn take_ready(&self) -> Option<Arc<Worker>> {
        let mut ready = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
        ready.retain(|worker| !worker.has_ended());
        ready.pop()
    }

    fn keep_ready(&self, worker: Arc<Worker>) {
        self.ready.lock().unwrap_or_else(PoisonError::into_inner).push(worker);
    }

    /// A worker without a client, for calls that do not belong to a context.
    async fn any_ready(&self) -> std::io::Result<Arc<Worker>> {
        let find = || {
            let ready = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
            ready.iter().find(|worker| !worker.has_ended()).cloned()
        };
        if let Some(worker) = find() {
            return Ok(worker);
        }
        let _filling = self.filling.lock().await;
        if let Some(worker) = find() {
            return Ok(worker);
        }
        let worker = self.start().await?;
        self.keep_ready(worker.clone());
        Ok(worker)
    }

    async fn start(&self) -> std::io::Result<Arc<Worker>> {
        let (worker, records) = self.launcher.start().await?;
        for record in records {
            // As in one process: a start does not fail because of the log.
            if !self.record(record) {
                tracing::warn!(
                    worker = worker.pid,
                    "the start of a worker is not in the audit log"
                );
            }
        }
        Ok(worker)
    }

    /// Write a record. `false` means that the call must not succeed.
    fn record(&self, mut record: AuditRecord) -> bool {
        let sink = match &*self.audit.lock().unwrap_or_else(PoisonError::into_inner) {
            None => return true,
            Some(None) => return false,
            Some(Some(sink)) => sink.clone(),
        };
        // The clock of this log, not that of the worker.
        record.ts_monotonic_ns = audit_clock_ns();
        let outcome = sink.emit(record);
        if outcome == EmitOutcome::Queued {
            resilience::record_audit_emitted();
        } else {
            resilience::record_audit_dropped();
        }
        outcome != EmitOutcome::RejectedFailClosed
    }

    /// The sessions that other clients of the same principal have or open now.
    /// From here on, a new session of `client` counts for them, too.
    fn other_sessions(&self, client: &Arc<Client>) -> (usize, Opening) {
        let _counting = self.counting.lock().unwrap_or_else(PoisonError::into_inner);
        let others = self
            .clients
            .iter()
            .filter(|other| other.principal() == client.principal() && !Arc::ptr_eq(other, client))
            .map(|other| {
                other.sessions.lock().unwrap_or_else(PoisonError::into_inner).1
                    + other.opening.load(Ordering::SeqCst)
            })
            .sum();
        client.opening.fetch_add(1, Ordering::SeqCst);
        (others, Opening(client.clone()))
    }

    /// Pass a call on, and take from the answer what is meant for this process.
    async fn forward(
        &self,
        worker: &Worker,
        client: Option<&Client>,
        request: Request<Body>,
    ) -> Result<Response<Body>, Status> {
        let method = request.uri().path().rsplit('/').next().unwrap_or_default().to_owned();
        let started = Instant::now();
        let mut response = match pass(worker, request).await {
            Ok(response) => response,
            Err(status) => {
                self.record(self.worker_lost(&method, client, started));
                return Err(status);
            }
        };
        worker.note_metrics(response.headers_mut());
        let Some(answered) = Answered::take_from(response.headers_mut()) else {
            tracing::error!(worker = worker.pid, "unexpected headers from a worker");
            return Ok(failed(&method));
        };
        match answered.login {
            Some((slot, true)) => rate_quota::record_login_success(BackendSlotId(CkSlotId(slot))),
            Some((slot, false)) => {
                rate_quota::record_login_failure(BackendSlotId(CkSlotId(slot)));
            }
            None => {}
        }
        if let (Some(client), Some(now)) = (client, answered.sessions) {
            let mut known = client.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            *known = now.max(*known);
        }
        if let (Some(client), true) = (client, answered.finished) {
            // Its place is free, although its worker needs a moment to end.
            self.clients.remove(&client.context.id.0);
        }
        let mut recorded = true;
        for record in answered.records {
            recorded &= self.record(record);
        }
        Ok(if recorded { response } else { failed(&method) })
    }

    /// A record that this process writes on its own.
    fn own_record(
        &self,
        method: &str,
        client: Option<&Client>,
        ck_rv: u64,
        started: Instant,
    ) -> AuditRecord {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let name = client.and_then(|client| client.context.authenticated_identity.clone());
        let unnamed = AuthenticatedIdentity::Unauthenticated.to_string();
        let is_anonymous = name.as_ref().is_none_or(|name| *name == unnamed);
        AuditRecord {
            schema_version: AUDIT_SCHEMA_VERSION,
            seq: 0,
            ts_unix_ms: now.as_millis() as u64,
            ts_monotonic_ns: 0,
            prev_hash: String::new(),
            request_id: "-".into(),
            identity: self.anonymous.clone().filter(|_| is_anonymous).or(name),
            method: format!("C_{method}"),
            class: EventClass::System,
            slot: None,
            session: None,
            object_ref: None,
            ck_rv,
            latency_us: started.elapsed().as_micros() as u64,
            dropped_count: None,
        }
    }

    /// The record of a call whose worker has ended before it answered. Nobody
    /// knows whether the provider has done what was asked.
    fn worker_lost(&self, method: &str, client: Option<&Client>, started: Instant) -> AuditRecord {
        AuditRecord {
            object_ref: Some("provider process ended during the call".into()),
            ..self.own_record(method, client, CkRv::DEVICE_ERROR.0, started)
        }
    }

    fn ready_count(&self) -> usize {
        self.ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|worker| !worker.has_ended())
            .count()
    }
}

impl Front {
    pub fn new(
        launcher: Launcher,
        max_clients: usize,
        lease: Duration,
        connections: Arc<ConnectionRegistry>,
        tcp_auth: TcpAuthMode,
        unix_auth: UnixAuthMode,
        audit: Option<AuditSink>,
        login_wait: Duration,
        anonymous: Option<String>,
        spare_workers: usize,
    ) -> Self {
        Self(Arc::new(Inner {
            launcher,
            clients: DashMap::new(),
            ready: Mutex::default(),
            filling: tokio::sync::Mutex::default(),
            starting: Mutex::new(0),
            max_clients,
            lease,
            connections,
            tcp_auth,
            unix_auth,
            audit: Mutex::new(audit.map(Some)),
            logins: DashMap::new(),
            login_wait,
            anonymous,
            counting: Mutex::default(),
            spare_workers,
        }))
    }

    /// Start workers until `count` of them wait for a client.
    pub async fn refill(&self, count: usize) -> std::io::Result<()> {
        // Only one start at a time, or there would be more than `count`.
        let _filling = self.0.filling.lock().await;
        while self.0.ready_count() < count {
            let worker = self.0.start().await?;
            self.0.keep_ready(worker);
        }
        Ok(())
    }

    /// Keep `ready` up to date: whether new clients can be served.
    ///
    /// Forget clients whose worker has ended, and end the workers of clients
    /// that are gone. A worker itself ends when its context does.
    pub async fn maintain(
        self,
        ended: mpsc::UnboundedReceiver<u64>,
        interval: Duration,
        ask_for_metrics: bool,
        ready: watch::Sender<bool>,
    ) {
        // A provider that starts slowly must not delay the end of clients.
        tokio::join!(
            self.watch_clients(ended, interval),
            self.watch_workers(interval, ask_for_metrics, ready)
        );
    }

    async fn watch_clients(&self, mut ended: mpsc::UnboundedReceiver<u64>, interval: Duration) {
        let mut tick = tokio::time::interval(interval);
        loop {
            tokio::select! {
                number = ended.recv() => match number {
                    Some(number) => {
                        self.0.clients.retain(|_, client| client.worker.number != number);
                        self.0.launcher.forget(number);
                    }
                    None => return,
                },
                _ = tick.tick() => {
                    let lease = self.0.lease;
                    self.0.clients.retain(|_, client| {
                        !(client.context.is_transport_dead()
                            && client.idle().is_some_and(|idle| idle > lease))
                    });
                }
            }
        }
    }

    async fn watch_workers(
        &self,
        interval: Duration,
        ask_for_metrics: bool,
        ready: watch::Sender<bool>,
    ) {
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;
            let refilled = self.refill(self.0.spare_workers).await;
            if let Err(e) = &refilled {
                tracing::error!(error = %e, "no worker can be started");
            }
            // New clients can still come while a worker waits for them.
            let now = refilled.is_ok() || self.0.ready_count() > 0;
            ready.send_if_modified(|ready| std::mem::replace(ready, now) != now);
            if ask_for_metrics {
                // A worker that ends soon takes its numbers with it.
                self.0.launcher.ask_for_metrics().await;
            }
        }
    }

    /// The metrics of this process and of all workers together.
    pub async fn metrics(self) -> resilience::Snapshot {
        self.0.launcher.ask_for_metrics().await;
        resilience::snapshot().plus(self.0.launcher.metrics())
    }

    pub fn reload(&self) {
        self.0.launcher.reload();
    }

    /// End all workers and wait for them. At `deadline` they are killed, also
    /// those with a call that is still running.
    pub async fn stop(&self, deadline: tokio::time::Instant) {
        self.0.clients.clear();
        self.0.ready.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.0.launcher.stop(deadline).await;
        if let Some(sink) = &mut *self.0.audit.lock().unwrap_or_else(PoisonError::into_inner) {
            *sink = None;
        }
    }

    async fn handle(self, request: Request<Body>) -> Result<Response<Body>, Status> {
        let (parts, body) = request.into_parts();
        // `ProtectedDecodeLayer` has checked the size and the frame.
        let body =
            body.collect().await.map_err(|_| Status::internal("request body lost"))?.to_bytes();
        let message = body.slice(FRAME_HEADER.min(body.len())..);
        let caller = tonic::Request::from_parts(
            tonic::metadata::MetadataMap::new(),
            parts.extensions.clone(),
            (),
        );
        let identity = identity_from_request(&caller, self.0.tcp_auth, self.0.unix_auth)?;
        let connection = connection_state_for_request(&self.0.connections, &caller);

        let mut request = Request::new(Body::new(Full::new(body)));
        *request.method_mut() = parts.method;
        *request.uri_mut() = parts.uri;
        *request.headers_mut() = parts.headers;
        request.headers_mut().insert(IDENTITY_HEADER, header(hex::encode(identity.to_string()))?);
        for name in [CONTEXT_HEADER, OTHER_SESSIONS_HEADER, LOCKED_SLOTS_HEADER] {
            request.headers_mut().remove(name);
        }

        let method = request.uri().path().rsplit('/').next().unwrap_or_default();
        if method == "Initialize" {
            let message = InitializeRequest::decode(message).map_err(bad_message)?;
            let peer = caller.remote_addr().map(|addr| addr.ip());
            check_init_throttle(&identity, peer)?;
            if let Some(refusal) = refuse_initialize(&message) {
                return Ok(answer(&refusal));
            }
            return self.initialize(request, &identity, connection).await;
        }
        if method == "GetBackendInterfaces" {
            if let Some(peer) = caller.remote_addr() {
                crate::server::rate_limit::check(peer.ip()).map_err(|retry_after| {
                    Status::resource_exhausted(format!(
                        "rate limit exceeded; retry after {} ms",
                        retry_after.as_millis()
                    ))
                })?;
            }
            return self.without_client(request).await;
        }
        // Every other request has the context ID as its first field, just as
        // `FinalizeRequest`, which has no other.
        let id = FinalizeRequest::decode(message.clone()).map_err(bad_message)?.client_context_id;
        let Some(client) = self.0.clients.get(&id).map(|client| client.clone()) else {
            // A worker answers calls with an unknown context as the daemon does.
            return self.without_client(request).await;
        };
        let owner = client.context.authenticated_identity.as_deref();
        if owner != Some(identity.to_string().as_str()) {
            tracing::warn!(context_id = %id, "rejected request: context of another identity");
            return Err(Status::permission_denied(
                "client_context_id does not belong to the calling transport identity",
            ));
        }
        client.context.rebind_connection(connection);
        let call = Call::begin(client.clone());
        let operation =
            rate_quota::try_begin_principal_op(client.principal()).ok_or_else(|| {
                Status::resource_exhausted("per-principal concurrency limit exceeded")
            })?;
        let mut _opening = None;
        match request.uri().path().rsplit('/').next().unwrap_or_default() {
            "Login" | "LoginUser" => {
                // They have the same second field, too.
                let session = CloseSessionRequest::decode(message).map_err(bad_message)?;
                return self
                    .login(client, session.session_handle, request, (call, operation))
                    .await;
            }
            "OpenSession" if rate_quota::limits_sessions() => {
                let (others, opening) = self.0.other_sessions(&client);
                _opening = Some(opening);
                Notes::tell_other_sessions(request.headers_mut(), others);
            }
            _ => {}
        }
        self.0.forward(&client.worker, Some(&client), request).await
    }

    async fn login(
        &self,
        client: Arc<Client>,
        session: u64,
        mut request: Request<Body>,
        running: impl Send + 'static,
    ) -> Result<Response<Body>, Status> {
        let started = Instant::now();
        let slot = client.worker.slot_of(&client.context.id.0, session).await;
        let mut turn = None;
        if let Some((slot, shown)) = slot {
            let lock = self.0.logins.entry(slot).or_default().clone();
            turn = tokio::time::timeout(self.0.login_wait, lock.lock_owned()).await.ok();
            if turn.is_none() && rate_quota::configured_login_budget().is_some() {
                // As in one process when another login does not end.
                let method = request.uri().path().rsplit('/').next().unwrap_or_default();
                let ck_rv = CkRv::GENERAL_ERROR.0;
                let recorded = self.0.record(AuditRecord {
                    class: EventClass::Auth,
                    slot: Some(shown),
                    session: Some(session),
                    ..self.0.own_record(method, Some(&client), ck_rv, started)
                });
                return Ok(if recorded {
                    answer(&LoginResponse { ck_rv })
                } else {
                    failed(method)
                });
            }
        }
        let locked = rate_quota::slots_in_cooldown();
        let locked = locked.iter().map(|slot| slot.0.0).collect::<Vec<_>>();
        Notes::tell_locked_slots(request.headers_mut(), &locked);
        // It comes to its end although the client gives up. Otherwise a wrong
        // PIN would not count and not be in the audit log.
        let front = self.0.clone();
        let login = async move {
            let _held = (turn, running);
            front.forward(&client.worker, Some(&client), request).await
        };
        tokio::spawn(login.in_current_span())
            .await
            .unwrap_or_else(|e| Err(Status::internal(format!("the login has failed: {e}"))))
    }

    async fn initialize(
        &self,
        mut request: Request<Body>,
        identity: &AuthenticatedIdentity,
        connection: Option<Arc<ConnectionState>>,
    ) -> Result<Response<Body>, Status> {
        let owner = identity.to_string();
        let Some(place) = self.0.admit(&owner, connection.as_ref()) else {
            return Ok(answer(&InitializeResponse {
                ck_rv: CkRv::HOST_MEMORY.0,
                ..Default::default()
            }));
        };
        let worker = match self.0.take_ready() {
            Some(worker) => {
                let front = self.clone();
                tokio::spawn(async move {
                    if let Err(e) = front.refill(front.0.spare_workers).await {
                        tracing::error!(error = %e, "no worker can be started");
                    }
                });
                worker
            }
            None => self.0.start().await.map_err(|e| {
                tracing::error!(error = %e, "no worker for a client");
                Status::unavailable("the provider could not be started")
            })?,
        };
        let context = LogicalClientInstance::new_with_connection(Some(owner), connection);
        let id = context.id.0.clone();
        request.headers_mut().insert(CONTEXT_HEADER, header(id.clone())?);
        let client = Arc::new(Client {
            worker,
            context,
            calls: AtomicUsize::new(0),
            last_used: Mutex::new(Instant::now()),
            sessions: Mutex::default(),
            opening: AtomicUsize::new(0),
        });
        let _call = Call::begin(client.clone());
        place.fill(client.clone());
        tracing::info!(context_id = %id, worker = client.worker.pid, "client has its worker");
        let response = self.0.forward(&client.worker, Some(&client), request).await;
        if response.is_err() || client.worker.has_ended() {
            self.0.clients.remove(&id);
        }
        response
    }

    async fn without_client(&self, request: Request<Body>) -> Result<Response<Body>, Status> {
        let worker = self.0.any_ready().await.map_err(|e| {
            tracing::error!(error = %e, "no worker can be started");
            Status::unavailable("the provider could not be started")
        })?;
        self.0.forward(&worker, None, request).await
    }
}

fn header(value: String) -> Result<HeaderValue, Status> {
    HeaderValue::try_from(value).map_err(|_| Status::internal("invalid header value"))
}

fn bad_message(e: prost::DecodeError) -> Status {
    // The same status as from tonic's own decoder.
    Status::internal(e.to_string())
}

async fn pass(worker: &Worker, request: Request<Body>) -> Result<Response<Body>, Status> {
    let mut channel = worker.channel.clone();
    let lost = |_| Status::unavailable("the provider process of this client has ended");
    std::future::poll_fn(|cx| channel.poll_ready(cx)).await.map_err(lost)?;
    channel.call(request).await.map_err(lost)
}

/// The answer to a call that is not in the audit log although it must be.
fn failed(method: &str) -> Response<Body> {
    let ck_rv = CkRv::FUNCTION_FAILED.0;
    let apply_returned_len = Some(false);
    let (returned_len, value) = (0, None);
    let output = OutputBufferResult { ck_rv, returned_len, value: None, apply_returned_len };
    match method {
        "ByteOutputExact" => {
            answer(&ByteOutputExactResponse { result: Some(output), ..Default::default() })
        }
        "ParameterOutputExact" => answer(&ParameterOutputExactResponse {
            output_result: Some(output),
            parameter_result: Some(ParameterRoundtripResult { ck_rv, returned_len, value }),
            ..Default::default()
        }),
        "EncapsulateKeyExact" => answer(&EncapsulateKeyExactResponse {
            result: Some(OutputAndHandleResult {
                ck_rv,
                returned_len,
                value,
                object_handle: 0,
                apply_returned_len,
                apply_object_handle: Some(false),
            }),
        }),
        // All others have the result in field 1.
        _ => answer(&FinalizeResponse { ck_rv }),
    }
}

/// A successful gRPC response with one message.
fn answer(message: &impl Message) -> Response<Body> {
    let mut frame = vec![0; FRAME_HEADER];
    let len = u32::try_from(message.encoded_len()).expect("answers of the front process are short");
    frame[1..].copy_from_slice(&len.to_be_bytes());
    message.encode(&mut frame).expect("a Vec grows as needed");
    let trailers = http::HeaderMap::from_iter([(
        http::HeaderName::from_static("grpc-status"),
        HeaderValue::from_static("0"),
    )]);
    let body = Full::new(Bytes::from(frame)).with_trailers(std::future::ready(Some(Ok(trailers))));
    let mut response = Response::new(Body::new(body));
    response
        .headers_mut()
        .insert(http::header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    response
}

impl Service<Request<Body>> for Front {
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let front = self.clone();
        Box::pin(async move {
            Ok(front.handle(request).await.unwrap_or_else(|status| status.into_http()))
        })
    }
}
