//! The worker's side of the connection to the front process.

use std::io::{Error, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use futures::future::BoxFuture;
use http::{Request, Response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UnixStream;
use tokio::sync::watch;
use tonic::body::Body;
use tonic::transport::server::Connected;
use tower_layer::Layer;
use tower_service::Service;

use super::{
    CONTEXT_HEADER, FINISHED_HEADER, IDENTITY_HEADER, METRICS_HEADER, METRICS_PATH, Notes, READY,
    SESSION_HEADER, SLOT_HEADER, SLOT_PATH, Start,
};
use crate::server::audit::AuditSink;
use crate::server::auth::identity::AuthenticatedIdentity;
use crate::server::context_manager::{ClientContextId, ContextManager};
use crate::server::handle_map::VirtualHandle;
use crate::server::shutdown::ShutdownReason;
use crate::server::{rate_quota, resilience};

/// A longer [`Start`] is not accepted.
const MAX_START_BYTES: u32 = 16 << 20;

/// The connection a worker is started with.
#[derive(Debug)]
pub struct Inherited(StdUnixStream);

impl Inherited {
    /// Take the connection from the standard input and read what is needed.
    pub fn take() -> std::io::Result<(Self, Start<'static>)> {
        let mut stream = StdUnixStream::from(std::io::stdin().as_fd().try_clone_to_owned()?);
        // A provider that reads its standard input must not read our calls.
        nix::unistd::dup2_stdin(std::fs::File::open("/dev/null")?)?;
        let mut len = [0; 4];
        stream.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len);
        if len > MAX_START_BYTES {
            return Err(Error::other("the configuration is too long"));
        }
        let mut text = vec![0; len as usize];
        stream.read_exact(&mut text)?;
        Ok((Self(stream), serde_json::from_slice(&text)?))
    }

    /// Tell the front process that calls can come, and serve them. When the
    /// front process closes the connection, `shutdown` is requested.
    pub fn serve(
        mut self,
        audit: Option<&AuditSink>,
        shutdown: watch::Sender<Option<ShutdownReason>>,
    ) -> std::io::Result<impl futures::Stream<Item = std::io::Result<Link>> + Send + use<>> {
        let records = audit.map(AuditSink::take_startup_records).unwrap_or_default();
        let records = serde_json::to_vec(&records)?;
        self.0.write_all(&[READY])?;
        self.0.write_all(&u32::try_from(records.len()).map_err(Error::other)?.to_be_bytes())?;
        self.0.write_all(&records)?;
        self.0.set_nonblocking(true)?;
        let link = Link { stream: UnixStream::from_std(self.0)?, shutdown };
        // The stream of connections must not end: tonic would stop serving.
        Ok(futures::StreamExt::chain(futures::stream::iter([Ok(link)]), futures::stream::pending()))
    }
}

/// The open connection. Dropping it shuts the worker down.
#[derive(Debug)]
pub struct Link {
    stream: UnixStream,
    shutdown: watch::Sender<Option<ShutdownReason>>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.shutdown.send_if_modified(|reason| {
            let first = reason.is_none();
            reason.get_or_insert(ShutdownReason::FrontClosed);
            first
        });
    }
}

impl Connected for Link {
    type ConnectInfo = ();
    fn connect_info(&self) {}
}

impl AsyncRead for Link {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Link {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// What the front process says about a call. It is a request extension, which
/// only code in this process can set.
#[derive(Clone, Debug)]
pub struct FromFront {
    pub identity: AuthenticatedIdentity,
    /// Set for `Initialize`: the ID of the new context.
    pub context: Option<String>,
}

impl FromFront {
    fn read(headers: &mut http::HeaderMap) -> Option<Self> {
        let identity = hex::decode(headers.remove(IDENTITY_HEADER)?).ok()?;
        let identity = std::str::from_utf8(&identity).ok()?.parse().ok()?;
        let context = match headers.remove(CONTEXT_HEADER) {
            Some(id) => Some(id.to_str().ok()?.to_owned()),
            None => None,
        };
        Some(Self { identity, context })
    }
}

fn add_metrics(headers: &mut http::HeaderMap) {
    let json = serde_json::to_string(&resilience::snapshot()).expect("plain numbers");
    headers.insert(METRICS_HEADER, json.try_into().expect("JSON of numbers is ASCII"));
}

/// The slot of the session that `headers` name, as "provider's client's" ID.
async fn slot_of_session(contexts: &ContextManager, headers: &http::HeaderMap) -> Option<String> {
    let text = |name| headers.get(name)?.to_str().ok();
    let context = ClientContextId(text(CONTEXT_HEADER)?.to_owned());
    let session = VirtualHandle(text(SESSION_HEADER)?.parse().ok()?);
    let slot = contexts.get_context(&context, |c| c.session_slots.get(&session).copied()).await??;
    let shown = contexts.to_virtual_slot(slot).await?;
    Some(format!("{} {}", slot.0.0, shown.0))
}

/// Reads the headers of the front process and writes those of the worker.
#[derive(Clone)]
pub struct WorkerLayer(pub Arc<ContextManager>);

impl<S> Layer<S> for WorkerLayer {
    type Service = WorkerService<S>;
    fn layer(&self, inner: S) -> WorkerService<S> {
        WorkerService { inner, contexts: self.0.clone() }
    }
}

#[derive(Clone)]
pub struct WorkerService<S> {
    inner: S,
    contexts: Arc<ContextManager>,
}

impl<S> Service<Request<Body>> for WorkerService<S>
where
    S: Service<Request<Body>, Response = Response<Body>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<S::Response, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<Body>) -> Self::Future {
        if request.uri().path() == METRICS_PATH {
            let mut response = Response::new(Body::empty());
            add_metrics(response.headers_mut());
            return Box::pin(async move { Ok(response) });
        }
        if request.uri().path() == SLOT_PATH {
            let contexts = self.contexts.clone();
            return Box::pin(async move {
                let mut response = Response::new(Body::empty());
                if let Some(slot) = slot_of_session(&contexts, request.headers()).await {
                    let slot = slot.try_into().expect("numbers are ASCII");
                    response.headers_mut().insert(SLOT_HEADER, slot);
                }
                Ok(response)
            });
        }
        let is_last = request.uri().path().ends_with("/Finalize");
        let notes = Arc::new(Notes::take_from(request.headers_mut()));
        // Without it the call counts as unauthenticated and has no context.
        if let Some(from_front) = FromFront::read(request.headers_mut()) {
            request.extensions_mut().insert(from_front);
        }
        let call = self.inner.call(request);
        let contexts = self.contexts.clone();
        Box::pin(async move {
            let mut response = notes.clone().scope(call).await?;
            let sessions = rate_quota::limits_sessions().then(|| contexts.session_count());
            notes.add_to(response.headers_mut(), sessions);
            if contexts.total_contexts_removed() > 0 {
                let headers = response.headers_mut();
                headers.insert(FINISHED_HEADER, http::HeaderValue::from_static("1"));
            }
            if is_last {
                add_metrics(response.headers_mut());
            }
            Ok(response)
        })
    }
}
