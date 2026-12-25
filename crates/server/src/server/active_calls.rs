//! Ends idle connections when the daemon stops.
//!
//! HTTP/2 says goodbye before it closes a connection, and waits for the client.
//! The shim runs its event loop only during a call, so an idle application never
//! answers, and the daemon would wait for the whole shutdown grace. Once no call
//! has been running for [`QUIET`], each connection counts as closed as soon as
//! nothing moves on it any longer.

use std::io::IoSlice;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::{BoxFuture, Future as _, FutureExt as _, Shared};
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant, Sleep};
use tonic::transport::server::Connected;
use tower_layer::Layer;
use tower_service::Service;

use super::shutdown::{ShutdownReason, listener_shutdown};

/// How long nothing has to happen before a connection counts as idle.
const QUIET: Duration = Duration::from_secs(1);
/// The same while more of a long answer may follow: the client has not received
/// everything, or it has just received much and must first make room.
const STALLED: Duration = Duration::from_secs(5);
/// Only parts of long answers are written in pieces of this size.
const LONG: usize = 8 << 10;

/// The number of calls that all listeners are serving.
#[derive(Clone, Debug, Default)]
pub struct ActiveCalls(Arc<AtomicUsize>);

/// A running call.
#[derive(Debug)]
pub struct ActiveCall(Arc<AtomicUsize>);

impl Drop for ActiveCall {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Resolves when connections should end.
pub type EndOfConnections = Shared<BoxFuture<'static, ()>>;

impl ActiveCalls {
    pub fn begin(&self) -> ActiveCall {
        self.0.fetch_add(1, Ordering::SeqCst);
        ActiveCall(self.0.clone())
    }

    /// After `shutdown`: the first time that no call has run for [`QUIET`].
    pub fn end_after(&self, shutdown: watch::Receiver<Option<ShutdownReason>>) -> EndOfConnections {
        let calls = self.0.clone();
        async move {
            listener_shutdown(shutdown).await;
            let step = QUIET / 10;
            let mut quiet = Duration::ZERO;
            while quiet < QUIET {
                tokio::time::sleep(step).await;
                let idle = calls.load(Ordering::SeqCst) == 0;
                quiet = if idle { quiet + step } else { Duration::ZERO };
            }
        }
        .boxed()
        .shared()
    }
}

impl<S> Layer<S> for ActiveCalls {
    type Service = CountedService<S>;
    fn layer(&self, inner: S) -> CountedService<S> {
        CountedService { inner, calls: self.clone() }
    }
}

#[derive(Clone, Debug)]
pub struct CountedService<S> {
    inner: S,
    calls: ActiveCalls,
}

impl<S, B> Service<Request<B>> for CountedService<S>
where
    S: Service<Request<B>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<S::Response, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let running = self.calls.begin();
        let response = self.inner.call(request);
        async move {
            let _running = running;
            response.await
        }
        .boxed()
    }
}

/// A stream that can tell how many bytes would be lost if it were closed now
/// and its peer went on writing.
pub trait Unsent {
    fn unsent(&self) -> usize;
}

#[cfg(unix)]
fn unsent(stream: &tokio::net::TcpStream) -> usize {
    use std::os::fd::AsRawFd as _;
    let mut bytes: nix::libc::c_int = 0;
    // SAFETY: the descriptor is open, and the call writes one `int`.
    let result =
        unsafe { nix::libc::ioctl(stream.as_raw_fd(), nix::libc::TIOCOUTQ, &raw mut bytes) };
    if result == 0 { usize::try_from(bytes).unwrap_or(0) } else { 0 }
}

impl Unsent for tokio::net::TcpStream {
    fn unsent(&self) -> usize {
        #[cfg(unix)]
        return unsent(self);
        // Not known. What the system has accepted, it sends after the end, too.
        #[cfg(not(unix))]
        0
    }
}

#[cfg(unix)]
impl Unsent for tokio::net::UnixStream {
    fn unsent(&self) -> usize {
        // What is written is in the peer's hands at once.
        0
    }
}

/// A connection that ends as if the client had closed it.
#[derive(Debug)]
pub struct Ending<S> {
    inner: S,
    end: EndOfConnections,
    /// The last sign that an answer is on its way: when, and what was unsent.
    moved: Instant,
    unsent: usize,
    /// The last time that a part of a long answer was written.
    long: Option<Instant>,
    /// Set once the connection may end: when to look at it again.
    look: Option<Pin<Box<Sleep>>>,
    /// The client has closed its side.
    left: bool,
    /// This side is closed.
    closed: bool,
}

impl<S> Ending<S> {
    pub fn new(inner: S, end: EndOfConnections) -> Self {
        Self {
            inner,
            end,
            moved: Instant::now(),
            unsent: 0,
            long: None,
            look: None,
            left: false,
            closed: false,
        }
    }

    fn note_write(&mut self, result: &Poll<std::io::Result<usize>>) {
        if let Poll::Ready(Ok(len)) = result {
            self.moved = Instant::now();
            if *len >= LONG {
                self.long = Some(self.moved);
            }
        }
    }
}

impl<S: AsyncRead + Unpin> Ending<S> {
    /// Whether the client is gone. What it still sends does not matter any more.
    fn note_client_left(&mut self, cx: &mut Context<'_>) {
        while !self.left {
            let mut space = [0; 1024];
            let mut buf = ReadBuf::new(&mut space);
            match Pin::new(&mut self.inner).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => {}
                Poll::Ready(_) => self.left = true,
                Poll::Pending => return,
            }
        }
    }
}

impl<S: Unsent> Ending<S> {
    fn note_unsent(&mut self) {
        let unsent = self.inner.unsent();
        if unsent != self.unsent {
            (self.moved, self.unsent) = (Instant::now(), unsent);
        }
    }

    /// Whether the end has come and no answer is on its way.
    fn is_over(&mut self, cx: &mut Context<'_>) -> bool {
        if self.look.is_none() {
            if self.end.poll_unpin(cx).is_pending() {
                return false;
            }
            self.look = Some(Box::pin(tokio::time::sleep(Duration::ZERO)));
        }
        while self.look.as_mut().is_some_and(|look| look.as_mut().poll(cx).is_ready()) {
            self.note_unsent();
            let is_long = self.long.is_some_and(|written| written.elapsed() < STALLED);
            let patience = if self.unsent > 0 || is_long { STALLED } else { QUIET };
            if self.moved.elapsed() >= patience {
                return true;
            }
            self.look = Some(Box::pin(tokio::time::sleep(QUIET / 10)));
        }
        false
    }
}

impl<S: AsyncRead + Unsent + Unpin> AsyncRead for Ending<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.is_over(cx) {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        self.left |= matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() == before;
        result
    }
}

impl<S: AsyncRead + AsyncWrite + Unsent + Unpin> AsyncWrite for Ending<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        self.note_write(&result);
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.note_write(&result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// The system discards what it has not sent yet if the client writes to a
    /// closed connection, and a client that reads a long answer does write.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.closed {
            std::task::ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
            self.closed = true;
            self.moved = Instant::now();
        }
        loop {
            self.note_client_left(cx);
            self.note_unsent();
            if self.unsent == 0 || self.left || self.moved.elapsed() >= STALLED {
                return Poll::Ready(Ok(()));
            }
            let mut look = Box::pin(tokio::time::sleep(QUIET / 20));
            let is_pending = look.as_mut().poll(cx).is_pending();
            self.look = Some(look);
            if is_pending {
                return Poll::Pending;
            }
        }
    }
}

impl<S: Connected> Connected for Ending<S> {
    type ConnectInfo = S::ConnectInfo;
    fn connect_info(&self) -> Self::ConnectInfo {
        self.inner.connect_info()
    }
}
