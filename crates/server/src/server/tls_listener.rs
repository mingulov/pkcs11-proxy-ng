//! TLS for the TCP listener, with certificates that can be replaced while the
//! daemon runs.
//!
//! tonic builds its own TLS acceptor once and cannot change it afterwards. So
//! the handshake is done here and tonic receives finished TLS streams, which
//! carry the same peer certificate information as its own.

use std::io;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::server::TlsStream;
use tokio_stream::{Stream, StreamExt as _};

use super::transport::server_tls_config;
use crate::config::TcpListenerConfig;

/// Default for `proxy.tls_handshake_timeout_secs`.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The TLS settings in service for one listener. Clones share them.
///
/// Certificate chain, private key, and client CA live in one [`ServerConfig`]
/// that is only ever replaced whole, so a handshake cannot see a mix. Each
/// `ServerConfig` also has its own session cache: a client cannot use a session
/// from before a reload to skip the check against the new client CA.
#[derive(Clone)]
pub struct ListenerTls {
    files: Arc<TcpListenerConfig>,
    current: Arc<RwLock<Arc<ServerConfig>>>,
    handshake_timeout: Duration,
}

impl ListenerTls {
    /// Load the files named by `tcp`, or `None` if the listener has no TLS.
    pub fn load(tcp: &TcpListenerConfig) -> Result<Option<Self>, String> {
        Ok(server_tls_config(tcp)?.map(|config| Self {
            files: Arc::new(tcp.clone()),
            current: Arc::new(RwLock::new(Arc::new(config))),
            handshake_timeout: HANDSHAKE_TIMEOUT,
        }))
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    /// Read the same files again, with the same checks as at startup, and use
    /// them for new connections. On error nothing changes. Blocks on file I/O.
    pub fn reload(&self) -> Result<(), String> {
        let config = server_tls_config(&self.files)?
            .ok_or_else(|| "the listener has no TLS configuration".to_string())?;
        *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(config);
        Ok(())
    }

    fn current(&self) -> Arc<ServerConfig> {
        // The lock only guards replacing one `Arc`, so it is valid even if poisoned.
        self.current.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    async fn accept<IO>(self, io: IO) -> io::Result<TlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        tokio::time::timeout(self.handshake_timeout, TlsAcceptor::from(self.current()).accept(io))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))?
    }
}

/// Turn accepted connections into TLS connections.
///
/// Handshakes run at the same time, so a slow client does not hold up others.
/// A failed handshake only drops its own connection.
pub fn tls_incoming<S, IO>(
    incoming: S,
    tls: ListenerTls,
) -> impl Stream<Item = io::Result<TlsStream<IO>>> + Send
where
    S: Stream<Item = io::Result<IO>> + Send + 'static,
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let state = (Box::pin(incoming), JoinSet::new(), tls);
    futures::stream::unfold(state, |(mut incoming, mut handshakes, tls)| async move {
        loop {
            tokio::select! {
                accepted = incoming.next() => match accepted? {
                    Ok(io) => {
                        handshakes.spawn(tls.clone().accept(io));
                    }
                    Err(e) => return Some((Err(e), (incoming, handshakes, tls))),
                },
                Some(done) = handshakes.join_next() => match done {
                    Ok(Ok(stream)) => return Some((Ok(stream), (incoming, handshakes, tls))),
                    Ok(Err(e)) => tracing::debug!(error = %e, "TLS handshake failed"),
                    Err(e) => tracing::debug!(error = %e, "TLS handshake task failed"),
                },
            }
        }
    })
}
