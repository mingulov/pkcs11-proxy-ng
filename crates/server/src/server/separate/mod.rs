//! `provider_mode = "separate"`: a provider process for each client (ADR-0017).
//!
//! The *front process* owns the listeners and the clients and never loads the
//! provider. Each client context gets a *worker*: this same program, started
//! with `--worker`, that serves one connection from the front process.
//!
//! A worker gets that connection as its standard input, so nobody else can
//! reach it. The front process first sends [`Start`], and the worker answers
//! with [`READY`] and the audit records of its start once its provider is
//! loaded. After that the connection carries the ordinary gRPC calls. It closes
//! when either side ends.

use pkcs11_proxy_ng_types::MechanismRegistry;

mod front;
mod link;
mod notes;
mod worker;

pub use front::Front;
pub use link::{FromFront, Inherited, WorkerLayer};
pub use notes::Notes;
pub use worker::Launcher;

/// What a worker needs to start. The front process has read the files, so an
/// edit that is not finished does not get in the way of new clients.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Start<'a> {
    /// The text of the configuration file.
    pub config: std::borrow::Cow<'a, str>,
    pub mechanisms: std::borrow::Cow<'a, MechanismRegistry>,
}

/// Sent by a worker that is ready to serve.
const READY: u8 = 1;

/// Identity of the client, hex-encoded. The front process sets it on every call.
const IDENTITY_HEADER: &str = "x-pkcs11-proxy-front-identity";
/// Context ID that `Initialize` has to use.
const CONTEXT_HEADER: &str = "x-pkcs11-proxy-front-context";

/// Sessions that the other clients with the same principal have.
const OTHER_SESSIONS_HEADER: &str = "x-pkcs11-proxy-front-other-sessions";
/// Slots that do not accept a login for now, separated by commas.
const LOCKED_SLOTS_HEADER: &str = "x-pkcs11-proxy-front-locked-slots";

/// The session whose slot the front process asks for.
const SESSION_HEADER: &str = "x-pkcs11-proxy-front-session";

/// From a worker, with its answer: an audit record as JSON, hex-encoded.
const AUDIT_HEADER: &str = "x-pkcs11-proxy-worker-audit";
/// From a worker: the slot of a login and whether the PIN was accepted.
const LOGIN_HEADER: &str = "x-pkcs11-proxy-worker-login";
/// From a worker: a number that grows, and the sessions its client has now.
const SESSIONS_HEADER: &str = "x-pkcs11-proxy-worker-sessions";

/// From a worker: its metrics as JSON, in the answers to [`METRICS_PATH`] and
/// to the last call of its client.
const METRICS_HEADER: &str = "x-pkcs11-proxy-worker-metrics";
/// The front process asks for the metrics of a worker here.
const METRICS_PATH: &str = "/worker/metrics";
/// The front process asks here to which slot a session belongs.
const SLOT_PATH: &str = "/worker/slot";
/// From a worker: the slot, as the provider and as clients know it.
const SLOT_HEADER: &str = "x-pkcs11-proxy-worker-slot";
/// From a worker: its client has finished, and no call of it can succeed.
const FINISHED_HEADER: &str = "x-pkcs11-proxy-worker-finished";

/// HTTP/2 windows between the processes. The defaults of 64 KiB would make
/// large messages wait for each other's acknowledgement.
pub const STREAM_WINDOW: u32 = 4 << 20;
pub const CONNECTION_WINDOW: u32 = 16 << 20;
