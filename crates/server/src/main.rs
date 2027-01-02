use clap::Parser;
use std::sync::Arc;
use tonic::transport::Server;
use tracing_subscriber::EnvFilter;

use pkcs11_proxy_ng::config;
use pkcs11_proxy_ng::mechanism_registry_source::MechanismRegistrySource;
use pkcs11_proxy_ng::server;
use pkcs11_proxy_ng::server::health;
use pkcs11_proxy_ng::server::tls_listener::{ListenerTls, tls_incoming};

type Backend = Arc<dyn pkcs11_proxy_ng_backend::Pkcs11Backend>;

#[derive(Debug, Parser)]
#[command(name = "pkcs11-proxy-ng", about = "PKCS#11 remote proxy daemon", version)]
struct Args {
    /// Path to daemon TOML config.
    #[arg(value_name = "CONFIG", default_value = "config.toml", value_hint = clap::ValueHint::FilePath)]
    config: std::path::PathBuf,

    /// Print the table of environment variables the daemon recognises
    /// (and the TOML field each one overrides), then exit. Closes
    /// FOLLOWUP-env-var-cli-help.
    #[arg(long)]
    print_env_vars: bool,

    /// Serve one client of the daemon that started this process. Only the
    /// daemon itself uses it, with `proxy.provider_mode = "separate"`.
    #[arg(long, hide = true)]
    worker: bool,
}

/// Wait for either SIGINT (ctrl-c) or SIGTERM, then log and return.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => tracing::info!("Received SIGINT, shutting down"),
            _ = sigterm.recv() => tracing::info!("Received SIGTERM, shutting down"),
        }
    }
    #[cfg(not(unix))]
    {
        ctrl_c.await.ok();
        tracing::info!("Received SIGINT, shutting down");
    }
}

/// Log line format selected by the `LOG_FORMAT` environment variable.
/// Only `Plain` deviates from the historical JSON default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogFormat {
    Json,
    Plain,
}

/// Parse `LOG_FORMAT`: only `plain` (case-insensitive, surrounding
/// whitespace ignored) selects human-readable output; unset or any other
/// value keeps the historical JSON default.
fn parse_log_format(raw: Option<&str>) -> LogFormat {
    match raw.map(str::trim).map(str::to_lowercase).as_deref() {
        Some("plain") => LogFormat::Plain,
        _ => LogFormat::Json,
    }
}

/// Warning text when `RUST_LOG` is set but fails to parse (W1-L8-15).
/// Emitted via `eprintln!` (tracing is not initialized yet) naming the
/// var and the offending value; the filter still falls back to "info".
fn invalid_rust_log_warning(value: &str) -> String {
    format!("RUST_LOG={value:?} is not a valid tracing filter; using default \"info\"")
}

/// Warning text when `LOG_FORMAT` is set to an unrecognized value
/// (W1-L8-15). `None` when unset or a documented value (`plain`/`json`,
/// case-insensitive); the fallback format itself is unchanged (JSON).
fn log_format_warning(raw: Option<&str>) -> Option<String> {
    match raw {
        None => None,
        Some(value) => match value.trim().to_lowercase().as_str() {
            "plain" | "json" => None,
            _ => Some(format!(
                "LOG_FORMAT={value:?} is not a recognized log format \
                 (expected \"plain\" or \"json\"); using default \"json\""
            )),
        },
    }
}

/// Outcome of the daemon's startup memory-lock attempt (W1-L2-07).
#[derive(Debug, Clone, PartialEq, Eq)]
enum MemoryLockOutcome {
    /// `mlockall(MCL_CURRENT | MCL_FUTURE)` succeeded: PIN/key pages are
    /// pinned in RAM and cannot be swapped to disk.
    Locked,
    /// The lock was denied (typical cause: unprivileged process without
    /// `CAP_IPC_LOCK`, or a restrictive `RLIMIT_MEMLOCK`). Carries the
    /// errno description. The daemon still starts — loudly warned.
    Denied(String),
    /// Non-Unix platform: no `mlockall` equivalent. Loudly warned.
    /// (Constructed only by the non-Unix `lock_process_memory` and by
    /// tests, hence the Unix-only dead-code allow.)
    #[cfg_attr(unix, allow(dead_code))]
    Unsupported,
}

/// Attempt to lock all current and future process pages against swap
/// (W1-L2-07). Called once at daemon startup, after tracing init (so the
/// outcome is logged) and before the backend loads (so key material is
/// covered from the start; `MCL_FUTURE` pins later allocations too).
/// Never fails the startup: denial is reported, not fatal.
#[cfg(unix)]
fn lock_process_memory() -> MemoryLockOutcome {
    use nix::sys::mman::{MlockAllFlags, mlockall};
    let all = MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE;
    // Lock pages when they are first used. Otherwise every buffer takes its full size at
    // once, and a client may declare a huge one. Kernels before 4.4 do not know the flag.
    #[cfg(target_os = "linux")]
    if mlockall(all | MlockAllFlags::from_bits_retain(nix::libc::MCL_ONFAULT)).is_ok() {
        return MemoryLockOutcome::Locked;
    }
    match mlockall(all) {
        Ok(()) => MemoryLockOutcome::Locked,
        Err(errno) => MemoryLockOutcome::Denied(errno.to_string()),
    }
}

/// Non-Unix: no `mlockall` equivalent exists.
#[cfg(not(unix))]
fn lock_process_memory() -> MemoryLockOutcome {
    MemoryLockOutcome::Unsupported
}

/// Loud operator guidance for a denied or unsupported memory lock
/// (W1-L2-07). `None` when locked.
///
/// Swap-residual note: without the lock, PIN/key pages the daemon holds
/// (request buffers, backend argument frames, allocator freelists) can be
/// paged to disk under memory pressure and survive there past process
/// exit. The `SecretBytes`/`ZeroizeOnDrop` wiping still clears the live
/// copies on drop — it cannot reach already-swapped pages. Operators who
/// need the guarantee should grant `CAP_IPC_LOCK` (e.g. systemd
/// `LimitMEMLOCK=infinity` + `CapabilityBoundingSet=CAP_IPC_LOCK`, or
/// `setcap cap_ipc_lock+ep` on the binary) and confirm the startup log
/// shows the pages-locked line.
fn memory_lock_warning(outcome: &MemoryLockOutcome) -> Option<String> {
    match outcome {
        MemoryLockOutcome::Locked => None,
        MemoryLockOutcome::Denied(errno) => Some(format!(
            "mlockall failed ({errno}): daemon memory is NOT locked — PIN/key pages can swap \
             to disk under memory pressure and survive past process exit (swap residual). \
             Grant the process privilege to lock memory (CAP_IPC_LOCK, e.g. systemd \
             LimitMEMLOCK=infinity) and restart to clear this warning"
        )),
        MemoryLockOutcome::Unsupported => Some(
            "mlockall is unavailable on this platform: daemon memory is NOT locked — PIN/key \
             pages can swap to disk under memory pressure (swap residual). Prefer a Unix \
             deployment with memory locking for secret-handling workloads"
                .to_string(),
        ),
    }
}

/// Log the startup memory-lock outcome: info when locked, loud warn
/// otherwise. The daemon starts either way.
fn report_memory_lock(outcome: &MemoryLockOutcome) {
    match memory_lock_warning(outcome) {
        None => tracing::info!("mlockall: daemon pages locked against swap"),
        Some(warning) => tracing::warn!("{warning}"),
    }
}

// ---------------------------------------------------------------------------
// R10 test-only v1-enable override marker (S2 §11 Phase 2)
// ---------------------------------------------------------------------------
//
// Custom build cfg `pkcs11_proxy_test_mechanism_params_v1`, ABSENT from
// normal builds: enable it ONLY via
// `RUSTFLAGS="--cfg pkcs11_proxy_test_mechanism_params_v1"` with a SEPARATE
// target dir (`CARGO_TARGET_DIR=/tmp/tgt-v1test`) so override artifacts
// never share fingerprints with normal builds. NO public Cargo feature:
// this bin-local copy (the lib predicate is private and the override stays
// out of the public lib API) compiles to a stub without the cfg, and the
// env name/value strings are absent from the binary (pinned by the R10
// step-7 tests + the artifact-absence check). Sibling read sites: the shim
// snapshot (`shim/.../interface_probe.rs`) and the daemon advertisement
// (`server/.../interface_caps.rs`).

/// Env var arming the test-only v1 override; cfg-gated so normal binaries
/// carry neither this name nor the enable value.
#[cfg(pkcs11_proxy_test_mechanism_params_v1)]
const R10_OVERRIDE_ENV_VAR: &str = "PKCS11_PROXY_TEST_MECHANISM_PARAMS_V1";
/// The single accepted override value; cfg-gated (see above).
#[cfg(pkcs11_proxy_test_mechanism_params_v1)]
const R10_OVERRIDE_ENABLE_VALUE: &str = "enable-v1-test-only";

/// Whether the test-only v1 override is armed (bin-local copy of the lib
/// predicate — same contract). Without the cfg this is a `false` stub.
#[cfg(pkcs11_proxy_test_mechanism_params_v1)]
fn test_mechanism_params_v1_override_enabled() -> bool {
    std::env::var_os(R10_OVERRIDE_ENV_VAR).as_deref()
        == Some(std::ffi::OsStr::new(R10_OVERRIDE_ENABLE_VALUE))
}
/// R10 override predicate without the cfg: hard `false` (step 7 — the env
/// is inert in normal builds).
#[cfg(not(pkcs11_proxy_test_mechanism_params_v1))]
fn test_mechanism_params_v1_override_enabled() -> bool {
    false
}

/// Conspicuous override marker in the daemon log at startup (R10 step 4):
/// a WARN naming the armed state. Under the cfg a test binary NEVER starts
/// silently — armed advertises v1, inactive runs legacy. Without the cfg
/// this is an empty stub.
#[cfg(pkcs11_proxy_test_mechanism_params_v1)]
fn log_test_mechanism_params_v1_override_marker() {
    if test_mechanism_params_v1_override_enabled() {
        tracing::warn!(
            "TEST-ONLY OVERRIDE ARMED (R10): {R10_OVERRIDE_ENV_VAR}={R10_OVERRIDE_ENABLE_VALUE} \
             forces mechanism-parameter transport v1 advertisement; never ship this build"
        );
    } else {
        tracing::warn!(
            "TEST-ONLY OVERRIDE BUILD (R10): custom cfg \
             pkcs11_proxy_test_mechanism_params_v1 without the exact-value env - running legacy; \
             never ship this build"
        );
    }
}
/// R10 marker without the cfg: no log line. References the `false` stub
/// predicate so the stub stays linked to the marker (and never dead).
#[cfg(not(pkcs11_proxy_test_mechanism_params_v1))]
fn log_test_mechanism_params_v1_override_marker() {
    let _armed: bool = test_mechanism_params_v1_override_enabled();
}

// W1-L12-03: pre-tracing warnings — tracing is not initialized yet, so
// stderr is the only channel (the two `eprintln!`s below are the only
// print sinks in production daemon code).
#[allow(clippy::print_stderr)]
fn init_tracing() {
    // Default to INFO when RUST_LOG is unset: from_default_env() falls
    // back to ERROR, which suppressed every startup line and left a
    // healthy daemon with a 0-byte log. An explicit RUST_LOG still wins.
    // W1-L8-15: a set-but-invalid RUST_LOG warns loudly on stderr
    // (tracing is not up yet) instead of silently falling back.
    let rust_log_raw = std::env::var("RUST_LOG").ok();
    let filter = match EnvFilter::try_from_default_env() {
        Ok(filter) => filter,
        Err(_) => {
            if let Some(value) = rust_log_raw.as_deref() {
                eprintln!("pkcs11-proxy-ng: {}", invalid_rust_log_warning(value));
            }
            EnvFilter::new("info")
        }
    };
    // LOG_FORMAT=plain selects human-readable lines (README dev flow);
    // unset or anything else keeps the historical JSON default that the
    // prod/staging examples and compose files already set explicitly.
    // W1-L8-15: an unrecognized value warns loudly on stderr instead of
    // silently falling back.
    let log_format_raw = std::env::var("LOG_FORMAT").ok();
    if let Some(warning) = log_format_warning(log_format_raw.as_deref()) {
        eprintln!("pkcs11-proxy-ng: {warning}");
    }
    match parse_log_format(log_format_raw.as_deref()) {
        LogFormat::Plain => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
        LogFormat::Json => {
            tracing_subscriber::fmt().with_env_filter(filter).json().init();
        }
    }
}

fn load_backend(config: &config::DaemonConfig) -> Result<Backend, server::shutdown::ShutdownError> {
    let backend: Backend = Arc::new(
        pkcs11_proxy_ng_backend::FfiBackend::load_with_init_args(
            &config.backend.module,
            config.backend.initialize_args.as_deref(),
        )
        .map_err(startup_err)?,
    );
    backend.initialize().map_err(|rv| startup_err(format!("C_Initialize failed: {rv}")))?;
    Ok(backend)
}

async fn build_service(
    config: &config::DaemonConfig,
    backend: &Backend,
    registry_source: MechanismRegistrySource,
    audit_sink: Option<server::audit::AuditSink>,
) -> Result<
    (
        pkcs11_proxy_ng_proto::Pkcs11ProxyServer<server::grpc_service::Pkcs11ProxyService>,
        Arc<server::context_manager::ContextManager>,
    ),
    server::shutdown::ShutdownError,
> {
    // Warn if the deprecated mechanism_discovery setting is explicitly set to
    // a non-default value.  The server is now a pure proxy for mechanism
    // discovery; filtering has moved to the client shim.
    if config.proxy.mechanism_discovery != config::MechanismDiscovery::default() {
        tracing::warn!(
            "proxy.mechanism_discovery is deprecated and ignored; \
             the server now proxies all backend mechanisms. \
             Mechanism filtering has moved to the client shim."
        );
    }

    let context_manager = Arc::new(
        server::context_manager::ContextManager::new(
            std::time::Duration::from_secs(config.proxy.lease_seconds),
            config.proxy.max_contexts,
        )
        .with_limits(server::context_manager::Limits::from(&config.proxy)),
    );

    // Backend-probe startup timeout (config.proxy.startup_timeout_secs).
    // If populate_slots takes too long the daemon exits 1 so the operator
    // sees a clear startup failure rather than a hung process.
    let startup_timeout = std::time::Duration::from_secs(config.proxy.startup_timeout_secs);
    match tokio::time::timeout(startup_timeout, context_manager.populate_slots(backend)).await {
        Ok(Ok(())) => {
            tracing::info!("Slot map populated");
        }
        Ok(Err(rv)) => {
            return Err(format!("Slot population failed: {rv}").into());
        }
        Err(_) => {
            return Err(format!(
                "Slot population exceeded proxy.startup_timeout_secs={}s; daemon refusing to start",
                config.proxy.startup_timeout_secs
            )
            .into());
        }
    }

    // Logged so the operator can see the served revision at startup.
    {
        // W1-C3-26: fail closed with a startup error, never a panic
        // (the lock is freshly constructed here, so poison is
        // unreachable — but the accessor is fallible by contract).
        let payload = registry_source
            .current()
            .map_err(|e| format!("Mechanism registry unavailable at startup: {e}"))?;
        tracing::info!(
            revision = %payload.revision,
            discovery_mode = %payload.discovery_mode,
            parameterless = payload.parameterless.len(),
            param_shapes = payload.params.len(),
            "mechanism registry ready"
        );
    }

    // The authorization (token) policy is loaded ONCE at startup and is NOT
    // reloaded on SIGHUP (unlike the mechanism registry and TLS files — see
    // spawn_sighup_handler). Changing `[auth.policy]` therefore requires a
    // daemon restart, and contexts already open keep the grants captured at
    // their `C_Initialize`. (Hot policy reload is a deliberate Phase-2 item.)
    let token_policy = Arc::new(
        server::auth::policy::TokenPolicy::from_config(&config.auth)
            .map_err(std::io::Error::other)?,
    );
    // G3-PR1: refuse to start when per-object authz is configured against a
    // pre-3.0 backend that does not populate CKA_UNIQUE_ID (the gate would
    // fail-closed for every object, silently breaking all operations).
    check_per_object_version_requirement(&token_policy, backend.as_ref())?;
    let tcp_auth_mode =
        config.listener.remote.as_ref().map_or(config::TcpAuthMode::None, |tcp| tcp.auth);
    let unix_auth_mode =
        config.listener.local.as_ref().map_or(config::UnixAuthMode::PeerCred, |uds| uds.auth);
    let sanitize_inputs = config.proxy.sanitize_inputs;
    let service = {
        let svc = server::grpc_service::Pkcs11ProxyService::new(
            context_manager.clone(),
            backend.clone(),
            tcp_auth_mode,
            unix_auth_mode,
            token_policy,
            registry_source.clone(),
            audit_sink,
        );
        if sanitize_inputs { svc.with_sanitize_inputs() } else { svc }
    };
    let grpc_service = pkcs11_proxy_ng_proto::Pkcs11ProxyServer::new(service)
        .max_decoding_message_size(config.proxy.max_message_bytes)
        .max_encoding_message_size(config.proxy.max_message_bytes);

    Ok((grpc_service, context_manager))
}

/// Apply the configured transport concurrency limits to a tonic server
/// builder (W1-L6-20). Shared by every listener so TCP and Unix get
/// identical flood bounds: per-connection request cap + HTTP/2 max
/// concurrent streams + load shedding (reject-over-limit with
/// `RESOURCE_EXHAUSTED` instead of buffering unboundedly).
fn apply_transport_limits(builder: Server, config: &config::DaemonConfig) -> Server {
    builder
        .concurrency_limit_per_connection(config.proxy.grpc_concurrency_limit_per_connection)
        .max_concurrent_streams(config.proxy.grpc_max_concurrent_streams)
        .load_shed(config.proxy.grpc_load_shed)
}

/// The server builder every listener starts from.
///
/// It must not enable HTTP/2 keepalive pings: the shim runs its event loop
/// only during a call, so an idle application never answers one, and the
/// daemon would drop its connection. See [`tcp_incoming`].
fn server_builder(config: &config::DaemonConfig) -> Server {
    apply_transport_limits(Server::builder(), config)
}

fn load_listener_tls(
    tcp: &config::TcpListenerConfig,
    config: &config::DaemonConfig,
) -> std::io::Result<Option<ListenerTls>> {
    let timeout = std::time::Duration::from_secs(config.proxy.tls_handshake_timeout_secs);
    let tls = ListenerTls::load(tcp).map_err(std::io::Error::other)?;
    Ok(tls.map(|tls| tls.with_handshake_timeout(timeout)))
}

/// Accept stream for the TCP listener, with kernel keepalive so a vanished
/// peer is noticed. The peer's kernel answers these probes even while its
/// application is idle. The `http2_` setting names predate this. A Unix socket
/// needs no probes: the kernel closes it when the peer exits.
fn tcp_incoming(
    listener: tokio::net::TcpListener,
    config: &config::DaemonConfig,
) -> tonic::transport::server::TcpIncoming {
    use std::time::Duration;
    // tonic applies its own default only to listeners that it opens itself.
    let incoming = tonic::transport::server::TcpIncoming::from(listener).with_nodelay(Some(true));
    if config.proxy.http2_keepalive_interval_secs == 0 {
        return incoming;
    }
    incoming
        .with_keepalive(Some(Duration::from_secs(config.proxy.http2_keepalive_interval_secs)))
        .with_keepalive_interval(Some(Duration::from_secs(
            config.proxy.http2_keepalive_timeout_secs.max(1),
        )))
        .with_keepalive_retries(Some(config.proxy.tcp_keepalive_retries))
}

/// G3-PR1: refuse to start when per-object authorization is configured but the
/// backend does not support PKCS#11 v3.0+.
///
/// Per-object authorization relies on `CKA_UNIQUE_ID`, which was introduced in
/// PKCS#11 v3.0.  A pre-3.0 backend will never populate the attribute, so the
/// gate would fail-closed for every object — silently breaking all operations.
/// Refusing to start gives operators an immediate, actionable error instead of
/// a silent runtime outage.
///
/// Extracted as a pure function so it can be unit-tested without loading a real
/// PKCS#11 module.
/// Map any displayable startup failure into `ShutdownError::Startup`.
fn startup_err(e: impl ToString) -> server::shutdown::ShutdownError {
    server::shutdown::ShutdownError::Startup(e.to_string())
}

fn check_per_object_version_requirement(
    token_policy: &server::auth::policy::TokenPolicy,
    backend: &dyn pkcs11_proxy_ng_backend::Pkcs11Backend,
) -> Result<(), server::shutdown::ShutdownError> {
    if !token_policy.per_object_active() {
        return Ok(());
    }
    let info = backend.get_info().map_err(|rv| startup_err(format!("C_GetInfo failed: {rv}")))?;
    let (maj, min) = info.cryptoki_version;
    if (maj, min) < (3, 0) {
        return Err(startup_err(format!(
            "per-object authorization ([auth.policy] grants with `objects`) requires a \
             PKCS#11 v3.0+ token that populates CKA_UNIQUE_ID; this backend reports \
             v{maj}.{min}. Remove the `objects` grants or use a v3.0+ token."
        )));
    }
    Ok(())
}

/// Early, friendly validation of runtime listener support. The Unix socket
/// transport is now wired (peer-cred auth); this only surfaces a clear error
/// when the configured socket's parent directory does not exist, rather than
/// failing deep inside `bind()`.
fn validate_runtime_listener_support(
    config: &config::DaemonConfig,
) -> Result<(), server::shutdown::ShutdownError> {
    // The Unix-socket transport (and its SO_PEERCRED authentication) does not
    // exist on non-Unix hosts; a Windows daemon serves mTLS TCP only.
    #[cfg(not(unix))]
    if config.listener.local.is_some() {
        return Err(startup_err(
            "[listener.local] (unix socket + peer-cred) is not supported on this OS; \
             configure [listener.remote] with auth = 'mtls' instead",
        ));
    }
    if let Some(ref uds) = config.listener.local
        && let Some(parent) = uds.path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        return Err(startup_err(format!(
            "unix socket directory does not exist: {} (for listener.local.path = {})",
            parent.display(),
            uds.path.display()
        )));
    }
    Ok(())
}

/// On SIGHUP the daemon reloads `mechanisms.config_path` and the TLS files of
/// the TCP listener, and swaps each atomically. A failed reload retains what
/// is in service — the daemon must never crash because the operator pushed
/// a malformed file mid-rollout. Neither reload depends on the other.
///
/// NOTE: nothing else is reloaded. The `[auth.policy]`
/// authorization policy is load-once (see `token_policy` in `main`); changing
/// it requires a daemon restart.
///
/// W1-L6-12: [`MechanismRegistrySource::reload`] does sync file read +
/// TOML parse, so the SIGHUP path runs it on the blocking pool via
/// this helper — never on an async executor worker. Failures (read,
/// parse, or a panicking pool task) surface as `Err` and retain the
/// previously served payload.
#[cfg(unix)]
async fn reload_registry_on_blocking_pool(
    source: &MechanismRegistrySource,
) -> Result<std::sync::Arc<pkcs11_proxy_ng_proto::MechanismRegistryPayload>, String> {
    let source = source.clone();
    tokio::task::spawn_blocking(move || source.reload())
        .await
        .map_err(|e| format!("mechanism registry reload task failed: {e}"))?
}

/// Reload the mechanism registry and log the outcome. Returns whether it is new.
#[cfg(unix)]
async fn reload_mechanisms(source: &MechanismRegistrySource) -> bool {
    match reload_registry_on_blocking_pool(source).await {
        Ok(payload) => {
            tracing::info!(
                revision = %payload.revision,
                discovery_mode = %payload.discovery_mode,
                parameterless = payload.parameterless.len(),
                param_shapes = payload.params.len(),
                "mechanism registry reloaded"
            );
            true
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                config_path = ?source.config_path(),
                "mechanism registry reload failed; retaining previous registry"
            );
            false
        }
    }
}

/// Reload the TLS files on the blocking pool and log the outcome.
#[cfg(unix)]
async fn reload_tls(tls: Option<&ListenerTls>) {
    let Some(tls) = tls.cloned() else { return };
    let result = tokio::task::spawn_blocking(move || tls.reload())
        .await
        .unwrap_or_else(|e| Err(format!("TLS reload task failed: {e}")));
    match result {
        Ok(()) => tracing::info!("TLS certificates reloaded; new connections use them"),
        Err(e) => tracing::error!(
            error = %e,
            "TLS certificate reload failed; retaining the previous certificates"
        ),
    }
}

#[cfg(unix)]
fn spawn_sighup_handler(registry_source: MechanismRegistrySource, tls: Option<ListenerTls>) {
    // Before anything is served: until then the signal ends the process.
    let mut sighup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "failed to install SIGHUP handler");
            return;
        }
    };
    tokio::spawn(async move {
        while sighup.recv().await.is_some() {
            tokio::join!(reload_mechanisms(&registry_source), reload_tls(tls.as_ref()));
        }
    });
}

/// Bridge between `spawn_backend`'s outcome channel and the
/// `tonic-health` reporter. Counts consecutive backend failures; flips
/// the per-service health status to `NOT_SERVING` once the count
/// reaches `threshold`, and flips it back to `SERVING` on the next
/// successful backend call. Driven by `proxy.backend_health_consecutive_failures`.
fn spawn_backend_health_gate(
    mut rx: tokio::sync::mpsc::Receiver<server::grpc_service::service_utils::BackendHealthEvent>,
    mut reporter: tonic_health::server::HealthReporter,
    threshold: u32,
) {
    tracing::info!(threshold, "backend health gate starting");
    tokio::spawn(async move {
        use server::grpc_service::service_utils::BackendHealthEvent;
        let mut consecutive_failures: u32 = 0;
        // We assume the daemon enters this task already in the SERVING
        // state — the spawn point in `async_main` calls
        // `health::set_serving` immediately before us.
        let mut currently_serving = true;
        while let Some(event) = rx.recv().await {
            tracing::debug!(?event, consecutive_failures, "backend health event received");
            match event {
                BackendHealthEvent::Success => {
                    let prior_failures = consecutive_failures;
                    consecutive_failures = 0;
                    if !currently_serving {
                        tracing::info!(
                            recovered_after = prior_failures,
                            "backend recovered; flipping readiness back to SERVING"
                        );
                        health::set_serving(&mut reporter).await;
                        currently_serving = true;
                    }
                }
                BackendHealthEvent::Failure => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    if currently_serving && consecutive_failures >= threshold {
                        tracing::warn!(
                            consecutive_failures,
                            threshold,
                            "backend exceeded failure threshold; flipping readiness to NOT_SERVING"
                        );
                        health::set_not_serving(&mut reporter).await;
                        currently_serving = false;
                    }
                }
            }
        }
        tracing::debug!("backend health-gate channel closed; task exiting");
    });
}

fn main() -> std::process::ExitCode {
    match fallible_main() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "daemon exiting with failure");
            e.exit_code()
        }
    }
}

fn fallible_main() -> Result<(), server::shutdown::ShutdownError> {
    // Parse early so --print-env-vars doesn't pull in JSON tracing.
    let args = Args::parse();
    if args.print_env_vars {
        // W1-L12-03: `--print-env-vars` help text goes to stdout by design
        // (the allow sits on the block: attributes on the `print!`
        // invocation itself are ignored).
        #[allow(clippy::print_stdout)]
        {
            print!("{}", config::env_var_help());
        }
        return Ok(());
    }
    init_tracing();

    // R10 step 4: conspicuous test-override marker in the daemon log at
    // startup (empty stub without the custom cfg).
    log_test_mechanism_params_v1_override_marker();

    // W1-L2-07: pin daemon pages against swap when permitted; denial is
    // loud but never fatal.
    let locked = lock_process_memory();
    // Once is enough: for the workers it is the same as for the front process.
    if !args.worker {
        report_memory_lock(&locked);
    }

    #[cfg(unix)]
    if args.worker {
        // Shown by `ps` and `top` instead of the name of the link it runs from.
        #[cfg(target_os = "linux")]
        let _ = std::fs::write("/proc/self/comm", env!("CARGO_PKG_NAME"));
        let (link, start) = server::separate::Inherited::take()?;
        let config = config::DaemonConfig::for_worker(&start.config, &args.config)?;
        let mechanisms = MechanismRegistrySource::given(
            start.mechanisms.into_owned(),
            config.mechanisms.config_path.as_deref(),
        );
        let main = async_main(&config, mechanisms, Some(link));
        return run(&config, Some(WORKER_THREADS), main);
    }

    let (config, text) = config::DaemonConfig::load_with_text(&args.config)?;
    validate_runtime_listener_support(&config)?;
    // Hook-gated control plane (C3M.6 row 18): fail closed BEFORE backend
    // load. Validating after the load (TO26b negative-leg finding) drops
    // a live backend on the error path, so the final-owner guard
    // stop-fires 70 and swallows this message; refusing here exits 1 with
    // the message intact and never touches provider code.
    server::validate_test_hooks_config(&config).map_err(std::io::Error::other)?;

    let mechanisms = MechanismRegistrySource::load(config.mechanisms.config_path.as_deref())
        .map_err(|e| startup_err(format!("Mechanism registry load failed: {e}")))?;

    if config.proxy.provider_mode == config::ProviderMode::Separate {
        #[cfg(unix)]
        return run(&config, None, front_main(&config, text, args.config, mechanisms));
        #[cfg(not(unix))]
        return Err(startup_err("proxy.provider_mode = \"separate\" is not supported on this OS"));
    }
    let _ = text;
    run(&config, None, async_main(&config, mechanisms, None))
}

/// Threads of a worker for asynchronous tasks. It serves only one client.
#[cfg(unix)]
const WORKER_THREADS: usize = 2;

fn run(
    config: &config::DaemonConfig,
    threads: Option<usize>,
    main: impl std::future::Future<Output = Result<(), server::shutdown::ShutdownError>>,
) -> Result<(), server::shutdown::ShutdownError> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if let Some(threads) = threads {
        builder.worker_threads(threads);
    }
    let runtime =
        builder.enable_all().max_blocking_threads(config.proxy.max_blocking_threads).build()?;

    let outcome = runtime.block_on(main);
    // T10: `async_main` returning does NOT prove process exit — a bare
    // runtime drop waits forever for blocking threads. Bound the
    // teardown join (healthy shutdown leaves no running workers) and
    // leak-then-exit past it.
    runtime.shutdown_timeout(server::shutdown::SHUTDOWN_RUNTIME_TIMEOUT);
    outcome
}

#[cfg(unix)]
type Link = server::separate::Inherited;
/// There are no workers.
#[cfg(not(unix))]
type Link = std::convert::Infallible;

/// Warn about listeners that let everybody in.
fn warn_about_open_listeners(config: &config::DaemonConfig) {
    // Loud one-time warning if TCP listener is running without auth
    // (the design's default for SaaS deployments behind external
    // network protection). Stays visible in operator log scans.
    if let Some(tcp) = config.listener.remote.as_ref()
        && matches!(tcp.auth, config::TcpAuthMode::None)
        && tcp.allow_insecure_tcp
    {
        tracing::warn!(
            bind = %tcp.bind,
            "listening on tcp without authentication; relying on external network \
             protection (k8s NetworkPolicy / VPC). do not use in untrusted networks."
        );
    }

    // Loud one-time warning if the Unix listener runs without peer-credential
    // auth (requires the explicit allow_insecure_unix opt-in to even start).
    if let Some(local) = config.listener.local.as_ref()
        && matches!(local.auth, config::UnixAuthMode::None)
        && local.allow_insecure_unix
    {
        tracing::warn!(
            path = %local.path.display(),
            "listening on unix socket without peer-credential authentication; every \
             local user can reach every token. only for trusted single-user hosts."
        );
    }
}

type ShutdownChannel = (
    tokio::sync::watch::Sender<Option<server::shutdown::ShutdownReason>>,
    tokio::sync::watch::Receiver<Option<server::shutdown::ShutdownReason>>,
);

fn shutdown_on_signal() -> ShutdownChannel {
    // One shutdown reason fans out to every listener via a watch channel
    // so the TCP and Unix listeners shut down together on SIGINT/SIGTERM
    // (or on a stuck-call trip from the eviction task, which shares this
    // channel first-wins with the signal below).
    let (shutdown_tx, shutdown_rx) =
        tokio::sync::watch::channel(None::<server::shutdown::ShutdownReason>);
    tokio::spawn({
        let shutdown_tx = shutdown_tx.clone();
        async move {
            shutdown_signal().await;
            shutdown_tx.send_modify(|reason| {
                if reason.is_none() {
                    *reason = Some(server::shutdown::ShutdownReason::Signal);
                }
            });
        }
    });
    (shutdown_tx, shutdown_rx)
}

/// Open every configured listener for `routes`.
async fn bind_listeners(
    config: &config::DaemonConfig,
    listener_tls: Option<ListenerTls>,
    routes: tonic::service::Routes,
    connections: Arc<server::connection_state::ConnectionRegistry>,
    shutdown_rx: &tokio::sync::watch::Receiver<Option<server::shutdown::ShutdownReason>>,
    calls: &server::active_calls::ActiveCalls,
) -> Result<Vec<server::shutdown::ServeFuture>, server::shutdown::ShutdownError> {
    // Bind every configured listener *before* flipping Health/SERVING. The
    // consumer matrix surfaced a race where shim consumers saw the gRPC health
    // probe report SERVING but their connect was refused because tonic hadn't
    // bound yet. Binding here makes the SERVING flip below truthful: by the
    // time external probes can see it, accept() is already running.
    let mut serve_futures: Vec<server::shutdown::ServeFuture> = Vec::new();

    // TCP listener (mTLS / insecure-tcp), when [listener.remote] is configured.
    if let Some(ref tcp_cfg) = config.listener.remote {
        let addr: std::net::SocketAddr = tcp_cfg.bind.parse().map_err(startup_err)?;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr().unwrap_or(addr);
        let router = server_builder(config)
            .layer(calls.clone())
            .layer(server::trace_id::TraceIdLayer)
            // ADR-0013 pre-decode validation inside the trace layer so
            // rejections inherit the request_id span. First `.layer()` is
            // outermost: trace wraps validation wraps the routes.
            .layer(server::protected_decode::ProtectedDecodeLayer::new(
                config.proxy.max_message_bytes,
            ))
            .add_routes(routes.clone());
        // Track each accepted connection in the shared registry
        // (per-connection group, TCP peer key below): the tracked
        // stream releases its group on drop, so contexts bound to
        // it become transport-dead exactly when the connection
        // dies. A connection whose peer address is unavailable is
        // peerless — nothing is registered and its contexts bind
        // `None` (never transport-dead); there is no fallback key,
        // because the request side can never produce one either.
        let connection_registry = connections.clone();
        let end = calls.end_after(shutdown_rx.clone());
        let incoming = {
            use tokio_stream::StreamExt as _;
            tcp_incoming(listener, config).map(move |item| {
                item.map(|stream| {
                    let peer_key = stream
                        .peer_addr()
                        .ok()
                        .map(pkcs11_proxy_ng::server::connection_state::tcp_peer_key);
                    pkcs11_proxy_ng::server::connection_state::TrackedStream::new(
                        server::active_calls::Ending::new(stream, end.clone()),
                        connection_registry.clone(),
                        peer_key,
                    )
                })
            })
        };
        let shutdown = server::shutdown::listener_shutdown(shutdown_rx.clone());
        tracing::info!(addr = %local_addr, auth = ?tcp_cfg.auth, "listening on tcp");
        serve_futures.push(match listener_tls {
            Some(tls) => {
                Box::pin(router.serve_with_incoming_shutdown(tls_incoming(incoming, tls), shutdown))
            }
            None => Box::pin(router.serve_with_incoming_shutdown(incoming, shutdown)),
        });
    }

    // Unix-domain-socket listener (peer-cred / none), when [listener.local] is
    // configured. No TLS: SO_PEERCRED is the local-IPC authentication (ADR-0005).
    // Not compiled on non-Unix hosts — validate_runtime_listener_support has
    // already rejected a [listener.local] config there.
    #[cfg(unix)]
    if let Some(ref uds_cfg) = config.listener.local {
        let listener = server::transport::bind_unix_listener(&uds_cfg.path)?;
        let router = server_builder(config)
            .layer(calls.clone())
            .layer(server::trace_id::TraceIdLayer)
            // ADR-0013 pre-decode validation (see the TCP listener above for
            // the layer-order rationale).
            .layer(server::protected_decode::ProtectedDecodeLayer::new(
                config.proxy.max_message_bytes,
            ))
            .add_routes(routes.clone());
        // Tracked connections as on TCP, except UDS groups are
        // per-process (peer key: peer pid). A connection whose
        // peer pid is unavailable is peerless — nothing is
        // registered and its contexts bind `None` (never
        // transport-dead); there is no socket-path fallback key,
        // because the request side can never produce one either.
        let connection_registry = connections.clone();
        let end = calls.end_after(shutdown_rx.clone());
        let incoming = {
            use tokio_stream::StreamExt as _;
            tokio_stream::wrappers::UnixListenerStream::new(listener).map(move |item| {
                item.map(|stream| {
                    let cred = stream.peer_cred().ok();
                    let peer_key =
                        pkcs11_proxy_ng::server::connection_state::uds_peer_key(cred.as_ref());
                    pkcs11_proxy_ng::server::connection_state::TrackedStream::new(
                        server::active_calls::Ending::new(stream, end.clone()),
                        connection_registry.clone(),
                        peer_key,
                    )
                })
            })
        };
        let shutdown = server::shutdown::listener_shutdown(shutdown_rx.clone());
        tracing::info!(path = %uds_cfg.path.display(), auth = ?uds_cfg.auth, "listening on unix socket");
        serve_futures.push(Box::pin(router.serve_with_incoming_shutdown(incoming, shutdown)));
    }
    Ok(serve_futures)
}

/// End a worker when its client has finished or its lease has expired.
#[cfg(unix)]
async fn end_with_client(
    contexts: Arc<server::context_manager::ContextManager>,
    shutdown: tokio::sync::watch::Sender<Option<server::shutdown::ShutdownReason>>,
) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    while contexts.total_contexts_removed() == 0 {
        tick.tick().await;
    }
    shutdown.send_if_modified(|reason| {
        let first = reason.is_none();
        reason.get_or_insert(server::shutdown::ShutdownReason::ClientGone);
        first
    });
}

/// The limits for each IP address: for `GetBackendInterfaces`, off by default,
/// and for `Initialize` without authentication (W1-L7-03).
fn configure_rate_limits(config: &config::DaemonConfig) {
    use std::time::Duration;
    let proxy = &config.proxy;
    server::rate_limit::configure(
        Duration::from_secs(proxy.rate_limit_window_secs),
        proxy.rate_limit_get_backend_interfaces,
    );
    server::rate_limit::configure_init(
        Duration::from_secs(proxy.rate_limit_initialize_window_secs),
        proxy.rate_limit_initialize,
    );
}

/// The least time that the workers get to end when the daemon stops.
#[cfg(unix)]
const WORKERS_END: std::time::Duration = std::time::Duration::from_secs(5);

/// The front process of `provider_mode = "separate"`.
#[cfg(unix)]
async fn front_main(
    config: &config::DaemonConfig,
    text: String,
    config_path: std::path::PathBuf,
    mechanisms: MechanismRegistrySource,
) -> Result<(), server::shutdown::ShutdownError> {
    use server::separate::{Front, Launcher};
    use std::time::Duration;

    let audit = server::audit::spawn_managed_audit_sink(&config.audit)
        .map_err(|e| startup_err(format!("audit sink failed to initialise: {e}")))?;
    let (mut health_reporter, health_service) = tonic_health::server::health_reporter();
    health::set_not_serving(&mut health_reporter).await;
    configure_rate_limits(config);
    server::rate_quota::configure(&config.rate_limit);
    warn_about_open_listeners(config);
    let listener_tls = match config.listener.remote.as_ref() {
        Some(tcp) => load_listener_tls(tcp, config)?,
        None => None,
    };

    let grace = Duration::from_secs(config.proxy.shutdown_grace_secs);
    let (ended_tx, ended) = tokio::sync::mpsc::unbounded_channel();
    let launcher = Launcher::new(
        text,
        config_path,
        mechanisms.clone(),
        Duration::from_secs(config.proxy.startup_timeout_secs),
        grace + Duration::from_secs(5),
        ended_tx,
    );
    let connections = server::connection_state::ConnectionRegistry::new();
    let front = Front::new(
        launcher,
        config.proxy.max_contexts,
        Duration::from_secs(config.proxy.lease_seconds),
        connections.clone(),
        config.listener.remote.as_ref().map_or(config::TcpAuthMode::None, |tcp| tcp.auth),
        config.listener.local.as_ref().map_or(config::UnixAuthMode::PeerCred, |uds| uds.auth),
        audit.as_ref().map(|audit| audit.sink.clone()),
        Duration::from_secs(config.proxy.login_lock_timeout_secs),
        config.auth.anonymous_principal.clone(),
        config.proxy.spare_providers,
    );
    // A provider that does not load stops the daemon here.
    front.refill(1).await?;

    let (_shutdown_tx, shutdown_rx) = shutdown_on_signal();
    let calls = server::active_calls::ActiveCalls::default();
    let routes = tonic::service::Routes::new(health_service).add_service(front.clone());
    let serving =
        bind_listeners(config, listener_tls.clone(), routes, connections, &shutdown_rx, &calls)
            .await?;
    spawn_front_sighup_handler(front.clone(), mechanisms, listener_tls);
    let metrics_socket = config.resilience.metrics_socket.clone();
    let ask_for_metrics = metrics_socket.is_some();
    if let Some(path) = metrics_socket {
        let front = front.clone();
        tracing::info!(path = %path.display(), "resilience metrics endpoint bound");
        server::resilience::spawn_metrics_endpoint_for(
            path,
            config.resilience.metrics_max_connections,
            move || front.clone().metrics(),
        )
        .await
        .map_err(startup_err)?;
    }
    let interval = Duration::from_secs(config.proxy.eviction_interval_secs);
    let (ready, mut is_ready) = tokio::sync::watch::channel(true);
    let maintenance = tokio::spawn(front.clone().maintain(ended, interval, ask_for_metrics, ready));
    health::set_serving(&mut health_reporter).await;
    tokio::spawn(async move {
        while is_ready.changed().await.is_ok() {
            if *is_ready.borrow_and_update() {
                health::set_serving(&mut health_reporter).await;
            } else {
                health::set_not_serving(&mut health_reporter).await;
            }
        }
    });
    tracing::info!(max_clients = config.proxy.max_contexts, "a provider process for each client");

    let signal = server::shutdown::listener_shutdown(shutdown_rx);
    let (served, start) = server::shutdown::serve_with_grace(serving, signal, grace).await;
    maintenance.abort();
    if let Some(local) = &config.listener.local {
        let _ = std::fs::remove_file(&local.path);
    }
    // Even after the grace, a worker needs a moment to finalize its provider.
    let deadline = (start + grace).max(std::time::Instant::now() + WORKERS_END);
    front.stop(deadline.into()).await;
    if let Some(audit) = audit
        && let Err(e) = audit.shutdown.shutdown(audit.sink, Duration::from_secs(5)).await
    {
        tracing::error!(error = %e, "audit shutdown on daemon stop failed");
    }
    if let Some(Err(e)) = served {
        return Err(startup_err(format!("serve failed: {e}")));
    }
    tracing::info!("Daemon stopped");
    Ok(())
}

#[cfg(unix)]
fn spawn_front_sighup_handler(
    front: server::separate::Front,
    mechanisms: MechanismRegistrySource,
    tls: Option<ListenerTls>,
) {
    use tokio::signal::unix::{SignalKind, signal};
    let mut hangup = match signal(SignalKind::hangup()) {
        Ok(hangup) => hangup,
        Err(e) => {
            tracing::warn!(error = %e, "cannot install SIGHUP handler; no reload via signal");
            return;
        }
    };
    tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            tokio::join!(
                async {
                    // Workers read the file only if it is valid.
                    if reload_mechanisms(&mechanisms).await {
                        front.reload();
                    }
                },
                reload_tls(tls.as_ref())
            );
        }
    });
}

async fn async_main(
    config: &config::DaemonConfig,
    registry_source: MechanismRegistrySource,
    link: Option<Link>,
) -> Result<(), server::shutdown::ShutdownError> {
    validate_runtime_listener_support(config)?;

    // Initialise the audit sink (off by default → Ok(None); zero behaviour change
    // when [audit] is absent or audit.dir is not set). The managed form
    // retains the writer/timer handles for the T10 coordinator.
    let is_worker = link.is_some();
    let managed_audit = if is_worker {
        None
    } else {
        server::audit::spawn_managed_audit_sink(&config.audit)
            .map_err(|e| format!("audit sink failed to initialise: {e}"))?
    };
    let audit_sink = if is_worker {
        config
            .audit
            .dir
            .as_ref()
            .map(|_| server::audit::AuditSink::for_worker(config.audit.data_plane))
    } else {
        managed_audit.as_ref().map(|m| m.sink.clone())
    };

    let (mut health_reporter, health_service) = tonic_health::server::health_reporter();
    health::set_not_serving(&mut health_reporter).await;

    let backend = load_backend(config)?;
    tracing::info!("Backend module loaded and initialized");

    server::grpc_service::service_utils::configure_backend_guard(
        config.proxy.request_timeout_secs,
        config.proxy.max_concurrent_backend_calls,
    );
    server::grpc_service::service_utils::configure_login_lock_timeout(
        config.proxy.login_lock_timeout_secs,
    );

    configure_rate_limits(config);

    server::resilience::configure(
        config.resilience.find_result_warn_threshold,
        config.resilience.coalesce_attributes,
    );
    server::rate_quota::configure(&config.rate_limit);

    if let Some(ref sock) = config.resilience.metrics_socket {
        server::resilience::spawn_metrics_endpoint(
            sock.clone(),
            config.resilience.metrics_max_connections,
        )
        .await
        .map_err(|e| format!("failed to bind metrics socket {}: {e}", sock.display()))?;
        tracing::info!(path = %sock.display(), "resilience metrics endpoint bound");
    }

    // Hook-gated control plane (C3M.6 row 18): the fail-closed check ran
    // in `main` before backend load; bind the control socket here.
    #[cfg(feature = "native-owner-test-hooks")]
    if let Some(ref sock) = config.test_hooks.control_socket {
        server::control::spawn_control_endpoint(sock.clone())
            .await
            .map_err(|e| format!("failed to bind control socket {}: {e}", sock.display()))?;
        tracing::info!(path = %sock.display(), "test-hooks control endpoint bound");
    }

    let (svc, context_manager) =
        build_service(config, &backend, registry_source.clone(), audit_sink.clone()).await?;

    // Emit startup attestation (ADR-0012 G1 §3): captures module hash,
    // library version, and token serial/model/firmware at load time.
    // Best-effort: a dropped record is logged but does NOT abort startup.
    server::attestation::emit_startup_attestation(&audit_sink, &backend, config).await;

    warn_about_open_listeners(config);

    // Wire backend-health gating: spawn_backend reports each outcome
    // through a BOUNDED channel (L11 — never grows without bound under a failure
    // storm); this task counts consecutive transport-level failures and flips
    // tonic-health to NOT_SERVING once
    // `proxy.backend_health_consecutive_failures` is exceeded. The producer uses
    // try_send, dropping on a full buffer (safe: Success is coalesced to rare
    // transitions, and a full buffer already holds far more failures than the
    // flip threshold).
    let (health_tx, health_rx) = tokio::sync::mpsc::channel(256);
    server::grpc_service::service_utils::configure_backend_health_events(health_tx);
    spawn_backend_health_gate(
        health_rx,
        health_reporter.clone(),
        config.proxy.backend_health_consecutive_failures,
    );

    let listener_tls = match config.listener.remote.as_ref() {
        Some(tcp_cfg) => load_listener_tls(tcp_cfg, config)?,
        None => None,
    };

    // Install SIGHUP handler so operators can reload the mechanism
    // registry and the TLS certificates without restarting the daemon.
    // Reload failure retains what is in service and logs an error rather
    // than crashing.
    #[cfg(unix)]
    spawn_sighup_handler(registry_source.clone(), listener_tls.clone());
    // No SIGHUP on non-Unix hosts: the registry and the certificates stay as
    // loaded at startup; changing them requires a daemon restart there.
    #[cfg(not(unix))]
    let _ = &registry_source;
    let (shutdown_tx, shutdown_rx) = shutdown_on_signal();

    let routes = tonic::service::Routes::new(health_service).add_service(svc.clone());
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut serve_futures = bind_listeners(
        config,
        listener_tls,
        routes.clone(),
        context_manager.connection_registry(),
        &shutdown_rx,
        &server::active_calls::ActiveCalls::default(),
    )
    .await?;
    #[cfg(unix)]
    if let Some(link) = link {
        let router = server_builder(config)
            .initial_stream_window_size(server::separate::STREAM_WINDOW)
            .initial_connection_window_size(server::separate::CONNECTION_WINDOW)
            // Many calls that a client gives up at once are no attack here, and
            // the end of this connection would end the worker.
            .http2_max_pending_accept_reset_streams(Some(usize::MAX))
            .layer(server::trace_id::TraceIdLayer)
            .layer(server::separate::WorkerLayer(context_manager.clone()))
            .add_routes(routes.clone());
        let connections = link.serve(audit_sink.as_ref(), shutdown_tx.clone())?;
        let shutdown = server::shutdown::listener_shutdown(shutdown_rx.clone());
        serve_futures.push(Box::pin(router.serve_with_incoming_shutdown(connections, shutdown)));
        tokio::spawn(end_with_client(context_manager.clone(), shutdown_tx.clone()));
    }
    #[cfg(not(unix))]
    if let Some(never) = link {
        match never {}
    }
    drop(routes);

    health::set_serving(&mut health_reporter).await;
    // T10: the eviction task is joined by the coordinator (handle
    // retained); a stuck-call trip requests shutdown on the shared
    // channel instead of exiting directly.
    let eviction = server::shutdown::spawn_eviction_task(
        context_manager,
        backend.clone(),
        std::time::Duration::from_secs(config.proxy.eviction_interval_secs),
        config.proxy.max_contexts,
        config.proxy.max_concurrent_backend_calls,
        config.proxy.max_stuck_backend_calls,
        shutdown_tx.clone(),
    );

    tracing::info!(
        lease_seconds = config.proxy.lease_seconds,
        max_message_bytes = config.proxy.max_message_bytes,
        request_timeout_secs = config.proxy.request_timeout_secs,
        max_concurrent_backend_calls = config.proxy.max_concurrent_backend_calls,
        max_blocking_threads = config.proxy.max_blocking_threads,
        eviction_interval_secs = config.proxy.eviction_interval_secs,
        max_contexts = config.proxy.max_contexts,
        http2_keepalive_interval_secs = config.proxy.http2_keepalive_interval_secs,
        http2_keepalive_timeout_secs = config.proxy.http2_keepalive_timeout_secs,
        grpc_concurrency_limit_per_connection = config.proxy.grpc_concurrency_limit_per_connection,
        grpc_max_concurrent_streams = config.proxy.grpc_max_concurrent_streams,
        grpc_load_shed = config.proxy.grpc_load_shed,
        "Starting gRPC server"
    );
    // NOTE: No tonic server-level .timeout() — request timeouts are handled
    // inside spawn_backend() via tokio::time::timeout. A tonic-level timeout
    // would cancel the handler Future before spawn_backend can decrement
    // IN_FLIGHT, causing circuit breaker leaks under heavy load.
    // T10: the whole post-signal shutdown (drain → eviction stop →
    // audit completion → native retirement) runs under the single
    // overall deadline `proxy.shutdown_grace_secs`, owned by the
    // coordinator. The managed audit sink splits here: the emitter
    // clone went to the service above; the shutdown owner joins below.
    // Main's own emitter clone is dropped first so the coordinator's
    // sink is the last sender once the service is dropped in phase 3.
    drop(audit_sink);
    let audit_phase = managed_audit.map(|m| (m.sink, m.shutdown));
    #[cfg(unix)]
    let unix_socket_path = config.listener.local.as_ref().map(|u| u.path.clone());
    #[cfg(not(unix))]
    let unix_socket_path: Option<std::path::PathBuf> = None;
    let outcome = server::shutdown::coordinate_shutdown(
        serve_futures,
        server::shutdown::listener_shutdown(shutdown_rx),
        svc,
        eviction,
        audit_phase,
        backend,
        unix_socket_path,
        std::time::Duration::from_secs(config.proxy.shutdown_grace_secs),
    )
    .await;
    if outcome.is_ok() {
        tracing::info!("{}", if is_worker { "Worker stopped" } else { "Daemon stopped" });
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keepalive_config() -> config::DaemonConfig {
        parse_config(
            r#"
[backend]
module = "/dev/null"

[proxy]
http2_keepalive_interval_secs = 1
http2_keepalive_timeout_secs = 1
"#,
        )
    }

    /// A shim only runs its event loop during a call, so between calls its
    /// kernel is the only thing that answers the daemon. The daemon must not
    /// mistake that silence for a dead peer: doing so drops the application's
    /// sessions and login after about 20 idle seconds on the defaults.
    #[tokio::test]
    async fn idle_client_that_never_answers_keeps_its_connection() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let config = keepalive_config();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_reporter, health) = tonic_health::server::health_reporter();
        let server = tokio::spawn(
            server_builder(&config)
                .add_service(health)
                .serve_with_incoming(tcp_incoming(listener, &config)),
        );

        // A complete HTTP/2 client handshake (preface, empty SETTINGS, SETTINGS
        // ACK), then silence: later frames from the server go unanswered.
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0\0\0\0\x04\x01\0\0\0\0",
            )
            .await
            .unwrap();

        // Keepalive interval + timeout is 2 s here; idle well past it.
        let closed = tokio::time::timeout(std::time::Duration::from_secs(4), async {
            let mut buffer = [0u8; 256];
            while !matches!(client.read(&mut buffer).await, Ok(0) | Err(_)) {}
        })
        .await;
        server.abort();
        assert!(closed.is_err(), "the daemon closed an idle but healthy connection");
    }

    /// The shim answers a goodbye only during a call. Such a client must not
    /// delay the end of the daemon, and a running call must still finish.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_idle_client_does_not_delay_the_end_but_a_call_does() {
        use std::time::{Duration, Instant};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut config = keepalive_config();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.sock");
        config.listener.remote = None;
        config.listener.local =
            Some(toml::from_str(&format!("path = {path:?}\nauth = \"peer_cred\"")).unwrap());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(None);
        let calls = server::active_calls::ActiveCalls::default();
        let (_reporter, health) = tonic_health::server::health_reporter();
        let serving = bind_listeners(
            &config,
            None,
            tonic::service::Routes::new(health),
            server::connection_state::ConnectionRegistry::new(),
            &shutdown_rx,
            &calls,
        )
        .await
        .unwrap();
        let server = tokio::spawn(futures::future::try_join_all(serving));
        let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
        client
            .write_all(
                b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0\0\0\0\x04\x01\0\0\0\0",
            )
            .await
            .unwrap();
        client.read_exact(&mut [0; 9]).await.unwrap();

        let running = calls.begin();
        shutdown_tx.send_replace(Some(server::shutdown::ShutdownReason::Signal));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(!server.is_finished(), "a call is still running");
        drop(running);
        let start = Instant::now();
        tokio::time::timeout(Duration::from_secs(20), server).await.unwrap().unwrap().unwrap();
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
    }

    /// Dead peers are still detected, by the kernel: the accepted socket
    /// carries the configured TCP keepalive.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn accepted_tcp_connections_use_kernel_keepalive() {
        use nix::sys::socket::{getsockopt, sockopt};
        use tokio_stream::StreamExt as _;
        let mut config = keepalive_config();
        config.proxy.http2_keepalive_interval_secs = 15;
        config.proxy.http2_keepalive_timeout_secs = 5;
        config.proxy.tcp_keepalive_retries = 7;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let accepted = tcp_incoming(listener, &config).next().await.unwrap().unwrap();
        assert!(getsockopt(&accepted, sockopt::KeepAlive).unwrap());
        assert_eq!(getsockopt(&accepted, sockopt::TcpKeepIdle).unwrap(), 15);
        assert_eq!(getsockopt(&accepted, sockopt::TcpKeepInterval).unwrap(), 5);
        assert_eq!(getsockopt(&accepted, sockopt::TcpKeepCount).unwrap(), 7);

        config.proxy.http2_keepalive_interval_secs = 0;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let accepted = tcp_incoming(listener, &config).next().await.unwrap().unwrap();
        assert!(!getsockopt(&accepted, sockopt::KeepAlive).unwrap(), "0 disables the probes");
    }

    /// Without `TCP_NODELAY` a small response can wait about 40 ms for the client's
    /// delayed acknowledgment of the one before it.
    #[tokio::test]
    async fn accepted_tcp_connections_send_small_responses_at_once() {
        use tokio_stream::StreamExt as _;
        for keepalive in [0, 15] {
            let mut config = keepalive_config();
            config.proxy.http2_keepalive_interval_secs = keepalive;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let _client = tokio::net::TcpStream::connect(address).await.unwrap();
            let accepted = tcp_incoming(listener, &config).next().await.unwrap().unwrap();
            assert!(accepted.nodelay().unwrap(), "keepalive {keepalive}");
        }
    }

    fn parse_config(toml: &str) -> config::DaemonConfig {
        toml::from_str(toml).expect("test config should parse")
    }

    #[test]
    fn runtime_accepts_mtls_listener_when_transport_is_wired() {
        let cfg = parse_config(
            r#"
[backend]
module = "/dev/null"

[listener.remote]
bind = "127.0.0.1:50051"
auth = "mtls"
ca_cert = "/dev/null"
server_cert = "/dev/null"
server_key = "/dev/null"

[auth]
allow_all_authenticated = true
"#,
        );

        validate_runtime_listener_support(&cfg).expect("mTLS runtime support is wired");
    }

    #[test]
    fn runtime_accepts_explicit_insecure_tcp_listener() {
        let cfg = parse_config(
            r#"
[backend]
module = "/dev/null"

[listener.remote]
bind = "127.0.0.1:50051"
auth = "none"
allow_insecure_tcp = true
"#,
        );

        validate_runtime_listener_support(&cfg).expect("explicit insecure TCP dev mode");
    }

    #[test]
    fn runtime_accepts_unix_listener_with_existing_dir() {
        // The Unix transport is now wired (peer-cred auth); a socket in an
        // existing directory must pass runtime validation.
        let cfg = parse_config(
            r#"
[backend]
module = "/dev/null"

[listener.local]
path = "/tmp/pkcs11-proxy-ng-test.sock"
auth = "peer_cred"
"#,
        );

        validate_runtime_listener_support(&cfg)
            .expect("unix listener with an existing parent dir is supported");
    }

    #[test]
    fn runtime_rejects_unix_listener_with_missing_dir() {
        // A missing socket directory should fail fast with a clear message
        // rather than deep inside bind().
        let cfg = parse_config(
            r#"
[backend]
module = "/dev/null"

[listener.local]
path = "/nonexistent-dir-pkcs11-proxy-ng/sock"
auth = "peer_cred"
"#,
        );

        let err = validate_runtime_listener_support(&cfg).unwrap_err().to_string();
        assert!(err.contains("unix socket directory does not exist"), "clear dir error: {err}");
    }

    // --- per-object version guard tests ---

    fn per_object_policy() -> server::auth::policy::TokenPolicy {
        use pkcs11_proxy_ng::config::{
            AuthConfig, ExtractPolicyConfig, GrantSpec, PolicyEntry, RichGrantConfig,
            TokenAccessSpec,
        };
        server::auth::policy::TokenPolicy::from_config(&AuthConfig {
            allow_all_authenticated: false,
            anonymous_principal: None,
            policy: vec![PolicyEntry {
                identity: "uid=1000".into(),
                tokens: TokenAccessSpec::Specific(vec![GrantSpec::Rich(RichGrantConfig {
                    token: "label:TestToken".into(),
                    classes: None,
                    mechanisms: None,
                    extract: ExtractPolicyConfig::Allow,
                    objects: Some(vec![pkcs11_proxy_ng::config::ObjectAclSpec::Bare(
                        "aabbcc".into(),
                    )]),
                })]),
            }],
        })
        .expect("policy parses")
    }

    fn no_objects_policy() -> server::auth::policy::TokenPolicy {
        server::auth::policy::TokenPolicy::from_config(
            &pkcs11_proxy_ng::config::AuthConfig::default(),
        )
        .expect("default policy parses")
    }

    #[test]
    fn startup_refuses_v240_backend_when_per_object_policy_configured() {
        // G3-PR1: a v2.40 backend does not populate CKA_UNIQUE_ID; the daemon
        // must refuse to start rather than silently fail-closing every object.
        let mock = pkcs11_proxy_ng_backend::MockBackend::new(
            vec![pkcs11_proxy_ng_types::CkSlotId(0)],
            vec![],
        )
        .with_cryptoki_version(2, 40);
        let policy = per_object_policy();
        let err = check_per_object_version_requirement(&policy, &mock).unwrap_err().to_string();
        assert!(err.contains("v2.40"), "error message must mention the backend version: {err}");
        assert!(
            err.contains("CKA_UNIQUE_ID") || err.contains("v3.0"),
            "error message must reference v3.0+ requirement: {err}"
        );
    }

    #[test]
    fn startup_allows_v30_backend_with_per_object_policy() {
        // A v3.0 backend can populate CKA_UNIQUE_ID — the check must pass.
        let mock = pkcs11_proxy_ng_backend::MockBackend::new(
            vec![pkcs11_proxy_ng_types::CkSlotId(0)],
            vec![],
        );
        // MockBackend default is (3,0).
        let policy = per_object_policy();
        check_per_object_version_requirement(&policy, &mock)
            .expect("v3.0 backend with per-object policy must start");
    }

    /// `LOG_FORMAT` selects the daemon's log line format. Only `plain`
    /// (case-insensitive, surrounding whitespace ignored) selects
    /// human-readable output; unset or any other value keeps the
    /// historical JSON default — so existing `LOG_FORMAT=json`
    /// deployments and the hardcoded-JSON past behave identically.
    #[test]
    fn log_format_parses_documented_values() {
        assert_eq!(parse_log_format(None), LogFormat::Json);
        assert_eq!(parse_log_format(Some("json")), LogFormat::Json);
        assert_eq!(parse_log_format(Some("plain")), LogFormat::Plain);
        assert_eq!(parse_log_format(Some("  PLAIN  ")), LogFormat::Plain);
        assert_eq!(parse_log_format(Some("xml")), LogFormat::Json);
        assert_eq!(parse_log_format(Some("")), LogFormat::Json);
    }

    // W1-L8-15: an invalid RUST_LOG falls back to "info" (unchanged), but
    // the fallback must be loud — the warning names the var and value.
    #[test]
    fn invalid_rust_log_warning_names_var_and_value() {
        let warning = invalid_rust_log_warning("!!!not-a-filter!!!");
        assert!(
            warning.contains("RUST_LOG") && warning.contains("!!!not-a-filter!!!"),
            "warning must name the var and the value, got: {warning}"
        );
    }

    // W1-L8-15: an unrecognized LOG_FORMAT still falls back to JSON
    // (pinned above), but the fallback must be loud. Unset/plain/json
    // stay silent.
    #[test]
    fn log_format_warning_names_invalid_value() {
        let warning = log_format_warning(Some("xml")).expect("invalid LOG_FORMAT must warn");
        assert!(
            warning.contains("LOG_FORMAT") && warning.contains("xml"),
            "warning must name the var and the value, got: {warning}"
        );
        assert!(log_format_warning(Some("")).is_some(), "empty LOG_FORMAT must warn");
    }

    #[test]
    fn log_format_warning_silent_when_valid_or_unset() {
        assert_eq!(log_format_warning(None), None);
        assert_eq!(log_format_warning(Some("json")), None);
        assert_eq!(log_format_warning(Some("plain")), None);
        assert_eq!(log_format_warning(Some("  PLAIN  ")), None);
        assert_eq!(log_format_warning(Some("JSON")), None);
    }

    #[test]
    fn startup_allows_v240_backend_without_per_object_policy() {
        // When no `objects` grants are configured, the version check is skipped
        // entirely — existing deployments without per-object policy must not be
        // broken.
        let mock = pkcs11_proxy_ng_backend::MockBackend::new(
            vec![pkcs11_proxy_ng_types::CkSlotId(0)],
            vec![],
        )
        .with_cryptoki_version(2, 40);
        let policy = no_objects_policy();
        check_per_object_version_requirement(&policy, &mock)
            .expect("v2.40 backend without per-object policy must start");
    }

    #[test]
    fn memory_lock_warning_locked_is_silent() {
        // W1-L2-07: a successful lock reports nothing.
        assert_eq!(memory_lock_warning(&MemoryLockOutcome::Locked), None);
    }

    #[test]
    fn memory_lock_warning_denied_is_loud_about_swap_residual() {
        // W1-L2-07: denial must name the cause, the swap residual, and the
        // privilege remedy — the daemon keeps running, so the operator
        // must see exactly what protection was lost.
        let warning = memory_lock_warning(&MemoryLockOutcome::Denied(
            "EPERM: Operation not permitted".into(),
        ))
        .expect("denial must warn");
        for needle in ["mlock", "swap", "CAP_IPC_LOCK", "privileg"] {
            assert!(warning.contains(needle), "denial warning must mention {needle:?}: {warning}");
        }
    }

    #[test]
    fn memory_lock_warning_unsupported_names_residual() {
        // W1-L2-07: platforms without mlockall get the same loud residual.
        let warning =
            memory_lock_warning(&MemoryLockOutcome::Unsupported).expect("unsupported must warn");
        for needle in ["mlock", "swap"] {
            assert!(
                warning.contains(needle),
                "unsupported warning must mention {needle:?}: {warning}"
            );
        }
    }

    #[test]
    fn lock_process_memory_reports_a_well_formed_outcome() {
        // W1-L2-07: the syscall wrapper never panics; on Unix it reports
        // Locked when privileged or Denied when not (the common
        // unprivileged-container case — this exercises the real denied
        // path end to end wherever the test runs unprivileged).
        let outcome = lock_process_memory();
        let _ = memory_lock_warning(&outcome);
        #[cfg(unix)]
        assert!(
            matches!(outcome, MemoryLockOutcome::Locked | MemoryLockOutcome::Denied(_)),
            "unexpected outcome: {outcome:?}"
        );
        #[cfg(not(unix))]
        assert_eq!(outcome, MemoryLockOutcome::Unsupported);
    }

    /// W1-L6-12: the SIGHUP reload path must run the sync file read +
    /// TOML parse on the blocking pool, never the async worker. Pinned
    /// structurally: the reload helper routes through
    /// `tokio::task::spawn_blocking`, and the SIGHUP handler calls the
    /// helper instead of sync `reload()` directly.
    #[cfg(unix)]
    #[test]
    fn sighup_reload_runs_off_the_async_worker() {
        // Deferred T30 M2: intentionally refactor-brittle/fail-closed — update this pin if the pinned structure moves deliberately.
        let src = include_str!("main.rs");
        let helper = src
            .split("fn reload_registry_on_blocking_pool")
            .nth(1)
            .expect("blocking-pool reload helper must exist");
        let helper_body = helper.split("\n}\n").next().unwrap_or(helper);
        assert!(
            helper_body.contains("spawn_blocking"),
            "reload helper must run on the blocking pool via spawn_blocking"
        );
        let handler = src.split("fn reload_mechanisms").nth(1).expect("SIGHUP handler must exist");
        let handler_body = handler.split("\n}\n").next().unwrap_or(handler);
        assert!(
            handler_body.contains("reload_registry_on_blocking_pool"),
            "SIGHUP handler must route through the blocking-pool helper"
        );
        assert!(
            !handler_body.contains(".reload()"),
            "SIGHUP handler must not call sync reload() on the async worker"
        );
    }

    /// W1-L6-12: the blocking-pool reload helper must pick up new file
    /// content (new revision + new shape) like a direct reload.
    #[cfg(unix)]
    #[tokio::test]
    async fn sighup_reload_helper_picks_up_new_content() {
        use std::io::Write;
        let mut f = tempfile::NamedTempFile::new().unwrap();
        writeln!(f, "[[params]]\nshape = \"gcm\"\nmechanisms = [0x80000001]\n").unwrap();
        let src = MechanismRegistrySource::load(Some(f.path())).unwrap();
        let first_rev = src.current().unwrap().revision.clone();

        std::fs::write(f.path(), "[[params]]\nshape = \"iv\"\nmechanisms = [0x80000002]\n")
            .unwrap();
        let reloaded = super::reload_registry_on_blocking_pool(&src).await.unwrap();
        assert_ne!(reloaded.revision, first_rev, "helper must pick up new content");
        assert!(
            reloaded.params.iter().any(|e| e.shape == "iv" && e.mechanisms.contains(&0x80000002)),
            "helper must serve the re-parsed payload"
        );
    }

    /// W1-L6-12: a malformed registry must fail the helper loudly while
    /// the served payload is retained (never swapped to a half-read).
    #[cfg(unix)]
    #[tokio::test]
    async fn sighup_reload_helper_retains_on_malformed() {
        use std::io::Write;
        let mut f = tempfile::NamedTempFile::new().unwrap();
        writeln!(f, "[[params]]\nshape = \"gcm\"\nmechanisms = [0x80000001]\n").unwrap();
        let src = MechanismRegistrySource::load(Some(f.path())).unwrap();
        let before = src.current().unwrap().revision.clone();

        std::fs::write(f.path(), "[[[not-valid-toml").unwrap();
        let err = super::reload_registry_on_blocking_pool(&src).await.unwrap_err();
        assert!(!err.is_empty(), "malformed registry must fail loudly");
        assert_eq!(
            src.current().unwrap().revision,
            before,
            "served payload must be retained on reload failure"
        );
    }

    /// R10 (S2 §11): under the custom cfg the bin-local override predicate
    /// reads the exact-value env (missing/invalid fails closed). The bin
    /// test binary is its own process and no other bin test touches this
    /// var, so no guard is needed.
    #[test]
    #[cfg(pkcs11_proxy_test_mechanism_params_v1)]
    fn override_predicate_reads_exact_env_under_cfg() {
        unsafe {
            std::env::remove_var("PKCS11_PROXY_TEST_MECHANISM_PARAMS_V1");
        }
        assert!(!super::test_mechanism_params_v1_override_enabled());
        unsafe {
            std::env::set_var("PKCS11_PROXY_TEST_MECHANISM_PARAMS_V1", "yes-please");
        }
        assert!(!super::test_mechanism_params_v1_override_enabled());
        unsafe {
            std::env::set_var("PKCS11_PROXY_TEST_MECHANISM_PARAMS_V1", "enable-v1-test-only");
        }
        assert!(super::test_mechanism_params_v1_override_enabled());
        unsafe {
            std::env::remove_var("PKCS11_PROXY_TEST_MECHANISM_PARAMS_V1");
        }
    }

    /// R10 step 7 (S2 §11): without the cfg the bin-local predicate is a
    /// `false` stub even with the exact-value env set. This test FAILS if
    /// the env ever takes effect in a normal daemon build.
    #[test]
    #[cfg(not(pkcs11_proxy_test_mechanism_params_v1))]
    fn override_env_inert_without_cfg() {
        unsafe {
            std::env::set_var("PKCS11_PROXY_TEST_MECHANISM_PARAMS_V1", "enable-v1-test-only");
        }
        assert!(
            !super::test_mechanism_params_v1_override_enabled(),
            "env must be inert without the test cfg"
        );
        unsafe {
            std::env::remove_var("PKCS11_PROXY_TEST_MECHANISM_PARAMS_V1");
        }
    }
}
