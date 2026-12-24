#![no_main]

//! Fuzz the daemon configuration edge (`DaemonConfig::load`).
//!
//! The input is the content of the TOML file. It is loaded from a real file
//! through the daemon's own entry point, so parsing, environment overrides,
//! the permission check, and validation all run.
//!
//! Properties under test:
//! - loading never panics, whatever the bytes;
//! - an accepted configuration keeps the security rules that `validate`
//!   promises, checked here independently of its code;
//! - `Debug` output, which reaches logs, never shows `initialize_args`.

use libfuzzer_sys::fuzz_target;
use pkcs11_proxy_ng::config::{DaemonConfig, TcpAuthMode, UnixAuthMode};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::LazyLock;

/// One file per process: libFuzzer may run several jobs side by side.
static CONFIG_PATH: LazyLock<PathBuf> = LazyLock::new(|| {
    // Overrides from the caller's environment would hide file content.
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("PKCS11_PROXY_") {
            // SAFETY: runs once, on the only thread, before the first load.
            unsafe { std::env::remove_var(key) };
        }
    }
    let path = std::env::temp_dir().join(format!("fuzz-daemon-config-{}.toml", std::process::id()));
    std::fs::write(&path, b"").expect("create config file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("restrict config file");
    path
});

fuzz_target!(|data: &[u8]| {
    std::fs::write(&*CONFIG_PATH, data).expect("write config file");
    let Ok(config) = DaemonConfig::load(&CONFIG_PATH) else { return };

    let (local, remote) = (&config.listener.local, &config.listener.remote);
    assert!(local.is_some() || remote.is_some(), "accepted a daemon without listeners");
    let mut unauthenticated = false;
    if let Some(unix) = local
        && matches!(unix.auth, UnixAuthMode::None)
    {
        assert!(unix.allow_insecure_unix, "accepted an open Unix listener without opt-in");
        unauthenticated = true;
    }
    if let Some(tcp) = remote {
        tcp.bind.parse::<std::net::SocketAddr>().expect("accepted an unusable bind address");
        match tcp.auth {
            TcpAuthMode::None => {
                assert!(tcp.allow_insecure_tcp, "accepted an open TCP listener without opt-in");
                unauthenticated = true;
            }
            TcpAuthMode::Mtls => assert!(
                tcp.ca_cert.is_some() && tcp.server_cert.is_some() && tcp.server_key.is_some(),
                "accepted mTLS without its files"
            ),
        }
    }
    if unauthenticated {
        assert!(config.auth.policy.is_empty(), "accepted a policy no peer is held to");
        assert!(!config.auth.allow_all_authenticated, "accepted a grant to every peer");
    }
    let proxy = &config.proxy;
    assert!(proxy.lease_seconds > 0 && proxy.request_timeout_secs > 0);
    assert!((1..=64 * 1024 * 1024).contains(&proxy.max_message_bytes));
    assert!(
        (1..=proxy.max_blocking_threads).contains(&proxy.max_concurrent_backend_calls),
        "accepted more backend calls than threads"
    );

    if config.backend.initialize_args.is_some() {
        let debug = format!("{:?}", config.backend);
        assert!(debug.ends_with("initialize_args: Some(<redacted>) }"), "Debug leaks: {debug}");
    }
});
