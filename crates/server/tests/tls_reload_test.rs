//! Renewing the TLS certificates of a running daemon.
//!
//! The in-process tests use the mock backend. `sighup_*` runs the real daemon
//! binary with SoftHSM2 and sends it real signals.

mod support;

use std::sync::Arc;

use pkcs11_proxy_ng::config::TokenAccessSpec;
use pkcs11_proxy_ng_backend::mock::MockBackend;
use pkcs11_proxy_ng_client::Pkcs11Client;
use pkcs11_proxy_ng_client::tls::ClientTlsFiles;
use pkcs11_proxy_ng_types::{
    CkMechanismType, CkSessionFlags, CkSessionState, CkSlotId, CkUserType,
};
use rcgen::{ExtendedKeyUsagePurpose, Issuer, KeyPair};
use support::mtls_fixture::{self, LeafCert, MtlsFixture, new_ca, new_leaf, write_file};
use tempfile::TempDir;
use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};

fn server_leaf(issuer: &Issuer<'static, KeyPair>) -> LeafCert {
    new_leaf(issuer, "localhost", vec!["localhost".into()], ExtendedKeyUsagePurpose::ServerAuth)
}

fn client_files(
    dir: &TempDir,
    name: &str,
    ca_cert: &std::path::Path,
    issuer: &Issuer<'static, KeyPair>,
) -> ClientTlsFiles {
    let leaf = new_leaf(issuer, name, Vec::new(), ExtendedKeyUsagePurpose::ClientAuth);
    ClientTlsFiles {
        ca_cert: ca_cert.to_path_buf(),
        client_cert: write_file(dir, &format!("{name}.pem"), &leaf.cert_pem),
        client_key: write_file(dir, &format!("{name}-key.pem"), &leaf.key_pem),
        domain_name: Some("localhost".into()),
    }
}

fn rustls_client(files: &ClientTlsFiles) -> Arc<ClientConfig> {
    rustls_client_with(files, tokio_rustls::rustls::DEFAULT_VERSIONS)
}

fn rustls_client_with(
    files: &ClientTlsFiles,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    rustls_client_of(aws_lc_rs::default_provider(), files, versions)
}

fn rustls_client_of(
    provider: CryptoProvider,
    files: &ClientTlsFiles,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(&files.ca_cert).unwrap()).unwrap();
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![CertificateDer::from_pem_file(&files.client_cert).unwrap()],
            PrivateKeyDer::from_pem_file(&files.client_key).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

async fn handshake(
    addr: &str,
    config: Arc<ClientConfig>,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    tokio_rustls::TlsConnector::from(config)
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
}

/// The certificate a new connection to `addr` is shown.
async fn served_cert(addr: &str, files: &ClientTlsFiles) -> Vec<u8> {
    let stream = handshake(addr, rustls_client(files)).await.expect("TLS handshake");
    let session = stream.get_ref().1;
    assert_eq!(session.alpn_protocol(), Some(&b"h2"[..]), "h2 must be negotiated");
    session.peer_certificates().unwrap()[0].to_vec()
}

/// Whether a new connection with these credentials can make a PKCS#11 call.
async fn can_connect(endpoint: &str, files: &ClientTlsFiles) -> bool {
    match Pkcs11Client::connect_with_tls_files(endpoint, files.clone()).await {
        Ok(mut client) => client.initialize().await.is_ok(),
        Err(_) => false,
    }
}

async fn mock_daemon() -> MtlsFixture {
    mtls_fixture::start_mtls_daemon(
        Arc::new(MockBackend::new(vec![CkSlotId(0)], vec![CkMechanismType::RSA_PKCS])),
        [TokenAccessSpec::All("all".into()), TokenAccessSpec::Specific(vec![])],
    )
    .await
}

fn address(fixture: &MtlsFixture) -> &str {
    fixture.endpoint.strip_prefix("https://").unwrap()
}

#[tokio::test]
async fn new_connections_use_the_new_certificate_and_open_ones_keep_working() {
    let fixture = mock_daemon().await;
    let before = served_cert(address(&fixture), &fixture.client_a).await;
    let mut open =
        Pkcs11Client::connect_with_tls_files(&fixture.endpoint, fixture.client_a.clone())
            .await
            .unwrap();
    open.initialize().await.unwrap();
    let slot = open.get_slot_list(true).await.unwrap()[0];
    let session = open.open_session(slot, CkSessionFlags::SERIAL_SESSION).await.unwrap();
    open.login(session, CkUserType::User, Some(b"1234")).await.unwrap();

    let renewed = server_leaf(&fixture.ca_issuer);
    std::fs::write(&fixture.server_cert, &renewed.cert_pem).unwrap();
    std::fs::write(&fixture.server_key, &renewed.key_pem).unwrap();
    assert_eq!(served_cert(address(&fixture), &fixture.client_a).await, before);
    fixture.tls.reload().unwrap();

    assert_eq!(served_cert(address(&fixture), &fixture.client_a).await, renewed.der);
    let info = open.get_session_info(session).await.unwrap();
    assert_eq!(info.state, CkSessionState::RoUser, "the login must survive");
}

#[tokio::test]
async fn unusable_files_keep_the_complete_old_set() {
    let fixture = mock_daemon().await;
    let before = served_cert(address(&fixture), &fixture.client_a).await;
    let good = server_leaf(&fixture.ca_issuer);
    let other = server_leaf(&fixture.ca_issuer);
    let (new_ca_cert, new_issuer) = new_ca();
    let new_ca_pem = new_ca_cert.pem();
    let dir = tempfile::tempdir().unwrap();
    let new_client = client_files(&dir, "new-client", &fixture.ca_cert, &new_issuer);
    // `ca_cert` is replaced below; clients keep trusting the original one.
    let server_ca =
        write_file(&dir, "server-ca.pem", &std::fs::read_to_string(&fixture.ca_cert).unwrap());
    let old_client = ClientTlsFiles { ca_cert: server_ca.clone(), ..fixture.client_a.clone() };
    let new_client = ClientTlsFiles { ca_cert: server_ca, ..new_client };

    let expired = {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(2);
        params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        let key = KeyPair::from_pem(&good.key_pem).unwrap();
        params.signed_by(&key, &fixture.ca_issuer).unwrap().pem()
    };
    let truncated_key = &good.key_pem[..good.key_pem.len() / 2];
    // Every case but one brings a usable new client CA, which must not be
    // applied without the rest.
    let cases: [(&str, &str, &str, &str, &str); 7] = [
        ("key of another certificate", &new_ca_pem, &good.cert_pem, &other.key_pem, "KeyMismatch"),
        ("not a certificate", &new_ca_pem, "junk", &good.key_pem, "server_cert"),
        ("expired certificate", &new_ca_pem, &expired, &good.key_pem, "expired"),
        ("truncated key", &new_ca_pem, &good.cert_pem, truncated_key, "server_key"),
        ("certificate instead of key", &new_ca_pem, &good.cert_pem, &good.cert_pem, "server_key"),
        ("empty key", &new_ca_pem, &good.cert_pem, "", "server_key"),
        ("not a CA", "junk", &good.cert_pem, &good.key_pem, "ca_cert"),
    ];
    let check_old_set = async |case: &str| {
        assert_eq!(served_cert(address(&fixture), &old_client).await, before, "{case}");
        assert!(can_connect(&fixture.endpoint, &old_client).await, "{case}");
        assert!(!can_connect(&fixture.endpoint, &new_client).await, "{case}");
    };
    let write = |ca: &str, cert: &str, key: &str| {
        std::fs::write(&fixture.ca_cert, ca).unwrap();
        std::fs::write(&fixture.server_cert, cert).unwrap();
        std::fs::write(&fixture.server_key, key).unwrap();
    };
    for (case, ca, cert, key, expected) in cases {
        write(ca, cert, key);
        let error = fixture.tls.reload().expect_err(case);
        assert!(error.contains(expected), "{case}: {error}");
        for line in key.lines().filter(|line| !line.is_empty()) {
            assert!(!error.contains(line), "{case}: the error quotes the key file");
        }
        check_old_set(case).await;
    }

    write(&new_ca_pem, &good.cert_pem, &good.key_pem);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::PathBuf;
        let chmod = |path: &PathBuf, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        for (path, mode, expected) in [
            (&fixture.server_key, 0o640, "too-permissive"),
            (&fixture.server_cert, 0o666, "world-writable"),
            (&fixture.ca_cert, 0o666, "world-writable"),
        ] {
            chmod(path, mode);
            let error = fixture.tls.reload().expect_err(expected);
            assert!(error.contains(expected), "{error}");
            check_old_set(expected).await;
            chmod(path, 0o600);
        }
    }
    let moved = dir.path().join("moved.pem");
    std::fs::rename(&fixture.server_key, &moved).unwrap();
    assert!(fixture.tls.reload().unwrap_err().contains("server_key"));
    check_old_set("missing key").await;

    // The same files are accepted once they are complete.
    std::fs::rename(&moved, &fixture.server_key).unwrap();
    fixture.tls.reload().unwrap();
    assert_eq!(served_cert(address(&fixture), &new_client).await, good.der);
}

/// Exchange enough data for the client to store a session it can resume.
/// `None` if the server refuses the client.
async fn resumable_connection(
    addr: &str,
    config: &Arc<ClientConfig>,
) -> Option<tokio_rustls::rustls::HandshakeKind> {
    use tokio::io::AsyncReadExt as _;
    let mut stream = handshake(addr, config.clone()).await.ok()?;
    // The server's first HTTP/2 frame follows its session tickets.
    match stream.read(&mut [0u8; 64]).await {
        Ok(n) if n > 0 => stream.get_ref().1.handshake_kind(),
        _ => None,
    }
}

#[tokio::test]
async fn a_new_client_ca_applies_to_new_connections_and_resumed_sessions() {
    use tokio_rustls::rustls::HandshakeKind;
    let fixture = mock_daemon().await;
    let dir = tempfile::tempdir().unwrap();
    let server_ca =
        write_file(&dir, "server-ca.pem", &std::fs::read_to_string(&fixture.ca_cert).unwrap());
    let (new_ca_cert, new_issuer) = new_ca();
    let new_client = client_files(&dir, "new-client", &server_ca, &new_issuer);
    let old_client = ClientTlsFiles { ca_cert: server_ca, ..fixture.client_a.clone() };
    let resuming = rustls_client(&old_client);
    let addr = address(&fixture);
    assert_eq!(resumable_connection(addr, &resuming).await, Some(HandshakeKind::Full));
    assert_eq!(resumable_connection(addr, &resuming).await, Some(HandshakeKind::Resumed));
    assert!(!can_connect(&fixture.endpoint, &new_client).await);

    std::fs::write(&fixture.ca_cert, new_ca_cert.pem()).unwrap();
    fixture.tls.reload().unwrap();

    assert!(can_connect(&fixture.endpoint, &new_client).await);
    assert!(!can_connect(&fixture.endpoint, &old_client).await);
    assert_eq!(resumable_connection(addr, &resuming).await, None);
}

/// Recorded traffic stays secret even from a later quantum computer (issue #75).
#[tokio::test]
async fn client_and_daemon_agree_on_a_post_quantum_key_exchange() {
    use tokio_rustls::rustls::{NamedGroup, ServerConfig};
    let fixture = mock_daemon().await;
    let stream = handshake(address(&fixture), rustls_client(&fixture.client_a)).await.unwrap();
    let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(group, NamedGroup::X25519MLKEM768, "the daemon");

    // The real client, seen from a server that also accepts other groups.
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_file(&fixture.server_cert).unwrap()],
            PrivateKeyDer::from_pem_file(&fixture.server_key).unwrap(),
        )
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("https://{}", listener.local_addr().unwrap());
    let files = fixture.client_a.clone();
    let client = tokio::spawn(async move {
        // Nobody answers the calls, so the connection is all that matters.
        let _ = Pkcs11Client::connect_with_tls_files(&endpoint, files).await;
    });
    let (tcp, _) = listener.accept().await.unwrap();
    let stream = tokio_rustls::TlsAcceptor::from(Arc::new(config)).accept(tcp).await.unwrap();
    let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(group, NamedGroup::X25519MLKEM768, "the client");
    client.abort();
}

/// Shims and daemons before 0.4.1 know only the older groups.
#[tokio::test]
async fn a_client_without_post_quantum_algorithms_still_connects() {
    use tokio_rustls::rustls::{NamedGroup, version::TLS13};
    let fixture = mock_daemon().await;
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups.retain(|group| group.name() == NamedGroup::X25519);
    let config = rustls_client_of(provider, &fixture.client_a, &[&TLS13]);
    let stream = handshake(address(&fixture), config).await.unwrap();
    let group = stream.get_ref().1.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(group, NamedGroup::X25519);
}

#[tokio::test]
async fn only_tls_1_3_is_accepted() {
    use tokio_rustls::rustls::version::{TLS12, TLS13};
    let fixture = mock_daemon().await;
    for (version, accepted) in [(&TLS13, true), (&TLS12, false)] {
        let config = rustls_client_with(&fixture.client_a, &[version]);
        let connected = handshake(address(&fixture), config).await.is_ok();
        assert_eq!(connected, accepted, "{:?}", version.version);
    }
}

#[tokio::test]
async fn a_stalled_handshake_does_not_hold_up_other_clients() {
    let fixture = mock_daemon().await;
    let stalled = tokio::net::TcpStream::connect(address(&fixture)).await.unwrap();
    assert!(can_connect(&fixture.endpoint, &fixture.client_a).await);
    // Still open: the daemon was waiting for it all along.
    let read = stalled.try_read(&mut [0u8; 1]).map_err(|e| e.kind());
    assert_eq!(read, Err(std::io::ErrorKind::WouldBlock));
}

#[cfg(unix)]
mod sighup {
    use super::*;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;
    use support::{ProviderFixture, SkipReason, find_token_slot, open_user_session};

    /// Upper bound for conditions that normally hold within milliseconds.
    const DEADLINE: Duration = Duration::from_secs(60);

    struct Daemon {
        child: Child,
        log: PathBuf,
    }

    impl Drop for Daemon {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Daemon {
        fn spawn(dir: &TempDir, config: &std::path::Path) -> Self {
            let log = dir.path().join("daemon.log");
            let out = std::fs::File::create(&log).unwrap();
            let child = Command::new(env!("CARGO_BIN_EXE_pkcs11-proxy-ng"))
                .arg(config)
                .env("RUST_LOG", "info")
                .env("LOG_FORMAT", "json")
                .stdin(Stdio::null())
                .stdout(out.try_clone().unwrap())
                .stderr(out)
                .spawn()
                .unwrap();
            Self { child, log }
        }

        fn log(&self) -> String {
            std::fs::read_to_string(&self.log).unwrap()
        }

        fn signal(&self, signal: i32) {
            // SAFETY: plain kill(2) on a child this test owns and has not reaped.
            assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
        }

        /// Wait until `message` was logged `count` times.
        async fn wait_for_log(&mut self, message: &str, count: usize) {
            let start = std::time::Instant::now();
            while self.log().matches(message).count() < count {
                if let Some(status) = self.child.try_wait().unwrap() {
                    panic!("daemon exited ({status}):\n{}", self.log());
                }
                assert!(
                    start.elapsed() < DEADLINE,
                    "no {count}x {message:?} in the log:\n{}",
                    self.log()
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        async fn address(&mut self) -> String {
            self.wait_for_log("listening on tcp", 1).await;
            let log = self.log();
            let line = log.lines().find(|l| l.contains("listening on tcp")).unwrap();
            let entry: serde_json::Value = serde_json::from_str(line).unwrap();
            entry["fields"]["addr"].as_str().unwrap().to_string()
        }
    }

    const REGISTRY: &str = "[[params]]\nshape = \"gcm\"\nmechanisms = [0x80000001]\n";
    const REGISTRY_OK: &str = "mechanism registry reloaded";
    const REGISTRY_FAILED: &str = "mechanism registry reload failed";
    const TLS_OK: &str = "TLS certificates reloaded";
    const TLS_FAILED: &str = "TLS certificate reload failed";

    #[tokio::test]
    async fn sighup_renews_certificates_and_keeps_logins() {
        let provider = match ProviderFixture::soft_hsm().await {
            Ok(provider) => provider,
            Err(_) if !support::softhsm2_present() => {
                record_skip!(SkipReason::ProviderMissing("softhsm2"));
                return;
            }
            Err(e) => panic!("SoftHSM2 fixture: {e}"),
        };
        let dir = tempfile::tempdir().unwrap();
        let (ca, issuer) = new_ca();
        let first = server_leaf(&issuer);
        let server_ca = write_file(&dir, "server-ca.pem", &ca.pem());
        let ca_path = write_file(&dir, "client-ca.pem", &ca.pem());
        let cert_path = write_file(&dir, "server.pem", &first.cert_pem);
        let key_path = write_file(&dir, "server-key.pem", &first.key_pem);
        let registry_path = write_file(&dir, "registry.toml", REGISTRY);
        let config = write_file(
            &dir,
            "proxy.toml",
            &format!(
                "[backend]\nmodule = {:?}\n\
                 [proxy]\nmax_contexts = 16\n\
                 [mechanisms]\nconfig_path = {registry_path:?}\n\
                 [listener.remote]\nbind = \"127.0.0.1:0\"\nauth = \"mtls\"\n\
                 ca_cert = {ca_path:?}\nserver_cert = {cert_path:?}\nserver_key = {key_path:?}\n\
                 [auth]\nallow_all_authenticated = true\n",
                provider.module_path
            ),
        );
        let mut daemon = Daemon::spawn(&dir, &config);
        let addr = daemon.address().await;
        let endpoint = format!("https://{addr}");

        let old_client = client_files(&dir, "old-client", &server_ca, &issuer);
        assert_eq!(served_cert(&addr, &old_client).await, first.der);
        let mut open = Pkcs11Client::connect_with_tls_files(&endpoint, old_client.clone())
            .await
            .expect("connect");
        open.initialize().await.unwrap();
        let slot = find_token_slot(&mut open).await.unwrap();
        let session = open_user_session(&mut open, slot, &provider.user_pin, false).await.unwrap();

        // A renewed certificate from the same CA.
        let second = server_leaf(&issuer);
        write_file(&dir, "server.pem", &second.cert_pem);
        write_file(&dir, "server-key.pem", &second.key_pem);
        daemon.signal(libc::SIGHUP);
        daemon.wait_for_log(REGISTRY_OK, 1).await;
        let start = std::time::Instant::now();
        while served_cert(&addr, &old_client).await != second.der {
            assert!(start.elapsed() < DEADLINE, "still serving the old certificate");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let info = open.get_session_info(session).await.unwrap();
        assert_eq!(info.state, CkSessionState::RoUser, "the login must survive");

        // Broken TLS files do not stop the registry reload.
        let third = server_leaf(&issuer);
        write_file(&dir, "server.pem", &third.cert_pem);
        daemon.signal(libc::SIGHUP);
        daemon.wait_for_log(TLS_FAILED, 1).await;
        daemon.wait_for_log(REGISTRY_OK, 2).await;
        assert_eq!(served_cert(&addr, &old_client).await, second.der);

        // A broken registry does not stop the TLS reload, which also applies
        // the new client CA.
        let (new_ca_cert, new_issuer) = new_ca();
        let new_client = client_files(&dir, "new-client", &server_ca, &new_issuer);
        assert!(!can_connect(&endpoint, &new_client).await);
        write_file(&dir, "server-key.pem", &third.key_pem);
        write_file(&dir, "client-ca.pem", &new_ca_cert.pem());
        write_file(&dir, "registry.toml", "[[[not toml");
        daemon.signal(libc::SIGHUP);
        daemon.wait_for_log(REGISTRY_FAILED, 1).await;
        daemon.wait_for_log(TLS_OK, 2).await;
        assert_eq!(served_cert(&addr, &new_client).await, third.der);
        assert!(can_connect(&endpoint, &new_client).await);
        assert!(!can_connect(&endpoint, &old_client).await);
        let info = open.get_session_info(session).await.unwrap();
        assert_eq!(info.state, CkSessionState::RoUser, "the login must survive");

        assert_eq!(daemon.log().matches(TLS_FAILED).count(), 1);
        assert!(!daemon.log().contains("PRIVATE KEY"));
        open.logout(session).await.unwrap();
        drop(open);
        daemon.signal(libc::SIGTERM);
        daemon.wait_for_log("Daemon stopped", 1).await;
    }
}

#[tokio::test]
async fn a_client_that_sends_nothing_is_dropped_after_the_handshake_timeout() {
    use pkcs11_proxy_ng::config::{TcpAuthMode, TcpListenerConfig};
    use pkcs11_proxy_ng::server::tls_listener::{ListenerTls, tls_incoming};
    use tokio::io::AsyncReadExt as _;
    use tokio_stream::{StreamExt as _, wrappers::TcpListenerStream};

    let dir = TempDir::new().unwrap();
    let (ca, issuer) = new_ca();
    let leaf = server_leaf(&issuer);
    let tls = ListenerTls::load(&TcpListenerConfig {
        bind: "127.0.0.1:0".into(),
        auth: TcpAuthMode::Mtls,
        ca_cert: Some(write_file(&dir, "ca.pem", &ca.pem())),
        server_cert: Some(write_file(&dir, "server.pem", &leaf.cert_pem)),
        server_key: Some(write_file(&dir, "server-key.pem", &leaf.key_pem)),
        allow_insecure_tcp: false,
    })
    .unwrap()
    .unwrap()
    .with_handshake_timeout(std::time::Duration::from_millis(300));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut incoming = Box::pin(tls_incoming(TcpListenerStream::new(listener), tls));
    tokio::spawn(async move { while incoming.next().await.is_some() {} });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let start = std::time::Instant::now();
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), client.read_u8()).await;
    read.expect("still connected").unwrap_err();
    assert!(start.elapsed() >= std::time::Duration::from_millis(250));
}
