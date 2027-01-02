//! `provider_mode = "separate"`: every client has a provider process of its own.
//!
//! The tests run the real daemon binary with SoftHSM2.
#![cfg(target_os = "linux")]

mod support;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use pkcs11_proxy_ng_audit::{AuditRecord, EventClass};
use pkcs11_proxy_ng_client::Pkcs11Client;
use pkcs11_proxy_ng_types::{
    CkAttribute, CkAttributeType, CkAttributeValue, CkObjectClass, CkRv, CkSessionHandle,
    CkSessionState, CkUserType,
};
use support::{
    ProviderFixture, SkipReason, find_objects_by_label, find_token_slot, open_public_session,
    open_user_session,
};
use tempfile::TempDir;

/// Upper bound for conditions that normally hold within milliseconds.
const DEADLINE: Duration = Duration::from_secs(60);

struct Daemon {
    child: Child,
    log: PathBuf,
    provider: ProviderFixture,
    /// A link to the module of the provider.
    module: PathBuf,
    _dir: TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The processes whose parent is `pid`.
fn children(pid: u32) -> HashSet<u32> {
    let mut found = HashSet::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(child) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else { continue };
        // "pid (name) state parent ..."; the name may contain anything.
        let mut fields = stat.rsplit(')').next().unwrap().split_whitespace();
        let state = fields.next().unwrap();
        if state != "Z" && fields.next().unwrap() == pid.to_string() {
            found.insert(child);
        }
    }
    found
}

async fn wait_until(what: &str, mut holds: impl FnMut() -> bool) {
    let start = Instant::now();
    while !holds() {
        assert!(start.elapsed() < DEADLINE, "never happened: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn kill(pid: u32, signal: i32) {
    // SAFETY: plain kill(2) on a process that belongs to this test.
    assert_eq!(unsafe { libc::kill(pid as i32, signal) }, 0);
}

impl Daemon {
    async fn start(proxy: &str) -> Option<Self> {
        Self::start_as("separate", 1, proxy).await
    }

    async fn start_as(mode: &str, tokens: usize, proxy: &str) -> Option<Self> {
        let open = "auth = \"none\"\nallow_insecure_tcp = true\n";
        Self::start_with(mode, tokens, proxy, open).await
    }

    /// `listener` is the end of the configuration, and starts with that of the
    /// TCP listener.
    async fn start_with(mode: &str, tokens: usize, proxy: &str, listener: &str) -> Option<Self> {
        let provider = if tokens == 1 {
            ProviderFixture::soft_hsm().await
        } else {
            ProviderFixture::soft_hsm_multi_slot(tokens).await
        };
        let provider = match provider {
            Ok(provider) => provider,
            Err(_) if !support::softhsm2_present() => {
                record_skip!(SkipReason::ProviderMissing("softhsm2"));
                return None;
            }
            Err(e) => panic!("SoftHSM2 fixture: {e}"),
        };
        let dir = tempfile::tempdir().unwrap();
        let module = dir.path().join("module.so");
        std::os::unix::fs::symlink(&provider.module_path, &module).unwrap();
        let config = dir.path().join("proxy.toml");
        std::fs::write(
            &config,
            format!(
                "[backend]\nmodule = {:?}\n\
                 [proxy]\nprovider_mode = {mode:?}\n{proxy}\n\
                 [listener.remote]\nbind = \"127.0.0.1:0\"\n{listener}",
                module
            ),
        )
        .unwrap();
        let log = dir.path().join("daemon.log");
        let out = std::fs::File::create(&log).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_pkcs11-proxy-ng"));
        // A file size limit, which one test sets, must be an error and no signal.
        // SAFETY: signal(2) may be called between fork and exec.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut command, || {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                Ok(())
            });
        }
        let child = command
            .arg(&config)
            .env("RUST_LOG", "info")
            .env("LOG_FORMAT", "json")
            .stdin(Stdio::null())
            .stdout(out.try_clone().unwrap())
            .stderr(out)
            .spawn()
            .unwrap();
        Some(Self { child, log, provider, module, _dir: dir })
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    async fn endpoint(&mut self) -> String {
        let start = Instant::now();
        loop {
            let log = self.log();
            if let Some(line) = log.lines().find(|l| l.contains("\"listening on tcp\"")) {
                let entry: serde_json::Value = serde_json::from_str(line).expect(line);
                let addr = entry["fields"]["addr"].as_str().expect(line);
                return format!("http://{addr}");
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("daemon exited ({status}):\n{log}");
            }
            assert!(start.elapsed() < DEADLINE, "daemon does not listen:\n{log}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Wait until the daemon has ended. Returns the time that took.
    async fn end(&mut self) -> Duration {
        let start = Instant::now();
        while self.child.try_wait().unwrap().is_none() {
            assert!(start.elapsed() < DEADLINE, "the daemon does not end:\n{}", self.log());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        start.elapsed()
    }

    fn workers(&self) -> HashSet<u32> {
        children(self.child.id())
    }

    /// A new client and the worker that serves it.
    async fn client(&self, endpoint: &str) -> (Pkcs11Client, u32) {
        let mut client = Pkcs11Client::connect(endpoint).await.expect("connect");
        client.initialize().await.expect("initialize");
        let log = self.log();
        let line = log.lines().rfind(|l| l.contains("client has its worker")).expect("worker");
        let entry: serde_json::Value = serde_json::from_str(line).unwrap();
        (client, entry["fields"]["worker"].as_u64().unwrap() as u32)
    }
}

async fn create(
    client: &mut Pkcs11Client,
    session: CkSessionHandle,
    label: &str,
    value: &[u8],
    token: bool,
) -> Result<(), CkRv> {
    let attribute = |attr_type, value| CkAttribute { attr_type, value: Some(value) };
    let template = [
        attribute(CkAttributeType::CLASS, CkAttributeValue::Ulong(CkObjectClass::DATA.0)),
        attribute(CkAttributeType::TOKEN, CkAttributeValue::Bool(token)),
        attribute(CkAttributeType::LABEL, CkAttributeValue::String(label.to_string().into())),
        attribute(CkAttributeType::VALUE, CkAttributeValue::Bytes(value.to_vec().into())),
    ];
    client.create_object(session, Some(&template)).await.map(drop)
}

fn is_running(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| !stat.contains(") Z "))
}

/// Stop a worker, as if a call in its provider did not come back.
async fn hang(pid: u32) {
    kill(pid, libc::SIGSTOP);
    wait_until("the worker is stopped", || {
        std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap().contains(") T ")
    })
    .await;
}

/// The daemon, or return from a test when SoftHSM2 is not installed.
macro_rules! daemon {
    ($proxy:expr) => {
        match Daemon::start($proxy).await {
            Some(daemon) => daemon,
            None => return,
        }
    };
}

#[tokio::test]
async fn logins_belong_to_one_client() {
    let mut daemon = daemon!("max_contexts = 8");
    let endpoint = daemon.endpoint().await;
    let pin = daemon.provider.user_pin.clone();
    let (mut a, worker_a) = daemon.client(&endpoint).await;
    let (mut b, worker_b) = daemon.client(&endpoint).await;
    assert_ne!(worker_a, worker_b);
    let slot = find_token_slot(&mut a).await.unwrap();

    let session_b = open_public_session(&mut b, slot, false).await.unwrap();
    let session_a = open_user_session(&mut a, slot, &pin, false).await.unwrap();
    assert_eq!(b.get_session_info(session_b).await.unwrap().state, CkSessionState::RoPublic);
    // In one provider this is CKR_USER_ALREADY_LOGGED_IN.
    b.login(session_b, CkUserType::User, Some(pin.as_bytes())).await.expect("a login of its own");
    a.logout(session_a).await.unwrap();
    assert_eq!(b.get_session_info(session_b).await.unwrap().state, CkSessionState::RoUser);
}

#[tokio::test]
async fn token_objects_are_shared_and_session_objects_are_not() {
    let mut daemon = daemon!("max_contexts = 8");
    let endpoint = daemon.endpoint().await;
    let pin = daemon.provider.user_pin.clone();
    let (mut a, _) = daemon.client(&endpoint).await;
    let (mut b, _) = daemon.client(&endpoint).await;
    let slot = find_token_slot(&mut a).await.unwrap();
    let session_a = open_user_session(&mut a, slot, &pin, true).await.unwrap();
    let session_b = open_user_session(&mut b, slot, &pin, true).await.unwrap();

    create(&mut a, session_a, "shared", b"1", true).await.unwrap();
    create(&mut a, session_a, "own", b"2", false).await.unwrap();
    assert_eq!(find_objects_by_label(&mut b, session_b, "shared").await.unwrap().len(), 1);
    assert_eq!(find_objects_by_label(&mut b, session_b, "own").await.unwrap().len(), 0);
    assert_eq!(find_objects_by_label(&mut a, session_a, "own").await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_crash_touches_one_client_only() {
    let mut daemon = daemon!("max_contexts = 8");
    let endpoint = daemon.endpoint().await;
    let pin = daemon.provider.user_pin.clone();
    let (mut a, worker_a) = daemon.client(&endpoint).await;
    let (mut b, _) = daemon.client(&endpoint).await;
    let slot = find_token_slot(&mut a).await.unwrap();
    let session_a = open_user_session(&mut a, slot, &pin, false).await.unwrap();
    let session_b = open_user_session(&mut b, slot, &pin, false).await.unwrap();

    // Not SIGSEGV: Rust handles the first one if no memory access caused it.
    kill(worker_a, libc::SIGKILL);
    wait_until("the crash is logged", || daemon.log().contains("worker ended unexpectedly")).await;

    assert_eq!(b.get_session_info(session_b).await.unwrap().state, CkSessionState::RoUser);
    // As after a restart of the daemon: the old context is unknown.
    let error = a.get_session_info(session_a).await.unwrap_err();
    assert_eq!(error, CkRv::CRYPTOKI_NOT_INITIALIZED);
    // The same connection can start again.
    a.initialize().await.expect("a new worker");
    // The worker was started in advance. If it read SoftHSM2's token file while the
    // logins above wrote it, it does not know the token or its PIN. The runbook says
    // what to do.
    let start = Instant::now();
    while let Err(error) = open_user_session(&mut a, slot, &pin, false).await {
        let half_read = ["CKR_TOKEN_NOT_RECOGNIZED", "CKR_USER_PIN_NOT_INITIALIZED"];
        assert!(half_read.iter().any(|rv| error.contains(rv)), "{error}");
        assert!(start.elapsed() < DEADLINE, "no worker knows the token");
        a.finalize().await.unwrap();
        a.initialize().await.expect("another worker");
    }
}

#[tokio::test]
async fn finalize_and_an_expired_lease_end_the_worker() {
    let mut daemon = daemon!("max_contexts = 8\nlease_seconds = 2\neviction_interval_secs = 1");
    let endpoint = daemon.endpoint().await;
    let (mut a, worker_a) = daemon.client(&endpoint).await;
    let (b, worker_b) = daemon.client(&endpoint).await;
    a.finalize().await.unwrap();
    wait_until("the worker of a ends", || !daemon.workers().contains(&worker_a)).await;
    drop(b);
    wait_until("the worker of b ends", || !daemon.workers().contains(&worker_b)).await;
    assert!(!daemon.log().contains("worker ended unexpectedly"), "{}", daemon.log());
}

#[tokio::test]
async fn the_number_of_clients_is_limited() {
    let mut daemon = daemon!("max_contexts = 2");
    let endpoint = daemon.endpoint().await;
    let (_a, _) = daemon.client(&endpoint).await;
    let (b, _) = daemon.client(&endpoint).await;
    let mut c = Pkcs11Client::connect(&endpoint).await.unwrap();
    assert_eq!(c.initialize().await.unwrap_err(), CkRv::HOST_MEMORY);
    // The place of a client that is gone can be used at once.
    drop(b);
    let start = Instant::now();
    while c.initialize().await.is_err() {
        assert!(start.elapsed() < DEADLINE, "the place never became free");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn the_limit_for_initialize_can_be_changed() {
    for mode in ["single", "separate"] {
        for (limit, allowed) in [(2, 2), (0, 5)] {
            let proxy = format!("max_contexts = 8\nrate_limit_initialize = {limit}");
            let Some(mut daemon) = Daemon::start_as(mode, 1, &proxy).await else { return };
            let endpoint = daemon.endpoint().await;
            let mut clients = Vec::new();
            for _ in 0..5 {
                let mut client = Pkcs11Client::connect(&endpoint).await.expect("connect");
                if client.initialize().await.is_ok() {
                    clients.push(client);
                }
            }
            assert_eq!(clients.len(), allowed, "{mode}, limit {limit}");
        }
    }
}

/// A provider reads the state of its tokens when it is loaded. In a process that
/// was started earlier, a client would miss what has changed since then.
#[tokio::test]
async fn the_provider_of_a_client_is_loaded_when_the_client_starts() {
    let mut daemon = daemon!("max_contexts = 8\neviction_interval_secs = 1");
    let endpoint = daemon.endpoint().await;
    let mut clients = Vec::new();
    for _ in 0..4 {
        // Time for the daemon to start processes in advance, if it did.
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let earlier = daemon.workers();
        let (client, worker) = daemon.client(&endpoint).await;
        assert!(!earlier.contains(&worker), "{worker} is one of {earlier:?}");
        clients.push(client);
    }
    // One process answers calls that belong to no client.
    assert_eq!(daemon.workers().len(), 4 + 1);
}

#[tokio::test]
async fn workers_end_with_the_daemon() {
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        let mut daemon = daemon!("max_contexts = 8");
        let endpoint = daemon.endpoint().await;
        let (_a, _) = daemon.client(&endpoint).await;
        let (_b, _) = daemon.client(&endpoint).await;
        let workers = daemon.workers();
        assert!(workers.len() >= 2, "{workers:?}");
        kill(daemon.child.id(), signal);
        daemon.child.wait().unwrap();
        wait_until("all workers end", || !workers.iter().any(|pid| is_running(*pid))).await;
    }
}

/// The records of the audit log, after a check of its chain.
fn audit_log(dir: &Path) -> Vec<AuditRecord> {
    let report = pkcs11_proxy_ng_audit::verify::verify_dir(dir, None).unwrap();
    assert!(report.chain_ok, "{report:?}");
    let text = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    text.lines().filter_map(|l| pkcs11_proxy_ng_audit::record::from_jsonl(l).ok()).collect()
}

#[tokio::test]
async fn all_clients_share_one_audit_log() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit");
    let mut daemon = daemon!(&format!(
        "max_contexts = 8\n[auth]\nanonymous_principal = \"guest\"\n[audit]\ndir = {log:?}"
    ));
    let endpoint = daemon.endpoint().await;
    let pin = daemon.provider.user_pin.clone();
    let (mut a, _) = daemon.client(&endpoint).await;
    let (mut b, worker_b) = daemon.client(&endpoint).await;
    let slot = find_token_slot(&mut a).await.unwrap();
    open_user_session(&mut a, slot, &pin, false).await.unwrap();
    let session_b = open_public_session(&mut b, slot, false).await.unwrap();
    let refused = b.login(session_b, CkUserType::User, Some(b"wrong")).await.unwrap_err();
    hang(worker_b).await;
    let lost = tokio::spawn(async move { b.get_session_info(session_b).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    kill(worker_b, libc::SIGKILL);
    lost.await.unwrap().unwrap_err();

    kill(daemon.child.id(), libc::SIGTERM);
    assert!(daemon.child.wait().unwrap().success(), "{}", daemon.log());
    let records = audit_log(&log);
    let logins = records.iter().filter(|r| r.method == "C_Login").collect::<Vec<_>>();
    let outcomes = logins.iter().map(|r| r.ck_rv).collect::<Vec<_>>();
    assert_eq!(outcomes, [CkRv::OK.0, refused.0], "{records:#?}");
    assert!(logins.iter().all(|r| r.identity.as_deref() == Some("guest")), "{logins:#?}");
    assert!(records.iter().filter(|r| r.method == "__attestation__").count() >= 2);
    let lost = records.iter().find(|r| r.method == "C_GetSessionInfo").expect("the lost call");
    assert_eq!((lost.class, lost.ck_rv), (EventClass::System, CkRv::DEVICE_ERROR.0));
    assert_eq!(lost.identity.as_deref(), Some("guest"));
    assert!(!daemon.log().contains("audit shutdown"), "{}", daemon.log());
}

#[tokio::test]
async fn a_call_that_cannot_be_recorded_fails() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit");
    let mut daemon = daemon!(&format!(
        "max_contexts = 8\n[auth]\nanonymous_principal = \"guest\"\n[audit]\ndir = {log:?}"
    ));
    let endpoint = daemon.endpoint().await;
    let (mut a, _) = daemon.client(&endpoint).await;
    let slot = find_token_slot(&mut a).await.unwrap();
    let session = open_public_session(&mut a, slot, false).await.unwrap();
    // Like a full disk, for the front process only.
    let none = libc::rlimit { rlim_cur: 0, rlim_max: libc::RLIM_INFINITY };
    let pid = daemon.child.id() as i32;
    // SAFETY: `none` lives long enough, and no old value is asked for.
    let set = unsafe { libc::prlimit(pid, libc::RLIMIT_FSIZE, &none, std::ptr::null_mut()) };
    assert_eq!(set, 0);
    // The failure of the first write is known only to later calls.
    let _ = a.close_session(session).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let error = open_public_session(&mut a, slot, false).await.unwrap_err();
    assert!(format!("{error:?}").contains(&CkRv::FUNCTION_FAILED.to_string()), "{error:?}");
}

#[tokio::test]
async fn failed_logins_count_for_all_clients() {
    let mut daemon = daemon!(
        "max_contexts = 8\n[rate_limit]\nper_slot_failed_login_budget = 2\n\
         per_slot_failed_login_cooldown_secs = 3600"
    );
    let endpoint = daemon.endpoint().await;
    let pin = daemon.provider.user_pin.clone();
    let mut clients = Vec::new();
    for _ in 0..3 {
        let (mut client, _) = daemon.client(&endpoint).await;
        let slot = find_token_slot(&mut client).await.unwrap();
        let session = open_public_session(&mut client, slot, false).await.unwrap();
        clients.push((client, session));
    }
    for (client, session) in &mut clients[..2] {
        let error = client.login(*session, CkUserType::User, Some(b"wrong-pin")).await.unwrap_err();
        assert_eq!(error, CkRv::PIN_INCORRECT);
    }
    let (client, session) = &mut clients[2];
    let error = client.login(*session, CkUserType::User, Some(pin.as_bytes())).await.unwrap_err();
    assert_eq!(error, CkRv::PIN_LOCKED);
}

#[tokio::test]
async fn sessions_count_for_all_clients_of_a_principal() {
    let mut daemon = daemon!("max_contexts = 8\n[rate_limit]\nper_principal_max_sessions = 3");
    let endpoint = daemon.endpoint().await;
    let (mut a, _) = daemon.client(&endpoint).await;
    let (mut b, _) = daemon.client(&endpoint).await;
    let slot = find_token_slot(&mut a).await.unwrap();
    let first = open_public_session(&mut a, slot, false).await.unwrap();
    open_public_session(&mut a, slot, false).await.unwrap();
    open_public_session(&mut b, slot, false).await.unwrap();
    for client in [&mut a, &mut b] {
        let error = open_public_session(client, slot, false).await.unwrap_err();
        assert!(format!("{error:?}").contains(&CkRv::SESSION_COUNT.to_string()), "{error:?}");
    }
    a.close_session(first).await.unwrap();
    open_public_session(&mut b, slot, false).await.unwrap();
    // The session of a client that has finished does not count.
    a.finalize().await.unwrap();
    open_public_session(&mut b, slot, false).await.unwrap();
}

fn metric(socket: &Path, name: &str) -> u64 {
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    std::io::Write::write_all(&mut stream, b"GET /metrics HTTP/1.1\r\n\r\n").unwrap();
    let text = std::io::read_to_string(stream).unwrap();
    let line = text.lines().find(|l| l.starts_with(&format!("{name} "))).expect(&text);
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn metrics_are_the_sum_of_all_workers() {
    const FINDS: &str = "pkcs11_proxy_find_objects_total";
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("metrics.sock");
    let mut daemon =
        daemon!(&format!("max_contexts = 8\n[resilience]\nmetrics_socket = {socket:?}"));
    let endpoint = daemon.endpoint().await;
    let mut clients = Vec::new();
    for _ in 0..2 {
        let (mut client, worker) = daemon.client(&endpoint).await;
        let slot = find_token_slot(&mut client).await.unwrap();
        let session = open_public_session(&mut client, slot, false).await.unwrap();
        find_objects_by_label(&mut client, session, "x").await.unwrap();
        clients.push((client, worker));
    }
    let both = metric(&socket, FINDS);
    assert!(both >= 2 && both.is_multiple_of(2), "{both}");
    // Nothing gets lost when a worker ends.
    let (mut client, worker) = clients.pop().unwrap();
    client.finalize().await.unwrap();
    wait_until("the worker ends", || !daemon.workers().contains(&worker)).await;
    assert_eq!(metric(&socket, FINDS), both);
    kill(clients[0].1, libc::SIGKILL);
    wait_until("the other ends", || daemon.log().contains("worker ended unexpectedly")).await;
    assert_eq!(metric(&socket, FINDS), both);
}

#[tokio::test]
async fn a_broken_mechanism_file_does_not_stop_new_clients() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("mechanisms.toml");
    std::fs::write(&file, "discovery_mode = \"filtered\"\n").unwrap();
    let mut daemon = daemon!(&format!("max_contexts = 8\n[mechanisms]\nconfig_path = {file:?}"));
    let endpoint = daemon.endpoint().await;
    for broken in ["[[[", "discovery_mode = \"filtered\"\ninclude = [\"missing.toml\"]\n"] {
        std::fs::write(&file, broken).unwrap();
        kill(daemon.child.id(), libc::SIGHUP);
        let clients = futures::future::join_all((0..3).map(|_| daemon.client(&endpoint))).await;
        drop(clients);
    }
    wait_until("the error is logged", || daemon.log().contains("reload failed")).await;
    // Running and new workers use a valid file.
    let (_a, worker) = daemon.client(&endpoint).await;
    std::fs::write(&file, "discovery_mode = \"transparent\"\n").unwrap();
    let workers = daemon.workers().len();
    kill(daemon.child.id(), libc::SIGHUP);
    wait_until("the front process and all workers use the new file", || {
        daemon.log().matches("mechanism registry reloaded").count() > workers
    })
    .await;
    assert!(daemon.workers().contains(&worker));
}

#[tokio::test]
async fn the_daemon_is_not_ready_without_a_provider() {
    use tonic_health::pb::{HealthCheckRequest, health_client::HealthClient};
    let mut daemon = daemon!("max_contexts = 8\neviction_interval_secs = 1");
    let endpoint = daemon.endpoint().await;
    let channel = tonic::transport::Endpoint::new(endpoint.clone()).unwrap().connect_lazy();
    let mut health = HealthClient::new(channel);
    let service = "pkcs11_proxy_ng.v1.Pkcs11Proxy";
    let mut status = async || {
        let answer = health.check(HealthCheckRequest { service: service.into() }).await.unwrap();
        answer.into_inner().status().as_str_name()
    };
    assert_eq!(status().await, "SERVING");
    let (_a, _) = daemon.client(&endpoint).await;
    std::fs::remove_file(&daemon.module).unwrap();
    let mut client = Pkcs11Client::connect(&endpoint).await.unwrap();
    client.initialize().await.unwrap_err();
    let start = Instant::now();
    while status().await != "NOT_SERVING" {
        assert!(start.elapsed() < DEADLINE, "{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    std::os::unix::fs::symlink(&daemon.provider.module_path, &daemon.module).unwrap();
    while status().await != "SERVING" {
        assert!(start.elapsed() < DEADLINE, "{}", daemon.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    daemon.client(&endpoint).await;
}

#[tokio::test]
async fn a_login_survives_a_lost_connection() {
    let mut daemon = daemon!("max_contexts = 1\nlease_seconds = 5\neviction_interval_secs = 1");
    let endpoint = daemon.endpoint().await;
    let pin = daemon.provider.user_pin.clone();
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relayed = format!("http://{}", relay.local_addr().unwrap());
    let daemon_addr = endpoint.trim_start_matches("http://").to_owned();
    let cut = std::sync::Arc::new(tokio::sync::Notify::new());
    let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (cut_here, count) = (cut.clone(), connections.clone());
    tokio::spawn(async move {
        while let Ok((mut near, _)) = relay.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut far = tokio::net::TcpStream::connect(&daemon_addr).await.unwrap();
            let cut = cut_here.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                    () = cut.notified() => {}
                }
            });
        }
    });
    let (mut client, worker) = daemon.client(&relayed).await;
    let slot = find_token_slot(&mut client).await.unwrap();
    let session = open_user_session(&mut client, slot, &pin, false).await.unwrap();
    for _ in 0..3 {
        cut.notify_waiters();
        // Longer than an eviction interval, shorter than the lease.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let _ = client.get_session_info(session).await;
        let info = client.get_session_info(session).await.unwrap();
        assert_eq!(info.state, CkSessionState::RoUser);
    }
    assert!(connections.load(std::sync::atomic::Ordering::SeqCst) >= 4);
    assert!(daemon.workers().contains(&worker));
}

#[tokio::test]
async fn many_clients_at_once() {
    let mut daemon = daemon!("max_contexts = 24");
    let endpoint = daemon.endpoint().await;
    let pin = daemon.provider.user_pin.clone();
    let slot = {
        let (mut first, _) = daemon.client(&endpoint).await;
        let slot = find_token_slot(&mut first).await.unwrap();
        first.finalize().await.unwrap();
        slot
    };
    let step = std::sync::Arc::new(tokio::sync::Barrier::new(20));
    let clients = (0..20).map(|n| {
        let (endpoint, pin, step) = (endpoint.clone(), pin.clone(), step.clone());
        tokio::spawn(async move {
            let mut client = Pkcs11Client::connect(&endpoint).await.unwrap();
            client.initialize().await.unwrap();
            let session = open_public_session(&mut client, slot, true).await.unwrap();
            // SoftHSM2 writes the token's file at a login, and another process
            // that reads the file at that moment finds no token in it.
            step.wait().await;
            client.login(session, CkUserType::User, Some(pin.as_bytes())).await.unwrap();
            step.wait().await;
            let label = format!("client {n}");
            create(&mut client, session, &label, b"x", false).await.unwrap();
            for _ in 0..20 {
                let found = find_objects_by_label(&mut client, session, &label).await.unwrap();
                assert_eq!(found.len(), 1);
            }
            client.finalize().await.unwrap();
        })
    });
    for client in clients.collect::<Vec<_>>() {
        client.await.unwrap();
    }
}

/// Forwards connections to `to`. Answers pass at about 6 MB/s.
async fn slow_relay(to: &str) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", relay.local_addr().unwrap());
    let to = to.trim_start_matches("http://").to_owned();
    tokio::spawn(async move {
        while let Ok((near, _)) = relay.accept().await {
            let far = tokio::net::TcpStream::connect(&to).await.unwrap();
            let (mut near_read, mut near_write) = near.into_split();
            let (mut far_read, mut far_write) = far.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut near_read, &mut far_write).await });
            tokio::spawn(async move {
                let mut buffer = vec![0; 100_000];
                while let Ok(len @ 1..) = far_read.read(&mut buffer).await {
                    if near_write.write_all(&buffer[..len]).await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_micros(len as u64 / 6)).await;
                }
            });
        }
    });
    address
}

async fn a_long_answer_arrives_although_the_daemon_stops(mode: &str) {
    // Much more than the system keeps for a connection.
    const LEN: usize = 24 << 20;
    let proxy = "max_contexts = 4\nmax_message_bytes = 33554432\nshutdown_grace_secs = 60";
    let Some(mut daemon) = Daemon::start_as(mode, 1, proxy).await else { return };
    let endpoint = slow_relay(&daemon.endpoint().await).await;
    let mut client = Pkcs11Client::connect(&endpoint).await.unwrap();
    client.initialize().await.unwrap();
    let slot = find_token_slot(&mut client).await.unwrap();
    let session = open_public_session(&mut client, slot, false).await.unwrap();
    let answer =
        tokio::spawn(async move { (client.generate_random(session, LEN as u32).await, client) });
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(!answer.is_finished(), "the answer has to take longer than the signal");
    kill(daemon.child.id(), libc::SIGTERM);
    let (answer, _client) = answer.await.unwrap();
    assert_eq!(answer.map(|random| random.len()), Ok(LEN), "{}", daemon.log());
    // An idle client that does not answer delays nothing.
    let time = daemon.end().await;
    assert!(time < Duration::from_secs(20), "{time:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_answer_arrives_although_a_single_daemon_stops() {
    a_long_answer_arrives_although_the_daemon_stops("single").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_answer_arrives_although_a_separate_daemon_stops() {
    a_long_answer_arrives_although_the_daemon_stops("separate").await;
}

/// Make every provider that is loaded from now on hang.
fn hang_new_providers(daemon: &Daemon) {
    std::fs::remove_file(&daemon.module).unwrap();
    nix::unistd::mkfifo(&daemon.module, nix::sys::stat::Mode::S_IRWXU).unwrap();
}

#[tokio::test]
async fn an_abandoned_start_leaves_no_process() {
    let mut daemon = daemon!("max_contexts = 20\nstartup_timeout_secs = 600");
    let endpoint = daemon.endpoint().await;
    let (_a, _) = daemon.client(&endpoint).await;
    hang_new_providers(&daemon);
    let calls = (0..3).map(|_| async {
        let mut client = Pkcs11Client::connect(&endpoint).await.unwrap();
        client.set_rpc_timeout(Duration::from_secs(2));
        client.initialize().await.unwrap_err();
    });
    let starts = wait_until("three starts hang", || daemon.workers().len() >= 2 + 3);
    tokio::join!(futures::future::join_all(calls), starts);
    wait_until("the abandoned workers are gone", || daemon.workers().len() <= 2).await;
    let workers = daemon.workers();
    kill(daemon.child.id(), libc::SIGTERM);
    daemon.end().await;
    wait_until("all workers end", || !workers.iter().any(|pid| is_running(*pid))).await;
}

#[tokio::test]
async fn a_call_that_hangs_does_not_delay_the_end() {
    let mut daemon = daemon!("max_contexts = 4\nshutdown_grace_secs = 2");
    let endpoint = daemon.endpoint().await;
    let (mut client, worker) = daemon.client(&endpoint).await;
    let slot = find_token_slot(&mut client).await.unwrap();
    let session = open_public_session(&mut client, slot, false).await.unwrap();
    hang(worker).await;
    let call = tokio::spawn(async move { client.get_session_info(session).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    kill(daemon.child.id(), libc::SIGTERM);
    // The grace, and five seconds for the workers.
    let time = daemon.end().await;
    assert!(time < Duration::from_secs(15), "{time:?}");
    assert!(!is_running(worker));
    call.await.unwrap().unwrap_err();
}

#[tokio::test]
async fn calls_without_a_client_do_not_add_processes() {
    let mut daemon = daemon!("max_contexts = 2");
    let endpoint = daemon.endpoint().await;
    let (_a, _) = daemon.client(&endpoint).await;
    let (_b, _) = daemon.client(&endpoint).await;
    let calls = (0..30).map(|_| async {
        let mut client = Pkcs11Client::connect(&endpoint).await.unwrap();
        client.get_backend_interfaces().await.unwrap();
    });
    let mut most = 0;
    let mut calls = std::pin::pin!(futures::future::join_all(calls));
    while futures::poll!(&mut calls).is_pending() {
        most = most.max(daemon.workers().len());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    most = most.max(daemon.workers().len());
    assert!(most <= 3, "{most} processes for two clients and calls without one");
}

#[tokio::test]
async fn a_client_that_has_finished_gives_its_place_away() {
    let mut daemon = daemon!("max_contexts = 1");
    let endpoint = daemon.endpoint().await;
    let (mut a, _) = daemon.client(&endpoint).await;
    let mut b = Pkcs11Client::connect(&endpoint).await.unwrap();
    for _ in 0..5 {
        a.finalize().await.unwrap();
        b.initialize().await.expect("a free place");
        b.finalize().await.unwrap();
        a.initialize().await.expect("a free place");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn all_places_can_be_taken_at_once() {
    let mut daemon = daemon!("max_contexts = 8");
    let endpoint = daemon.endpoint().await;
    for _ in 0..12 {
        let clients = (0..8).map(|_| {
            let endpoint = endpoint.clone();
            tokio::spawn(async move {
                let mut client = Pkcs11Client::connect(&endpoint).await.unwrap();
                let result = client.initialize().await;
                (client, result.map(drop))
            })
        });
        for client in futures::future::join_all(clients.collect::<Vec<_>>()).await {
            let (mut client, result) = client.unwrap();
            assert_eq!(result, Ok(()));
            client.finalize().await.unwrap();
        }
    }
}

#[tokio::test]
async fn clients_without_a_name_share_their_limits() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("proxy.sock");
    let mut daemon = daemon!(&format!(
        "max_contexts = 8\n[rate_limit]\nper_principal_max_sessions = 1\n\
         [listener.local]\npath = {socket:?}\nauth = \"none\"\nallow_insecure_unix = true"
    ));
    daemon.endpoint().await;
    let endpoint = format!("unix://{}", socket.display());
    let (mut a, _) = daemon.client(&endpoint).await;
    let (mut b, _) = daemon.client(&endpoint).await;
    let slot = find_token_slot(&mut a).await.unwrap();
    open_public_session(&mut a, slot, false).await.unwrap();
    let error = open_public_session(&mut b, slot, false).await.unwrap_err();
    assert!(format!("{error:?}").contains(&CkRv::SESSION_COUNT.to_string()), "{error:?}");
}

#[tokio::test]
async fn a_login_that_hangs_blocks_its_own_slot_only() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit");
    let proxy = format!(
        "max_contexts = 8\nlogin_lock_timeout_secs = 2\n\
         [rate_limit]\nper_slot_failed_login_budget = 5\n\
         per_slot_failed_login_cooldown_secs = 60\n\
         [auth]\nanonymous_principal = \"guest\"\n[audit]\ndir = {log:?}"
    );
    let Some(mut daemon) = Daemon::start_as("separate", 2, &proxy).await else { return };
    let endpoint = daemon.endpoint().await;
    let pin = daemon.provider.user_pin.clone();
    let mut sessions = Vec::new();
    for label in ["slot-0", "slot-0", "slot-1"] {
        let (mut client, _) = daemon.client(&endpoint).await;
        let mut slot = None;
        for id in client.get_slot_list(true).await.unwrap() {
            if format!("{:?}", client.get_token_info(id).await).contains(label) {
                slot = Some(id);
            }
        }
        let slot = slot.expect("a slot with the token");
        let session = open_public_session(&mut client, slot, false).await.unwrap();
        sessions.push((client, session));
    }
    let [(mut a, session_a), (mut b, session_b), (mut c, session_c)] =
        sessions.try_into().ok().unwrap();
    let locks = lock_token("slot-0");
    let login = |pin: String| async move {
        a.login(session_a, CkUserType::User, Some(pin.as_bytes())).await
    };
    let hanging = tokio::spawn(login(pin.clone()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let start = Instant::now();
    c.login(session_c, CkUserType::User, Some(pin.as_bytes())).await.unwrap();
    assert!(start.elapsed() < Duration::from_millis(1500), "{:?}", start.elapsed());
    let error = b.login(session_b, CkUserType::User, Some(pin.as_bytes())).await.unwrap_err();
    assert_eq!(error, CkRv::GENERAL_ERROR);
    assert!(!hanging.is_finished(), "the lock of the test does not work");
    drop(locks);
    hanging.await.unwrap().unwrap();
    kill(daemon.child.id(), libc::SIGTERM);
    daemon.end().await;
    let records = audit_log(&log);
    let mut logins =
        records.iter().filter(|r| r.method == "C_Login").map(|r| r.ck_rv).collect::<Vec<_>>();
    logins.sort_unstable();
    assert_eq!(logins, [CkRv::OK.0, CkRv::OK.0, CkRv::GENERAL_ERROR.0], "{records:#?}");
    assert!(records.iter().all(|r| r.identity.as_deref().is_none_or(|i| i == "guest")));
}

/// Take the locks of SoftHSM2 for the files of a token. A login waits for them.
fn lock_token(label: &str) -> Vec<std::fs::File> {
    let conf = std::fs::read_to_string(std::env::var("SOFTHSM2_CONF").unwrap()).unwrap();
    let dir = conf.lines().find_map(|l| l.strip_prefix("directories.tokendir")).unwrap();
    let dir = dir.trim_start_matches([' ', '=']).trim();
    let mut locks = Vec::new();
    for token in std::fs::read_dir(dir).unwrap().flatten() {
        let object = std::fs::read(token.path().join("token.object")).unwrap();
        if !object.windows(label.len()).any(|bytes| bytes == label.as_bytes()) {
            continue;
        }
        for name in ["token.object", "token.lock"] {
            let path = token.path().join(name);
            let mut options = std::fs::File::options();
            options.read(true).write(true).create(true).truncate(false);
            let file = options.open(path).unwrap();
            // SAFETY: an all-zero `flock` is valid: the whole file.
            let mut whole: libc::flock = unsafe { std::mem::zeroed() };
            whole.l_type = libc::F_WRLCK as _;
            // SAFETY: `whole` is a valid description of a lock on an open file.
            let locked = unsafe {
                libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&file), libc::F_SETLKW, &whole)
            };
            assert_eq!(locked, 0);
            locks.push(file);
        }
    }
    assert!(!locks.is_empty(), "no token {label} in {dir}");
    locks
}

#[tokio::test]
async fn a_login_counts_although_nobody_waits_for_it() {
    for mode in ["single", "separate"] {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit");
        let proxy = format!(
            "max_contexts = 8\n[rate_limit]\nper_slot_failed_login_budget = 2\n\
             per_slot_failed_login_cooldown_secs = 3600\n\
             [auth]\nanonymous_principal = \"guest\"\n[audit]\ndir = {log:?}"
        );
        let Some(mut daemon) = Daemon::start_as(mode, 1, &proxy).await else { return };
        let endpoint = daemon.endpoint().await;
        let pin = daemon.provider.user_pin.clone();
        let mut client = Pkcs11Client::connect(&endpoint).await.unwrap();
        client.initialize().await.unwrap();
        let slot = find_token_slot(&mut client).await.unwrap();
        let session = open_public_session(&mut client, slot, false).await.unwrap();
        for _ in 0..2 {
            let locks = lock_token("test-token");
            client.set_rpc_timeout(Duration::from_millis(300));
            let error = client.login(session, CkUserType::User, Some(b"wrong")).await.unwrap_err();
            assert_ne!(error, CkRv::PIN_INCORRECT, "{mode}: the login did not wait");
            // The daemon gets to know that the client has given up.
            tokio::time::sleep(Duration::from_millis(500)).await;
            drop(locks);
            client.set_rpc_timeout(DEADLINE);
            // Its end is visible to the next login only.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let login = client.login(session, CkUserType::User, Some(pin.as_bytes())).await;
        assert_eq!(login, Err(CkRv::PIN_LOCKED), "{mode}");
        kill(daemon.child.id(), libc::SIGTERM);
        daemon.end().await;
        let records = audit_log(&log);
        let logins =
            records.iter().filter(|r| r.method == "C_Login").map(|r| r.ck_rv).collect::<Vec<_>>();
        let wrong = CkRv::PIN_INCORRECT.0;
        assert_eq!(logins, [wrong, wrong, CkRv::PIN_LOCKED.0], "{mode}: {records:#?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelled_calls_do_not_end_the_worker() {
    use pkcs11_proxy_ng_proto as pb;
    let mut daemon = daemon!("max_contexts = 4");
    let endpoint = daemon.endpoint().await;
    let channel =
        tonic::transport::Endpoint::from_shared(endpoint).unwrap().connect().await.unwrap();
    let mut client = pb::Pkcs11ProxyClient::new(channel);
    let answer = client.initialize(pb::InitializeRequest::default()).await.unwrap().into_inner();
    let id = answer.client_context_id;
    let slots = || pb::GetSlotListRequest { client_context_id: id.clone(), token_present: true };
    for _ in 0..40 {
        let calls = (0..200).map(|n| {
            let (mut client, request) = (client.clone(), slots());
            tokio::spawn(async move {
                let limit = Duration::from_micros(200 + 40 * n);
                let _ = tokio::time::timeout(limit, client.get_slot_list(request)).await;
            })
        });
        futures::future::join_all(calls.collect::<Vec<_>>()).await;
    }
    assert!(!daemon.log().contains("worker ended"), "{}", daemon.log());
    // The connection of the client may have ended, but not its context.
    let _ = client.get_slot_list(slots()).await;
    assert_eq!(client.get_slot_list(slots()).await.unwrap().into_inner().ck_rv, CkRv::OK.0);
}

#[tokio::test]
async fn certificates_decide_what_a_client_may_do() {
    use pkcs11_proxy_ng_proto as pb;
    use rcgen::ExtendedKeyUsagePurpose;
    use sha2::Digest as _;
    use support::mtls_fixture::{LeafCert, new_ca, new_leaf};
    use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};

    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let name = |leaf: &LeafCert| {
        use x509_parser::prelude::{FromDer as _, X509Certificate};
        let (_, cert) = X509Certificate::from_der(&leaf.der).unwrap();
        format!("x509:spki={}", hex::encode(sha2::Sha256::digest(cert.public_key().raw)))
    };
    let (ca, issuer) = new_ca();
    let server = new_leaf(
        &issuer,
        "localhost",
        vec!["localhost".into()],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let [a, b] =
        ["a", "b"].map(|cn| new_leaf(&issuer, cn, vec![], ExtendedKeyUsagePurpose::ClientAuth));
    let listener = format!(
        "auth = \"mtls\"\nca_cert = {:?}\nserver_cert = {:?}\nserver_key = {:?}\n\
         [[auth.policy]]\nidentity = \"{}\"\ntokens = [\"label:test-token\"]\n\
         [[auth.policy]]\nidentity = \"{}\"\ntokens = [\"label:another\"]\n",
        write("ca", &ca.pem()),
        write("cert", &server.cert_pem),
        write("key", &server.key_pem),
        name(&a),
        name(&b)
    );
    let proxy = "max_contexts = 4";
    let Some(mut daemon) = Daemon::start_with("separate", 1, proxy, &listener).await else {
        return;
    };
    let endpoint = daemon.endpoint().await.replace("http://", "https://");
    let connect = async |leaf: &LeafCert| {
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(ca.pem()))
            .identity(Identity::from_pem(&leaf.cert_pem, &leaf.key_pem))
            .domain_name("localhost");
        let endpoint = Endpoint::from_shared(endpoint.clone()).unwrap().tls_config(tls).unwrap();
        let mut client = pb::Pkcs11ProxyClient::new(endpoint.connect().await.unwrap());
        let answer = client.initialize(pb::InitializeRequest::default()).await.unwrap();
        (client, answer.into_inner().client_context_id)
    };
    let ((mut a_client, a_id), (mut b_client, b_id)) = (connect(&a).await, connect(&b).await);
    let slots =
        |id: &str| pb::GetSlotListRequest { client_context_id: id.into(), token_present: true };
    let open = |id: &str, slot_id| {
        tonic::Request::new(pb::OpenSessionRequest {
            client_context_id: id.into(),
            slot_id,
            flags: 4,
        })
    };

    // Each one sees what its own grants allow.
    let slot = a_client.get_slot_list(slots(&a_id)).await.unwrap().into_inner().slot_ids[0];
    assert!(b_client.get_slot_list(slots(&b_id)).await.unwrap().into_inner().slot_ids.is_empty());
    let opened = a_client.open_session(open(&a_id, slot)).await.unwrap().into_inner();
    assert_eq!(opened.ck_rv, CkRv::OK.0);
    // Headers of the front process have no effect when a client sends them.
    let mut forged = open(&b_id, slot);
    let as_a = hex::encode(name(&a)).parse().unwrap();
    forged.metadata_mut().insert("x-pkcs11-proxy-front-identity", as_a);
    let refused = b_client.open_session(forged).await.unwrap().into_inner();
    assert_eq!(refused.ck_rv, CkRv::SLOT_ID_INVALID.0);
    // The context of another identity is out of reach.
    let error = b_client.get_slot_list(slots(&a_id)).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::PermissionDenied);
    let finalize = pb::FinalizeRequest { client_context_id: a_id.clone() };
    let error = b_client.finalize(finalize).await.unwrap_err();
    assert_eq!(error.code(), tonic::Code::PermissionDenied);
    assert_eq!(a_client.get_slot_list(slots(&a_id)).await.unwrap().into_inner().ck_rv, CkRv::OK.0);
}

/// Clients that vanish, and as many new ones shortly after.
async fn the_places_of_vanished_clients_are_free(mode: &str) {
    use pkcs11_proxy_ng_proto as pb;
    let Some(mut daemon) = Daemon::start_as(mode, 1, "max_contexts = 8").await else { return };
    let endpoint = daemon.endpoint().await;
    for _ in 0..20 {
        let clients = (0..8).map(|_| async {
            let endpoint = tonic::transport::Endpoint::from_shared(endpoint.clone()).unwrap();
            let mut client = pb::Pkcs11ProxyClient::new(endpoint.connect().await.unwrap());
            let answer = client.initialize(pb::InitializeRequest::default()).await.unwrap();
            (client, answer.into_inner().ck_rv)
        });
        let clients = futures::future::join_all(clients).await;
        assert!(clients.iter().all(|(_, rv)| *rv == CkRv::OK.0), "{mode}");
        drop(clients);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_places_of_vanished_clients_are_free_in_one_provider() {
    the_places_of_vanished_clients_are_free("single").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_places_of_vanished_clients_are_free_in_separate_providers() {
    the_places_of_vanished_clients_are_free("separate").await;
}
