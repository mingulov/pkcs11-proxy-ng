#![no_main]

//! Fuzz daemon responses as the client library and the shim read them.
//!
//! A malicious or broken daemon must not harm the application that loaded the
//! shim. The harness is such an application: it calls the shim through its
//! public C ABI. An in-process daemon answers normally until the call under
//! test, then sends the fuzz input as the body of one gRPC reply. The real
//! transport, protobuf decode, client checks, and caller-memory writes all run.
//!
//! Input: byte 0 selects the call, byte 1 the reply to replace (bits 0-1:
//! replies to pass first; bit 2: also replace later ones) and the caller's
//! buffer (bit 3: NULL), byte 2 the buffer size; the rest is the protobuf body.
//!
//! Properties under test:
//! - no panic (the panic hook aborts even where the shim would catch it);
//! - no write outside caller buffers, which are exact-size heap blocks so that
//!   AddressSanitizer sees the first byte past the end;
//! - a successful call never reports more data than the buffer holds;
//! - after any reply, finalizing and initializing again recovers the shim.

use std::convert::Infallible;
use std::ffi::c_void;
use std::future::Future;
use std::pin::Pin;
use std::ptr::{null_mut, read_unaligned};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use cryptoki_sys::*;
use http_body_util::StreamBody;
use libfuzzer_sys::fuzz_target;
use pkcs11_proxy_ng::server::context_manager::ContextManager;
use pkcs11_proxy_ng::server::grpc_service::Pkcs11ProxyService;
use pkcs11_proxy_ng_backend::Pkcs11Backend;
use pkcs11_proxy_ng_backend::mock::MockBackend;
use pkcs11_proxy_ng_proto::pkcs11_proxy_ng::v1::pkcs11_proxy_server::Pkcs11ProxyServer;
use pkcs11_proxy_ng_types::{CkMechanismType, CkSlotId, InterfaceCapabilities, InterfaceInfo};
use tokio::runtime::Runtime;
use tonic::body::Body;

/// Turns LeakSanitizer off: the shim keeps every function table it has served,
/// because an application may still hold a pointer to it.
#[unsafe(no_mangle)]
extern "C" fn __lsan_is_turned_off() -> i32 {
    1
}

/// The reply that replaces the daemon's own.
struct Forged {
    pass_first: u8,
    sticky: bool,
    body: Vec<u8>,
}

static FORGED: Mutex<Option<Forged>> = Mutex::new(None);

/// Takes the forged body if it is this request's turn.
fn forged_body() -> Option<Vec<u8>> {
    let mut slot = FORGED.lock().unwrap();
    let forged = slot.as_mut()?;
    if forged.pass_first > 0 {
        forged.pass_first -= 1;
        return None;
    }
    let body = forged.body.clone();
    if !forged.sticky {
        *slot = None;
    }
    Some(body)
}

/// The real daemon service, with forged replies on demand.
#[derive(Clone)]
struct HostileDaemon(Pkcs11ProxyServer<Pkcs11ProxyService>);

impl tonic::server::NamedService for HostileDaemon {
    const NAME: &'static str =
        <Pkcs11ProxyServer<Pkcs11ProxyService> as tonic::server::NamedService>::NAME;
}

impl tower_service::Service<http::Request<Body>> for HostileDaemon {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let Some(body) = forged_body() else {
            return Box::pin(tower_service::Service::call(&mut self.0, request));
        };
        let mut message = vec![0]; // not compressed
        message.extend((body.len() as u32).to_be_bytes());
        message.extend(body);
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let frames = [http_body::Frame::data(message.into()), http_body::Frame::trailers(trailers)];
        let reply = http::Response::builder()
            .header("content-type", "application/grpc")
            .body(Body::new(StreamBody::new(tokio_stream::iter(frames.map(Ok::<_, Infallible>)))))
            .expect("static response parts");
        Box::pin(async move { Ok(reply) })
    }
}

static DAEMON: LazyLock<Runtime> = LazyLock::new(|| {
    // The daemon's threads block SIGPIPE, because a daemon process ignores it.
    // The shim's thread keeps the default, as in an application.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(|| {
            // SAFETY: the set is a local that sigemptyset initializes.
            unsafe {
                let mut set = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGPIPE);
                libc::pthread_sigmask(libc::SIG_BLOCK, &set, null_mut());
            }
        })
        .build()
        .expect("daemon runtime");
    // A Unix socket: reconnects must not run out of TCP ports.
    let socket = std::env::temp_dir().join(format!("fuzz-shim-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    runtime.block_on(async {
        let mock = MockBackend::new(
            vec![CkSlotId(0), CkSlotId(1)],
            [CKM_SHA256, CKM_RSA_PKCS, CKM_AES_ECB, CKM_AES_GCM, CKM_AES_KEY_GEN]
                .map(|mechanism| CkMechanismType(mechanism as u64))
                .to_vec(),
        );
        mock.set_interface_capabilities(InterfaceCapabilities {
            interfaces: [(2, 40), (3, 0), (3, 2)]
                .map(|(version_major, version_minor)| InterfaceInfo {
                    version_major,
                    version_minor,
                    null_functions: vec![],
                })
                .to_vec(),
        });
        let backend: Arc<dyn Pkcs11Backend> = Arc::new(mock);
        let contexts = Arc::new(ContextManager::new(Duration::from_secs(300), 0));
        contexts.populate_slots(&backend).await.expect("mock slots");
        let service = Pkcs11ProxyService::insecure_for_tests(contexts, backend);
        let listener = tokio::net::UnixListener::bind(&socket).expect("bind daemon socket");
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(HostileDaemon(Pkcs11ProxyServer::new(service)))
                .serve_with_incoming(tokio_stream::wrappers::UnixListenerStream::new(listener)),
        );
    });
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("PKCS11_PROXY_") {
            // SAFETY: runs once, before the shim reads its environment; the
            // daemon's threads do not use the environment.
            unsafe { std::env::remove_var(key) };
        }
    }
    // SAFETY: as above.
    unsafe {
        std::env::set_var("PKCS11_PROXY_ENDPOINT", format!("unix:{}", socket.display()));
        std::env::set_var("PKCS11_PROXY_CONNECT_ATTEMPTS", "1");
        std::env::set_var("PKCS11_PROXY_RPC_TIMEOUT_SECS", "10");
    }
    runtime
});

/// Calls `$list.$name(..)`, or reports the function as unsupported.
macro_rules! ck {
    ($list:expr, $name:ident($($arg:expr),* $(,)?)) => {
        match $list.$name {
            // SAFETY: every argument is valid for the PKCS#11 call.
            Some(function) => unsafe { function($($arg),*) },
            None => CKR_FUNCTION_NOT_SUPPORTED,
        }
    };
}

fn functions() -> CK_FUNCTION_LIST_3_2 {
    let mut interface: *mut CK_INTERFACE = null_mut();
    let mut version = CK_VERSION { major: 3, minor: 2 };
    // SAFETY: valid out pointers; the shim keeps served tables alive.
    unsafe {
        let rv = pkcs11_proxy_ng_shim::C_GetInterface(null_mut(), &mut version, &mut interface, 0);
        assert_eq!(rv, CKR_OK, "the 3.2 interface must be served");
        (*interface).pFunctionList.cast::<CK_FUNCTION_LIST_3_2>().read_unaligned()
    }
}

/// The served functions and a slot that exists.
type Shim = (CK_FUNCTION_LIST_3_2, CK_SLOT_ID);

/// Finalizes whatever is left and starts over with honest replies.
fn restart() -> Shim {
    *FORGED.lock().unwrap() = None;
    let mut list: *mut CK_FUNCTION_LIST = null_mut();
    // SAFETY: valid out pointer, then a table served by the shim.
    let base = unsafe {
        assert_eq!(pkcs11_proxy_ng_shim::C_GetFunctionList(&mut list), CKR_OK);
        read_unaligned(list)
    };
    let _ = ck!(base, C_Finalize(null_mut()));
    assert_eq!(ck!(base, C_Initialize(null_mut())), CKR_OK, "the shim must recover");
    let functions = functions();
    let mut slots = [0; 2];
    let mut count = 2;
    let rv = ck!(functions, C_GetSlotList(CK_TRUE, slots.as_mut_ptr(), &mut count));
    assert_eq!((rv, count), (CKR_OK, 2), "a restarted shim must list the slots");
    (functions, slots[0])
}

fn open_session((list, slot): Shim) -> Option<CK_SESSION_HANDLE> {
    let mut session = 0;
    let flags = CKF_SERIAL_SESSION | CKF_RW_SESSION;
    (ck!(list, C_OpenSession(slot, flags, null_mut(), None, &mut session)) == CKR_OK)
        .then_some(session)
}

/// A caller buffer of exactly `len` items, or NULL.
struct Buffer<T> {
    items: Box<[T]>,
    null: bool,
    len: CK_ULONG,
}

impl<T: Clone> Buffer<T> {
    fn new(len: usize, null: bool, fill: T) -> Self {
        Self { items: vec![fill; len].into_boxed_slice(), null, len: len as CK_ULONG }
    }

    fn ptr(&mut self) -> *mut T {
        if self.null { null_mut() } else { self.items.as_mut_ptr() }
    }

    fn check(&self, rv: CK_RV) {
        if rv == CKR_OK && !self.null {
            assert!(self.len as usize <= self.items.len(), "reported more than the buffer holds");
        }
    }
}

fn mechanism<T>(kind: CK_MECHANISM_TYPE, params: &mut T) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism: kind,
        pParameter: std::ptr::from_mut(params).cast(),
        ulParameterLen: size_of::<T>() as CK_ULONG,
    }
}

fn plain(kind: CK_MECHANISM_TYPE) -> CK_MECHANISM {
    CK_MECHANISM { mechanism: kind, pParameter: null_mut(), ulParameterLen: 0 }
}

fn attribute<T>(kind: CK_ATTRIBUTE_TYPE, buffer: &mut Buffer<T>) -> CK_ATTRIBUTE
where
    T: Clone,
{
    CK_ATTRIBUTE {
        type_: kind,
        pValue: buffer.ptr().cast(),
        ulValueLen: (buffer.items.len() * size_of::<T>()) as CK_ULONG,
    }
}

const CALLS: u8 = 44;

fuzz_target!(|data: &[u8]| {
    let [call, mode, size, body @ ..] = data else { return };
    LazyLock::force(&DAEMON);

    let call = call % CALLS;
    let null = mode & 8 != 0;
    let size = usize::from(*size);
    let arm = || {
        *FORGED.lock().unwrap() =
            Some(Forged { pass_first: mode & 3, sticky: mode & 4 != 0, body: body.to_vec() });
    };

    static SHIM: Mutex<Option<Shim>> = Mutex::new(None);
    let mut current = SHIM.lock().unwrap();
    let (mut f, mut slot) = *current.get_or_insert_with(restart);

    if call == 0 {
        // Initialization and the interface probe it runs.
        let _ = ck!(f, C_Finalize(null_mut()));
        arm();
        if ck!(f, C_Initialize(null_mut())) == CKR_OK {
            let mut count = 0;
            // SAFETY: the count query, then a buffer of the reported size.
            unsafe {
                if pkcs11_proxy_ng_shim::C_GetInterfaceList(null_mut(), &mut count) == CKR_OK {
                    assert!(count < 64, "implausible interface count {count}");
                    let mut list = vec![
                        CK_INTERFACE {
                            pInterfaceName: null_mut(),
                            pFunctionList: null_mut(),
                            flags: 0
                        };
                        count as usize
                    ]
                    .into_boxed_slice();
                    let _ = pkcs11_proxy_ng_shim::C_GetInterfaceList(list.as_mut_ptr(), &mut count);
                }
            }
        }
        *current = None; // The next input starts from an honest daemon.
        return;
    }

    let session = open_session((f, slot)).unwrap_or_else(|| {
        (f, slot) = restart();
        *current = Some((f, slot));
        open_session((f, slot)).expect("a restarted shim must open sessions")
    });

    let mut input = *b"sixteen byte msg";
    let (input, input_len) = (input.as_mut_ptr(), input.len() as CK_ULONG);
    let mut out = Buffer::<CK_BYTE>::new(size, null, 0xA5);
    let mut handle = Box::new(0 as CK_ULONG);
    let mut handle2 = Box::new(0 as CK_ULONG);
    let mut sha = plain(CKM_SHA256);
    let mut rsa = plain(CKM_RSA_PKCS);
    let mut ecb = plain(CKM_AES_ECB);
    let mut keygen = plain(CKM_AES_KEY_GEN);

    // Calls that fill a byte buffer after an honest `$init`.
    macro_rules! output {
        ($([$init:ident($($arg:expr),*)])? $name:ident($($before:expr),*)) => {{
            $(let _ = ck!(f, $init(session, $($arg),*));)?
            arm();
            let rv = ck!(f, $name(session, $($before,)* out.ptr(), &mut out.len));
            out.check(rv);
        }};
    }
    // Message calls: the GCM parameter has its own output buffers.
    let mut iv = Buffer::<CK_BYTE>::new(12, false, 1);
    let mut tag = Buffer::<CK_BYTE>::new(16, false, 0);
    let mut message_gcm = Box::new(CK_GCM_MESSAGE_PARAMS {
        pIv: iv.ptr(),
        ulIvLen: 12,
        ulIvFixedBits: 0,
        ivGenerator: CKG_GENERATE,
        pTag: tag.ptr(),
        ulTagBits: 128,
    });
    let message_param = std::ptr::from_mut(&mut *message_gcm).cast::<c_void>();
    let message_len = size_of::<CK_GCM_MESSAGE_PARAMS>() as CK_ULONG;
    // One-shot GCM: the provider may return a generated IV.
    let mut gcm = Box::new(CK_GCM_PARAMS {
        pIv: iv.ptr(),
        ulIvLen: 12,
        ulIvBits: 96,
        pAAD: null_mut(),
        ulAADLen: 0,
        ulTagBits: 128,
    });
    let mut gcm_mechanism = mechanism(CKM_AES_GCM, &mut *gcm);

    match call {
        1 => {
            let mut info = Box::new(CK_INFO::default());
            arm();
            let _ = ck!(f, C_GetInfo(&mut *info));
        }
        2 => {
            let mut slots = Buffer::<CK_SLOT_ID>::new(size, null, 0);
            arm();
            let rv = ck!(f, C_GetSlotList(CK_TRUE, slots.ptr(), &mut slots.len));
            slots.check(rv);
        }
        3 => {
            let mut info = Box::new(CK_SLOT_INFO::default());
            arm();
            let _ = ck!(f, C_GetSlotInfo(slot, &mut *info));
        }
        4 => {
            let mut info = Box::new(CK_TOKEN_INFO::default());
            arm();
            let _ = ck!(f, C_GetTokenInfo(slot, &mut *info));
        }
        5 => {
            let mut list = Buffer::<CK_MECHANISM_TYPE>::new(size, null, 0);
            arm();
            let rv = ck!(f, C_GetMechanismList(slot, list.ptr(), &mut list.len));
            list.check(rv);
        }
        6 => {
            let mut info = Box::new(CK_MECHANISM_INFO::default());
            arm();
            let _ = ck!(f, C_GetMechanismInfo(slot, CKM_SHA256, &mut *info));
        }
        7 => {
            let mut info = Box::new(CK_SESSION_INFO::default());
            arm();
            let _ = ck!(f, C_GetSessionInfo(session, &mut *info));
        }
        8 => {
            arm();
            let flags = CKF_SERIAL_SESSION;
            let _ = ck!(f, C_OpenSession(slot, flags, null_mut(), None, &mut *handle));
        }
        9 => output!(C_GetOperationState()),
        10 => {
            let mut label = Buffer::<CK_BYTE>::new(size, false, b'x');
            let mut template = [attribute(CKA_LABEL, &mut label)];
            arm();
            let _ = ck!(f, C_CreateObject(session, template.as_mut_ptr(), 1, &mut *handle));
        }
        11 => {
            arm();
            let _ = ck!(f, C_CopyObject(session, 1, null_mut(), 0, &mut *handle));
        }
        12 => {
            arm();
            let _ = ck!(f, C_GetObjectSize(session, 1, &mut *handle));
        }
        13 => {
            let mut width = Buffer::<CK_ULONG>::new(1, null, 0);
            let mut template: Box<[CK_ATTRIBUTE]> =
                Box::new([attribute(CKA_LABEL, &mut out), attribute(CKA_KEY_TYPE, &mut width)]);
            arm();
            let rv = ck!(f, C_GetAttributeValue(session, 1, template.as_mut_ptr(), 2));
            if rv == CKR_OK && !null {
                let len = { template[0].ulValueLen };
                assert!(len == CK_UNAVAILABLE_INFORMATION || len as usize <= size);
            }
        }
        14 => {
            let empty = CK_ATTRIBUTE { type_: 0, pValue: null_mut(), ulValueLen: 0 };
            let mut inner = Buffer::new(size % 5, null, empty);
            let mut value = Buffer::<CK_BYTE>::new(size, false, 0);
            for item in &mut inner.items {
                *item = attribute(CKA_LABEL, &mut value);
            }
            let mut template: Box<[CK_ATTRIBUTE]> =
                Box::new([attribute(CKA_WRAP_TEMPLATE, &mut inner)]);
            arm();
            let _ = ck!(f, C_GetAttributeValue(session, 1, template.as_mut_ptr(), 1));
        }
        15 => {
            let _ = ck!(f, C_FindObjectsInit(session, null_mut(), 0));
            let mut found = Buffer::<CK_OBJECT_HANDLE>::new(size, false, 0);
            let max = found.len;
            arm();
            let rv = ck!(f, C_FindObjects(session, found.ptr(), max, &mut found.len));
            found.check(rv);
        }
        16 => output!([C_EncryptInit(&mut ecb, 1)] C_Encrypt(input, input_len)),
        17 => output!([C_EncryptInit(&mut ecb, 1)] C_EncryptUpdate(input, input_len)),
        18 => output!([C_EncryptInit(&mut ecb, 1)] C_EncryptFinal()),
        19 => output!([C_DecryptInit(&mut ecb, 1)] C_Decrypt(input, input_len)),
        20 => output!([C_DecryptInit(&mut ecb, 1)] C_DecryptUpdate(input, input_len)),
        21 => output!([C_DecryptInit(&mut ecb, 1)] C_DecryptFinal()),
        22 => output!([C_DigestInit(&mut sha)] C_Digest(input, input_len)),
        23 => output!([C_DigestInit(&mut sha)] C_DigestFinal()),
        24 => output!([C_SignInit(&mut rsa, 1)] C_Sign(input, input_len)),
        25 => output!([C_SignInit(&mut rsa, 1)] C_SignFinal()),
        26 => output!([C_SignRecoverInit(&mut rsa, 1)] C_SignRecover(input, input_len)),
        27 => output!([C_VerifyRecoverInit(&mut rsa, 1)] C_VerifyRecover(input, input_len)),
        28 => output!([C_EncryptInit(&mut ecb, 1)] C_DigestEncryptUpdate(input, input_len)),
        29 => output!([C_DecryptInit(&mut ecb, 1)] C_DecryptVerifyUpdate(input, input_len)),
        30 => {
            arm();
            let _ = ck!(f, C_GenerateKey(session, &mut keygen, null_mut(), 0, &mut *handle));
        }
        31 => {
            let mut pair = plain(CKM_RSA_PKCS_KEY_PAIR_GEN);
            let none = null_mut();
            let (public, private) = (&mut *handle, &mut *handle2);
            arm();
            let _ =
                ck!(f, C_GenerateKeyPair(session, &mut pair, none, 0, none, 0, public, private));
        }
        32 => output!(C_WrapKey(&mut ecb, 1, 2)),
        33 => output!(C_WrapKey(&mut gcm_mechanism, 1, 2)),
        34 => {
            // Derivation with outputs inside the mechanism parameter.
            let mut version = Box::new(CK_VERSION { major: 3, minor: 3 });
            let mut params = Box::new(CK_SSL3_MASTER_KEY_DERIVE_PARAMS {
                RandomInfo: CK_SSL3_RANDOM_DATA {
                    pClientRandom: input,
                    ulClientRandomLen: input_len,
                    pServerRandom: input,
                    ulServerRandomLen: input_len,
                },
                pVersion: &mut *version,
            });
            let mut derive = mechanism(CKM_TLS_MASTER_KEY_DERIVE, &mut *params);
            arm();
            let _ = ck!(f, C_DeriveKey(session, &mut derive, 1, null_mut(), 0, &mut *handle));
        }
        35 => {
            let mut client_iv = Buffer::<CK_BYTE>::new(size % 33, null, 0);
            let mut server_iv = Buffer::<CK_BYTE>::new(size % 33, null, 0);
            let mut material = Box::new(CK_SSL3_KEY_MAT_OUT {
                hClientMacSecret: 0,
                hServerMacSecret: 0,
                hClientKey: 0,
                hServerKey: 0,
                pIVClient: client_iv.ptr(),
                pIVServer: server_iv.ptr(),
            });
            let mut params = Box::new(CK_SSL3_KEY_MAT_PARAMS {
                ulMacSizeInBits: 160,
                ulKeySizeInBits: 128,
                ulIVSizeInBits: client_iv.len * 8,
                bIsExport: CK_FALSE,
                RandomInfo: CK_SSL3_RANDOM_DATA {
                    pClientRandom: input,
                    ulClientRandomLen: input_len,
                    pServerRandom: input,
                    ulServerRandomLen: input_len,
                },
                pReturnedKeyMaterial: &mut *material,
            });
            let mut derive = mechanism(CKM_TLS_KEY_AND_MAC_DERIVE, &mut *params);
            arm();
            let _ = ck!(f, C_DeriveKey(session, &mut derive, 1, null_mut(), 0, null_mut()));
        }
        36 => {
            arm();
            let _ = ck!(f, C_GenerateRandom(session, out.ptr(), out.len));
        }
        37 => {
            arm();
            let _ = ck!(f, C_WaitForSlotEvent(CKF_DONT_BLOCK, &mut *handle, null_mut()));
        }
        38 => {
            arm();
            let _ = ck!(f, C_EncryptInit(session, &mut gcm_mechanism, 1));
        }
        39 => output!([C_MessageEncryptInit(&mut plain(CKM_AES_GCM), 1)] C_EncryptMessage(
            message_param, message_len, null_mut(), 0, input, input_len)),
        40 => output!([C_MessageDecryptInit(&mut plain(CKM_AES_GCM), 1)] C_DecryptMessage(
            message_param, message_len, null_mut(), 0, input, input_len)),
        41 => output!([C_MessageSignInit(&mut rsa, 1)] C_SignMessage(
            null_mut(), 0, input, input_len)),
        42 => {
            let mut kem = plain(CKM_ML_KEM);
            let (template, key) = (null_mut(), &mut *handle);
            arm();
            let rv = ck!(
                f,
                C_EncapsulateKey(session, &mut kem, 1, template, 0, out.ptr(), &mut out.len, key)
            );
            out.check(rv);
        }
        43 => output!(C_WrapKeyAuthenticated(&mut gcm_mechanism, 1, 2, input, input_len)),
        _ => unreachable!("call is reduced modulo CALLS"),
    }

    *FORGED.lock().unwrap() = None;
    if ck!(f, C_CloseSession(session)) != CKR_OK {
        *current = None; // Do not carry a broken state into the next input.
    }
});
