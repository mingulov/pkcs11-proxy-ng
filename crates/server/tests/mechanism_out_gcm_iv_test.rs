//! End-to-end validation of the AES-GCM HSM-generated IV round-trip
//! introduced in Wave 1 (commits `1c487c6`, `00fb886`) and Wave 2-A
//! (`9579dac`).
//!
//! Stock SoftHSM2 does not generate IVs server-side; it requires the
//! caller to supply the IV in `CK_GCM_PARAMS.pIv`.  This test uses a
//! locally-built patched SoftHSM2 that simulates init-time provider IV
//! writeback (`tests/consumers/backends/softhsm2-generated-iv/`).
//!
//! The patch generates the IV during `C_EncryptInit`. It does not simulate
//! providers that defer generated-IV writeback until `C_Encrypt`.
//!
//! Run each test in its own process, because a process can load only one
//! provider:
//!
//! ```text
//! export SOFTHSM2_GCM_IV_SIM_LIB="$(scripts/build-softhsm2-generated-iv.sh \
//!     target/softhsm2-generated-iv | tail -n 1)"
//! for test in aws strict; do
//!     cargo test -p pkcs11-proxy-ng --test mechanism_out_gcm_iv_test -- \
//!         --ignored --exact "aes_gcm_${test}_convention_iv_round_trip"
//! done
//! ```
//!
//! Both tests are `#[ignore]`, so default CI runs do not execute them and stay
//! green. If you opt in with `--ignored` but have not set the env var, the test
//! panics with instructions rather than passing silently (L14): an explicit run
//! that cannot actually run is a failure, not a no-op pass.
//!
//! Follow-up (L14, env-dependent): add a mechanism-out round-trip that runs
//! against STOCK SoftHSM2/NSS so default CI exercises the mechanism-out path
//! without the patched library.

mod support;

use std::path::PathBuf;

use pkcs11_proxy_ng_types::{
    CkAttribute, CkAttributeType, CkAttributeValue, CkKeyType, CkMechanism, CkMechanismParams,
    CkMechanismType, CkObjectClass, CkObjectHandle, GcmParams, PointerBytes,
};
use support::{
    DaemonHarness, ProviderFixture, find_token_slot, initialized_client, open_user_session,
};

fn patched_softhsm_path() -> Option<PathBuf> {
    std::env::var_os("SOFTHSM2_GCM_IV_SIM_LIB").map(PathBuf::from)
}

/// These tests are `#[ignore]`, so reaching this code means a developer ran them
/// explicitly (e.g. `cargo test -- --ignored`). A missing patched library is then
/// a real error, not a silent skip — panic loudly rather than returning `Ok(())`,
/// which libtest would report as a misleading green "pass" (L14).
fn require_patched_lib() -> PathBuf {
    patched_softhsm_path().unwrap_or_else(|| {
        panic!(
            "SOFTHSM2_GCM_IV_SIM_LIB not set — this #[ignore] test requires the patched \
             SoftHSM2. Build it with scripts/build-softhsm2-generated-iv.sh and point the env \
             var at the resulting libsofthsm2.so. (Refusing to pass silently — L14.)"
        )
    })
}

/// Caller passes a 12-byte zeroed `pIv` buffer with `ulIvLen=12,
/// ulIvBits=0` (AWS CloudHSM convention).  After `C_EncryptInit` the
/// patched SoftHSM populates `pIv` with a random 12-byte IV.  Verify
/// that the IV reaches the caller through both the EncryptInit
/// response and the post-Encrypt mechanism_out cached on the session,
/// then verify the returned IV can decrypt the ciphertext.
#[tokio::test]
#[ignore] // requires patched SoftHSM2
async fn aes_gcm_aws_convention_iv_round_trip() -> Result<(), String> {
    let lib = require_patched_lib();
    let fixture = ProviderFixture::soft_hsm_with_module(Some(lib)).await?;
    let harness = DaemonHarness::start(&fixture).await?;
    let mut client = initialized_client(harness.endpoint()).await?;
    let slot = find_token_slot(&mut client).await?;
    let session = open_user_session(&mut client, slot, &fixture.user_pin, true).await?;

    // Generate a session AES-128 key.
    let key_handle = generate_aes_session_key(&mut client, session, 16).await?;

    // AWS convention: ulIvLen = buffer capacity (12), ulIvBits = 0,
    // and a writable pIv buffer.  Through the proto layer the IV
    // payload is empty (the caller has nothing yet); the patched
    // SoftHSM2 generates it and writes it back.
    let mech = CkMechanism {
        mechanism_type: CkMechanismType::AES_GCM,
        params: Some(CkMechanismParams::Gcm(GcmParams {
            iv_bits: 0,
            iv_buffer_len: 12,
            tag_bits: 128,
            iv_presence: PointerBytes::from_legacy(&[0u8; 12], false),
            aad_presence: PointerBytes::from_legacy(&[], false),
        })),
    };
    let init_out = client
        .encrypt_init(session, &mech, key_handle)
        .await
        .map_err(|rv| format!("C_EncryptInit failed: CKR 0x{:08X}", rv.0))?;

    // The patched simulator generates the IV during EncryptInit, so
    // mechanism_out from EncryptInit should already carry it.
    let init_iv = match init_out.as_ref() {
        Some(CkMechanismParams::Gcm(g)) => {
            g.iv_presence.as_present().map(|b| b.expose(|x| x.to_vec())).unwrap_or_default()
        }
        _ => Vec::new(),
    };

    let plaintext = b"hello, AES-GCM with HSM-generated IV";
    let (ciphertext, encrypt_mech_out) = client
        .encrypt_with_mechanism_out(session, plaintext)
        .await
        .map_err(|rv| format!("C_Encrypt failed: CKR 0x{:08X}", rv.0))?;

    let encrypt_iv = match encrypt_mech_out.as_ref() {
        Some(CkMechanismParams::Gcm(g)) => {
            g.iv_presence.as_present().map(|b| b.expose(|x| x.to_vec())).unwrap_or_default()
        }
        _ => Vec::new(),
    };

    assert_eq!(ciphertext.len(), plaintext.len() + 16, "GCM ciphertext = plaintext + tag");
    assert!(!init_iv.is_empty() || !encrypt_iv.is_empty(), "patched SoftHSM2 must surface IV");

    // The two IV reports (init-time and encrypt-time) must agree
    // when both are non-empty — they describe the same operation.
    if !init_iv.is_empty() && !encrypt_iv.is_empty() {
        assert_eq!(init_iv, encrypt_iv, "EncryptInit and Encrypt IVs must match");
    }

    let iv = if !encrypt_iv.is_empty() { encrypt_iv } else { init_iv };
    assert_eq!(iv.len(), 12, "GCM IV must be 12 bytes");
    assert_ne!(iv, vec![0u8; 12], "patched SoftHSM2 must generate a non-zero IV");

    let decrypt_mech = CkMechanism {
        mechanism_type: CkMechanismType::AES_GCM,
        params: Some(CkMechanismParams::Gcm(GcmParams {
            iv_bits: 96,
            iv_buffer_len: iv.len() as u64,
            tag_bits: 128,
            iv_presence: PointerBytes::from_legacy(&iv, false),
            aad_presence: PointerBytes::from_legacy(&[], false),
        })),
    };
    client
        .decrypt_init(session, &decrypt_mech, key_handle)
        .await
        .map_err(|rv| format!("C_DecryptInit failed: CKR 0x{:08X}", rv.0))?;
    let recovered = client
        .decrypt(session, &ciphertext)
        .await
        .map_err(|rv| format!("C_Decrypt failed: CKR 0x{:08X}", rv.0))?;
    recovered.expose(|bytes| {
        assert_eq!(bytes, &plaintext[..], "returned IV must decrypt the ciphertext")
    });

    Ok(())
}

/// Strict PKCS#11 convention: `ulIvLen = 0`, `ulIvBits = 96`, pIv
/// points at a 12-byte buffer.  The patched SoftHSM2 also supports
/// this shape and writes back through the same path.
#[tokio::test]
#[ignore] // requires patched SoftHSM2
async fn aes_gcm_strict_convention_iv_round_trip() -> Result<(), String> {
    let lib = require_patched_lib();
    let fixture = ProviderFixture::soft_hsm_with_module(Some(lib)).await?;
    let harness = DaemonHarness::start(&fixture).await?;
    let mut client = initialized_client(harness.endpoint()).await?;
    let slot = find_token_slot(&mut client).await?;
    let session = open_user_session(&mut client, slot, &fixture.user_pin, true).await?;

    let key_handle = generate_aes_session_key(&mut client, session, 16).await?;

    let mech = CkMechanism {
        mechanism_type: CkMechanismType::AES_GCM,
        params: Some(CkMechanismParams::Gcm(GcmParams {
            iv_bits: 96,
            iv_buffer_len: 12,
            tag_bits: 128,
            iv_presence: PointerBytes::from_legacy(&[], false),
            aad_presence: PointerBytes::from_legacy(&[], false),
        })),
    };
    let init_out = client
        .encrypt_init(session, &mech, key_handle)
        .await
        .map_err(|rv| format!("C_EncryptInit failed: CKR 0x{:08X}", rv.0))?;

    let iv = match init_out.as_ref() {
        Some(CkMechanismParams::Gcm(g)) => {
            g.iv_presence.as_present().map(|b| b.expose(|x| x.to_vec())).unwrap_or_default()
        }
        _ => Vec::new(),
    };
    assert_eq!(iv.len(), 12, "strict-convention IV writeback must be 12 bytes");
    assert_ne!(iv, vec![0u8; 12]);

    Ok(())
}

async fn generate_aes_session_key(
    client: &mut pkcs11_proxy_ng_client::Pkcs11Client,
    session: pkcs11_proxy_ng_types::CkSessionHandle,
    key_len: u32,
) -> Result<CkObjectHandle, String> {
    let mech = CkMechanism { mechanism_type: CkMechanismType::AES_KEY_GEN, params: None };
    let template = vec![
        CkAttribute {
            attr_type: CkAttributeType::CLASS,
            value: Some(CkAttributeValue::Ulong(CkObjectClass::SECRET_KEY.0)),
        },
        CkAttribute {
            attr_type: CkAttributeType::KEY_TYPE,
            value: Some(CkAttributeValue::Ulong(CkKeyType::AES.0)),
        },
        CkAttribute {
            attr_type: CkAttributeType::VALUE_LEN,
            value: Some(CkAttributeValue::Ulong(u64::from(key_len))),
        },
        CkAttribute {
            attr_type: CkAttributeType::ENCRYPT,
            value: Some(CkAttributeValue::Bool(true)),
        },
        CkAttribute {
            attr_type: CkAttributeType::DECRYPT,
            value: Some(CkAttributeValue::Bool(true)),
        },
        CkAttribute {
            attr_type: CkAttributeType::TOKEN,
            value: Some(CkAttributeValue::Bool(false)),
        },
    ];
    client
        .generate_key(session, &mech, Some(&template))
        .await
        .map_err(|rv| format!("C_GenerateKey(AES-{}) failed: CKR 0x{:08X}", key_len * 8, rv.0))
}
