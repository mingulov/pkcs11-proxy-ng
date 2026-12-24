//! A call with a destroyed or unknown object must return what the provider
//! returns for it.

mod support;

use pkcs11_proxy_ng_types::*;
use support::{
    DaemonHarness, ProviderFixture, SkipReason, find_token_slot, initialized_client,
    open_user_session, softhsm2_present,
};

const CKO_SECRET_KEY: u64 = 4;
const CKK_AES: u64 = 0x1f;

fn attribute(attr_type: CkAttributeType, value: CkAttributeValue) -> CkAttribute {
    CkAttribute { attr_type, value: Some(value) }
}

fn aes_key(value: Option<&[u8]>) -> Vec<CkAttribute> {
    let mut template = vec![
        attribute(CkAttributeType::CLASS, CkAttributeValue::Ulong(CKO_SECRET_KEY)),
        attribute(CkAttributeType::KEY_TYPE, CkAttributeValue::Ulong(CKK_AES)),
        attribute(CkAttributeType::TOKEN, CkAttributeValue::Bool(false)),
    ];
    if let Some(value) = value {
        template.push(attribute(CkAttributeType::VALUE, CkAttributeValue::Bytes(value.into())));
        for usage in [
            CkAttributeType::ENCRYPT,
            CkAttributeType::DECRYPT,
            CkAttributeType::WRAP,
            CkAttributeType::UNWRAP,
            CkAttributeType::EXTRACTABLE,
        ] {
            template.push(attribute(usage, CkAttributeValue::Bool(true)));
        }
    }
    template
}

#[tokio::test]
async fn calls_return_the_providers_error_for_a_missing_object() {
    if !softhsm2_present() {
        record_skip!(SkipReason::ProviderMissing("SoftHSM2"));
        return;
    }
    let fixture = ProviderFixture::soft_hsm().await.unwrap();
    let daemon = DaemonHarness::start(&fixture).await.unwrap();
    let mut client = initialized_client(daemon.endpoint()).await.unwrap();
    let slot = find_token_slot(&mut client).await.unwrap();
    let session = open_user_session(&mut client, slot, &fixture.user_pin, true).await.unwrap();

    let template = aes_key(Some(&[7; 16]));
    let good = client.create_object(session, Some(&template)).await.unwrap();
    let destroyed = client.create_object(session, Some(&template)).await.unwrap();
    client.destroy_object(session, destroyed).await.unwrap();

    let cbc = CkMechanism {
        mechanism_type: CkMechanismType::AES_CBC,
        params: Some(CkMechanismParams::Iv(IvParams { iv: vec![0; 16] })),
    };
    let key_wrap = CkMechanism { mechanism_type: CkMechanismType::AES_KEY_WRAP, params: None };
    let derive = CkMechanism {
        mechanism_type: CkMechanismType::AES_ECB_ENCRYPT_DATA,
        params: Some(CkMechanismParams::KeyDerivationString(KeyDerivationStringData {
            data_presence: PointerBytes::Present(vec![1; 16].into()),
        })),
    };
    let new_key = aes_key(None);
    let wrapped = [0u8; 24];

    // The expected values are what SoftHSM2 returns when called directly.
    for key in [destroyed, CkObjectHandle(9_999_999)] {
        let rv = client.encrypt_init(session, &cbc, key).await.map(drop);
        assert_eq!(rv, Err(CkRv::OBJECT_HANDLE_INVALID), "C_EncryptInit {key:?}");
        let rv = client.decrypt_init(session, &cbc, key).await.map(drop);
        assert_eq!(rv, Err(CkRv::OBJECT_HANDLE_INVALID), "C_DecryptInit {key:?}");
        let rv = client.wrap_key(session, &key_wrap, key, good).await.map(drop);
        assert_eq!(rv, Err(CkRv::WRAPPING_KEY_HANDLE_INVALID), "C_WrapKey with {key:?}");
        let rv = client.wrap_key(session, &key_wrap, good, key).await.map(drop);
        assert_eq!(rv, Err(CkRv::KEY_HANDLE_INVALID), "C_WrapKey of {key:?}");
        let rv = client
            .unwrap_key(session, &key_wrap, key, CkInBuf::Bytes(&wrapped), Some(&new_key))
            .await
            .map(drop);
        assert_eq!(rv, Err(CkRv::UNWRAPPING_KEY_HANDLE_INVALID), "C_UnwrapKey {key:?}");
        let rv = client.derive_key(session, &derive, key, Some(&new_key)).await.map(drop);
        assert_eq!(rv, Err(CkRv::OBJECT_HANDLE_INVALID), "C_DeriveKey {key:?}");
        // SoftHSM2 checks the template pointer first.
        let rv = client.copy_object(session, key, None).await.map(drop);
        assert_eq!(rv, Err(CkRv::ARGUMENTS_BAD), "C_CopyObject {key:?}");
        let rv = client.destroy_object(session, key).await;
        assert_eq!(rv, Err(CkRv::OBJECT_HANDLE_INVALID), "C_DestroyObject {key:?}");
    }
}
