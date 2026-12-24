//! Objects of different slots that have the same number.
//!
//! PKCS#11 object handles are only unique within a slot. NSS softokn counts from
//! 1 in each slot.

mod support;

use pkcs11_proxy_ng_types::*;
use support::{DaemonHarness, ProviderFixture, initialized_client};

const CKO_SECRET_KEY: u64 = 4;
const CKK_AES: u64 = 0x1f;

fn aes_key(value: [u8; 16]) -> Vec<CkAttribute> {
    let attribute = |attr_type, value| CkAttribute { attr_type, value: Some(value) };
    vec![
        attribute(CkAttributeType::CLASS, CkAttributeValue::Ulong(CKO_SECRET_KEY)),
        attribute(CkAttributeType::KEY_TYPE, CkAttributeValue::Ulong(CKK_AES)),
        attribute(CkAttributeType::TOKEN, CkAttributeValue::Bool(false)),
        attribute(CkAttributeType::PRIVATE, CkAttributeValue::Bool(false)),
        attribute(CkAttributeType::ENCRYPT, CkAttributeValue::Bool(true)),
        attribute(CkAttributeType::VALUE, CkAttributeValue::Bytes(value[..].into())),
    ]
}

#[tokio::test]
#[ignore] // requires NSS softokn
async fn objects_with_the_same_number_in_two_slots_stay_apart() {
    let fixture = ProviderFixture::nss_softokn().await.unwrap();
    let daemon = DaemonHarness::start(&fixture).await.unwrap();
    let mut client = initialized_client(daemon.endpoint()).await.unwrap();
    let slots = client.get_slot_list(false).await.unwrap();
    assert!(slots.len() >= 2, "NSS has a crypto slot and a key slot");

    let ecb = CkMechanism { mechanism_type: CkMechanismType::AES_ECB, params: None };
    let flags = CkSessionFlags::RW_SESSION | CkSessionFlags::SERIAL_SESSION;
    let first_slot = client.open_session(slots[0], flags).await.unwrap();
    let second_slot = client.open_session(slots[1], flags).await.unwrap();
    // The first object in each slot: both have the number 1 in NSS.
    let first = client.create_object(first_slot, Some(&aes_key([1; 16]))).await.unwrap();
    let second = client.create_object(second_slot, Some(&aes_key([2; 16]))).await.unwrap();
    assert_ne!(first, second, "the client must be able to tell the objects apart");

    // A handle of the first slot must not reach the object of the second.
    let rv = client.encrypt_init(second_slot, &ecb, first).await.map(drop);
    assert_eq!(rv, Err(CkRv::KEY_HANDLE_INVALID));
    let rv = client.destroy_object(second_slot, first).await;
    assert_eq!(rv, Err(CkRv::OBJECT_HANDLE_INVALID));

    client.destroy_object(first_slot, first).await.unwrap();
    client.encrypt_init(second_slot, &ecb, second).await.expect("the other key still exists");
}
