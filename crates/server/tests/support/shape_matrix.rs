//! Representative full-stack case per [`CkMechanismParams`] variant (W1-L9-09).
//!
//! The sample parameter values below are adapted from the proto round-trip
//! tests (`crates/proto/src/convert/mechanism/tests.rs`); each case pairs one
//! shape with a representative mechanism ID (per
//! `crates/types/src/mechanism_params_default.toml` or the vendor examples,
//! noted per case) and a key hint for the live-backend driver in
//! `parameterized_mechanism_test.rs`.
//!
//! Exhaustiveness is fail-closed: [`variant_name`] matches exhaustively over
//! [`CkMechanismParams`], so adding a variant breaks compilation until this
//! table covers it, and the driver asserts the table length equals
//! [`EXPECTED_SHAPE_COUNT`].

use pkcs11_proxy_ng_types::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapeKeyHint {
    Aes,
    GenericSecret,
    RsaPrivate,
    RsaPublic,
    EcPrivate,
}

pub struct ShapeCase {
    pub variant: &'static str,
    pub mechanism: CkMechanism,
    pub key: ShapeKeyHint,
}

/// Number of [`CkMechanismParams`] variants (tracks the OASIS inventory
/// `mechanism_parameter_shape_count`, currently 82).
pub const EXPECTED_SHAPE_COUNT: usize = 82;

pub fn all_shape_cases() -> Vec<ShapeCase> {
    vec![
        // RsaPkcsPss.
        ShapeCase {
            variant: "RsaPkcsPss",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::RSA_PKCS_PSS,
                params: Some(CkMechanismParams::RsaPkcsPss(RsaPkcsPssParams {
                    hash_alg: CkMechanismType::SHA256,
                    mgf: CkMgf(1),
                    salt_len: 32,
                })),
            },
            key: ShapeKeyHint::RsaPrivate,
        },
        // RsaPkcsOaep.
        ShapeCase {
            variant: "RsaPkcsOaep",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::RSA_PKCS_OAEP,
                params: Some(CkMechanismParams::RsaPkcsOaep(RsaPkcsOaepParams {
                    hash_alg: CkMechanismType::SHA256,
                    mgf: CkMgf(1),
                    source: CkOaepSource(1),
                    source_data_presence: PointerBytes::from_legacy(&[1, 2, 3], false),
                })),
            },
            key: ShapeKeyHint::RsaPublic,
        },
        // Gcm.
        ShapeCase {
            variant: "Gcm",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::AES_GCM,
                params: Some(CkMechanismParams::Gcm(GcmParams {
                    iv_bits: 96,
                    iv_buffer_len: 12,
                    tag_bits: 128,
                    iv_presence: PointerBytes::from_legacy(&[0u8; 12], false),
                    aad_presence: PointerBytes::from_legacy(&[0xAA, 0xBB], false),
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // Ecdh1Derive.
        ShapeCase {
            variant: "Ecdh1Derive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::ECDH1_DERIVE,
                params: Some(CkMechanismParams::Ecdh1Derive(Ecdh1DeriveParams {
                    kdf: CkKdf(2),
                    shared_data_presence: PointerBytes::present_copy(&[0x01, 0x02, 0x03]),
                    public_data_presence: PointerBytes::present_copy(&[0x04; 65]),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // Iv.
        ShapeCase {
            variant: "Iv",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::AES_CBC,
                params: Some(CkMechanismParams::Iv(IvParams { iv: vec![0x01; 16] })),
            },
            key: ShapeKeyHint::Aes,
        },
        // Rc5: CKM_RC5_ECB per default registry.
        ShapeCase {
            variant: "Rc5",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x0331),
                params: Some(CkMechanismParams::Rc5(Rc5Params { word_size: 4, rounds: 12 })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Rc5MacGeneral: CKM_RC5_MAC_GENERAL per default registry.
        ShapeCase {
            variant: "Rc5MacGeneral",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x0334),
                params: Some(CkMechanismParams::Rc5MacGeneral(Rc5MacGeneralParams {
                    word_size: 4,
                    rounds: 12,
                    mac_length: 16,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Rc2MacGeneral: CKM_RC2_MAC_GENERAL per default registry.
        ShapeCase {
            variant: "Rc2MacGeneral",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x0104),
                params: Some(CkMechanismParams::Rc2MacGeneral(Rc2MacGeneralParams {
                    effective_bits: 128,
                    mac_length: 8,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Xeddsa.
        ShapeCase {
            variant: "Xeddsa",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::XEDDSA,
                params: Some(CkMechanismParams::Xeddsa(XeddsaParams {
                    hash: CkMechanismType(0x250),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // TlsMac.
        ShapeCase {
            variant: "TlsMac",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::TLS_MAC,
                params: Some(CkMechanismParams::TlsMac(TlsMacParams {
                    prf_hash_mechanism: CkMechanismType(0x250),
                    mac_length: 32,
                    server_or_client: 1,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // AesCtr.
        ShapeCase {
            variant: "AesCtr",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::AES_CTR,
                params: Some(CkMechanismParams::AesCtr(AesCtrParams {
                    counter_bits: 128,
                    cb: vec![0x01; 16],
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // CamelliaCtr: CKM_CAMELLIA_CTR per default registry.
        ShapeCase {
            variant: "CamelliaCtr",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x0558),
                params: Some(CkMechanismParams::CamelliaCtr(CamelliaCtrParams {
                    counter_bits: 64,
                    cb: vec![0xAB; 16],
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // Rc2Cbc: CKM_RC2_CBC per default registry.
        ShapeCase {
            variant: "Rc2Cbc",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x0102),
                params: Some(CkMechanismParams::Rc2Cbc(Rc2CbcParams {
                    effective_bits: 64,
                    iv: vec![0x11; 8],
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Rc5Cbc: CKM_RC5_CBC per default registry.
        ShapeCase {
            variant: "Rc5Cbc",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x0332),
                params: Some(CkMechanismParams::Rc5Cbc(Rc5CbcParams {
                    word_size: 4,
                    rounds: 16,
                    iv_presence: PointerBytes::present_copy(&[0xCC; 8]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // AesCbcEncryptData.
        ShapeCase {
            variant: "AesCbcEncryptData",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::AES_CBC_ENCRYPT_DATA,
                params: Some(CkMechanismParams::AesCbcEncryptData(AesCbcEncryptDataParams {
                    iv: vec![0x01; 16],
                    data_presence: PointerBytes::present_copy(&[0xDE, 0xAD, 0xBE, 0xEF]),
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // DesCbcEncryptData.
        ShapeCase {
            variant: "DesCbcEncryptData",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::DES_CBC_ENCRYPT_DATA,
                params: Some(CkMechanismParams::DesCbcEncryptData(DesCbcEncryptDataParams {
                    iv: vec![0xAA; 8],
                    data_presence: PointerBytes::present_copy(&[0x01, 0x02, 0x03]),
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // AriaCbcEncryptData.
        ShapeCase {
            variant: "AriaCbcEncryptData",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::ARIA_CBC_ENCRYPT_DATA,
                params: Some(CkMechanismParams::AriaCbcEncryptData(AriaCbcEncryptDataParams {
                    iv: vec![0xBB; 16],
                    data_presence: PointerBytes::present_copy(&[0x10; 32]),
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // CamelliaCbcEncryptData.
        ShapeCase {
            variant: "CamelliaCbcEncryptData",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::CAMELLIA_CBC_ENCRYPT_DATA,
                params: Some(CkMechanismParams::CamelliaCbcEncryptData(
                    CamelliaCbcEncryptDataParams {
                        iv: vec![0xCC; 16],
                        data_presence: PointerBytes::present_copy(&[0x20; 48]),
                    },
                )),
            },
            key: ShapeKeyHint::Aes,
        },
        // SeedCbcEncryptData.
        ShapeCase {
            variant: "SeedCbcEncryptData",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::SEED_CBC_ENCRYPT_DATA,
                params: Some(CkMechanismParams::SeedCbcEncryptData(SeedCbcEncryptDataParams {
                    iv: vec![0xDD; 16],
                    data_presence: PointerBytes::present_copy(&[]),
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // Ccm.
        ShapeCase {
            variant: "Ccm",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::AES_CCM,
                params: Some(CkMechanismParams::Ccm(CcmParams {
                    data_len: 256,
                    mac_len: 16,
                    nonce_presence: PointerBytes::from_legacy(&[0x01; 12], false),
                    aad_presence: PointerBytes::from_legacy(&[0xAA, 0xBB], false),
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // ChaCha20.
        ShapeCase {
            variant: "ChaCha20",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::CHACHA20,
                params: Some(CkMechanismParams::ChaCha20(ChaCha20Params {
                    block_counter_bits: 32,
                    nonce_bits: 96,
                    block_counter_presence: PointerBytes::present_copy(&[0x00; 4]),
                    nonce_presence: PointerBytes::present_copy(&[0x01; 12]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Salsa20.
        ShapeCase {
            variant: "Salsa20",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::SALSA20,
                params: Some(CkMechanismParams::Salsa20(Salsa20Params {
                    nonce_bits: 64,
                    block_counter_presence: PointerBytes::present_copy(&[0x00; 8]),
                    nonce_presence: PointerBytes::present_copy(&[0x02; 8]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Salsa20ChaCha20Poly1305.
        ShapeCase {
            variant: "Salsa20ChaCha20Poly1305",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::CHACHA20_POLY1305,
                params: Some(CkMechanismParams::Salsa20ChaCha20Poly1305(
                    Salsa20ChaCha20Poly1305Params {
                        nonce_presence: PointerBytes::present_copy(&[0x03; 12]),
                        aad_presence: PointerBytes::present_copy(&[0x04; 20]),
                    },
                )),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // GcmWrap: representative v3.2 CKM_AES_GCM_KDP id; provider support decides.
        ShapeCase {
            variant: "GcmWrap",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x1096),
                params: Some(CkMechanismParams::GcmWrap(GcmWrapParams {
                    iv_fixed_bits: 32,
                    iv_generator: CkGeneratorFunction(1),
                    tag_bits: 128,
                    iv_presence: PointerBytes::present_copy(&[0x01; 12]),
                    aad_presence: PointerBytes::present_copy(&[0xAA]),
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // CcmWrap: representative v3.2 CKM_AES_CCM_KDP id; provider support decides.
        ShapeCase {
            variant: "CcmWrap",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x1097),
                params: Some(CkMechanismParams::CcmWrap(CcmWrapParams {
                    data_len: 1024,
                    nonce_fixed_bits: 24,
                    nonce_generator: CkGeneratorFunction(2),
                    mac_len: 8,
                    nonce_presence: PointerBytes::present_copy(&[0x02; 7]),
                    aad_presence: PointerBytes::present_copy(&[0xBB, 0xCC]),
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // Ecdh2Derive: cofactor derive accepts ECDH2 params.
        ShapeCase {
            variant: "Ecdh2Derive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::ECDH1_COFACTOR_DERIVE,
                params: Some(CkMechanismParams::Ecdh2Derive(Ecdh2DeriveParams {
                    kdf: CkKdf(2),
                    private_data_len: 32,
                    private_data_handle: CkObjectHandle(0x1234),
                    shared_data_presence: PointerBytes::present_copy(&[0x01, 0x02]),
                    public_data_presence: PointerBytes::present_copy(&[0x04; 65]),
                    public_data2_presence: PointerBytes::present_copy(&[0x04; 65]),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // EcmqvDerive.
        ShapeCase {
            variant: "EcmqvDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::ECMQV_DERIVE,
                params: Some(CkMechanismParams::EcmqvDerive(EcmqvDeriveParams {
                    kdf: CkKdf(3),
                    private_data_len: 16,
                    private_data_handle: CkObjectHandle(0xABCD),
                    public_key_handle: CkObjectHandle(0xDEAD),
                    shared_data_presence: PointerBytes::present_copy(&[0xAA]),
                    public_data_presence: PointerBytes::present_copy(&[0x04; 33]),
                    public_data2_presence: PointerBytes::present_copy(&[0x04; 33]),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // X942Dh1Derive.
        ShapeCase {
            variant: "X942Dh1Derive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::X9_42_DH_DERIVE,
                params: Some(CkMechanismParams::X942Dh1Derive(X942Dh1DeriveParams {
                    kdf: CkKdf(1),
                    other_info_presence: PointerBytes::present_copy(&[0x10, 0x20]),
                    public_data_presence: PointerBytes::present_copy(&[0x55; 128]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // X942Dh2Derive.
        ShapeCase {
            variant: "X942Dh2Derive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::X9_42_DH_HYBRID_DERIVE,
                params: Some(CkMechanismParams::X942Dh2Derive(X942Dh2DeriveParams {
                    kdf: CkKdf(2),
                    private_data_len: 64,
                    private_data_handle: CkObjectHandle(42),
                    other_info_presence: PointerBytes::present_copy(&[]),
                    public_data_presence: PointerBytes::present_copy(&[0x55; 128]),
                    public_data2_presence: PointerBytes::present_copy(&[0x66; 128]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // X942MqvDerive.
        ShapeCase {
            variant: "X942MqvDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::X9_42_MQV_DERIVE,
                params: Some(CkMechanismParams::X942MqvDerive(X942MqvDeriveParams {
                    kdf: CkKdf(3),
                    private_data_len: 32,
                    private_data_handle: CkObjectHandle(100),
                    public_key_handle: CkObjectHandle(200),
                    other_info_presence: PointerBytes::present_copy(&[0xFF]),
                    public_data_presence: PointerBytes::present_copy(&[0x11; 64]),
                    public_data2_presence: PointerBytes::present_copy(&[0x22; 64]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Hkdf.
        ShapeCase {
            variant: "Hkdf",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::HKDF_DERIVE,
                params: Some(CkMechanismParams::Hkdf(HkdfParams {
                    extract: true,
                    expand: true,
                    prf_hash_mechanism: CkMechanismType::SHA256,
                    salt_type: 1,
                    salt_key_handle: CkObjectHandle(0),
                    salt_presence: PointerBytes::present_copy(&[0xAA; 32]),
                    info_presence: PointerBytes::present_copy(&[0xBB; 16]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Eddsa.
        ShapeCase {
            variant: "Eddsa",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::EDDSA,
                params: Some(CkMechanismParams::Eddsa(EddsaParams {
                    ph_flag: true,
                    context_data_presence: PointerBytes::present_copy(&[0x01, 0x02, 0x03]),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // Gostr3410Derive.
        ShapeCase {
            variant: "Gostr3410Derive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::GOSTR3410_DERIVE,
                params: Some(CkMechanismParams::Gostr3410Derive(Gostr3410DeriveParams {
                    kdf: CkKdf(1),
                    public_data_presence: PointerBytes::present_copy(&[0xCC; 64]),
                    ukm_presence: PointerBytes::present_copy(&[0xDD; 8]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // KeaDerive: CKM_KEA_KEY_DERIVE per default registry.
        ShapeCase {
            variant: "KeaDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x1011),
                params: Some(CkMechanismParams::KeaDerive(KeaDeriveParams {
                    is_sender: true,
                    random_a_presence: PointerBytes::present_copy(&[0x11; 128]),
                    random_b_presence: PointerBytes::present_copy(&[0x22; 128]),
                    public_data_presence: PointerBytes::present_copy(&[0x33; 128]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // EcdhAesKeyWrap.
        ShapeCase {
            variant: "EcdhAesKeyWrap",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::ECDH_AES_KEY_WRAP,
                params: Some(CkMechanismParams::EcdhAesKeyWrap(EcdhAesKeyWrapParams {
                    aes_key_bits: 256,
                    kdf: CkKdf(2),
                    shared_data_presence: PointerBytes::present_copy(&[0xAA, 0xBB]),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // RsaAesKeyWrap.
        ShapeCase {
            variant: "RsaAesKeyWrap",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::RSA_AES_KEY_WRAP,
                params: Some(CkMechanismParams::RsaAesKeyWrap(RsaAesKeyWrapParams {
                    aes_key_bits: 128,
                    oaep_params: RsaPkcsOaepParams {
                        hash_alg: CkMechanismType::SHA256,
                        mgf: CkMgf(1),
                        source: CkOaepSource(1),
                        source_data_presence: PointerBytes::from_legacy(&[0x01, 0x02], false),
                    },
                })),
            },
            key: ShapeKeyHint::RsaPrivate,
        },
        // Gostr3410KeyWrap.
        ShapeCase {
            variant: "Gostr3410KeyWrap",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::GOSTR3410_KEY_WRAP,
                params: Some(CkMechanismParams::Gostr3410KeyWrap(Gostr3410KeyWrapParams {
                    wrap_oid_presence: PointerBytes::present_copy(&[0x06, 0x07, 0x2A]),
                    ukm_presence: PointerBytes::present_copy(&[0xEE; 8]),
                    key_handle: CkObjectHandle(0xBEEF),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // KeyWrapSetOaep: CKM_KEY_WRAP_SET_OAEP per default registry.
        ShapeCase {
            variant: "KeyWrapSetOaep",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x0401),
                params: Some(CkMechanismParams::KeyWrapSetOaep(KeyWrapSetOaepParams {
                    bc: 42,
                    x_presence: PointerBytes::present_copy(&[0xFF; 8]),
                })),
            },
            key: ShapeKeyHint::RsaPublic,
        },
        // Pbe.
        ShapeCase {
            variant: "Pbe",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::PBE_SHA1_DES3_EDE_CBC,
                params: Some(CkMechanismParams::Pbe(PbeParams {
                    iteration: 10000,
                    init_vector_presence: PointerBytes::present_copy(&[0x01; 16]),
                    password_presence: PointerBytes::present_copy(&[0x70, 0x61, 0x73, 0x73]),
                    salt_presence: PointerBytes::present_copy(&[0xAA; 16]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Pkcs5Pbkd2.
        ShapeCase {
            variant: "Pkcs5Pbkd2",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::PKCS5_PBKD2,
                params: Some(CkMechanismParams::Pkcs5Pbkd2(Pkcs5Pbkd2Params {
                    salt_source: CkPbkdf2SaltSource(1),
                    iterations: 600000,
                    prf: CkPbkdf2Prf(2),
                    salt_source_data_presence: PointerBytes::present_copy(&[0xBB; 16]),
                    prf_data_presence: PointerBytes::present_copy(&[]),
                    password_presence: PointerBytes::present_copy(&[
                        0x73, 0x65, 0x63, 0x72, 0x65, 0x74,
                    ]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // TlsPrf.
        ShapeCase {
            variant: "TlsPrf",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::TLS_PRF,
                params: Some(CkMechanismParams::TlsPrf(TlsPrfParams {
                    seed_presence: PointerBytes::present_copy(&[0x01; 32]),
                    label_presence: PointerBytes::present_copy(&[0x6D, 0x61, 0x73, 0x74]),
                    output_len: 48,
                    output: Vec::new().into(),
                    output_is_null: false,
                    output_len_is_null: false,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // TlsKdf.
        ShapeCase {
            variant: "TlsKdf",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::TLS_KDF,
                params: Some(CkMechanismParams::TlsKdf(TlsKdfParams {
                    prf_mechanism: CkMechanismType(0x250),
                    label_presence: PointerBytes::present_copy(&[0x6B, 0x65, 0x79]),
                    random_info: SslRandomData {
                        client_random_presence: PointerBytes::present_copy(&[0xAA; 32]),
                        server_random_presence: PointerBytes::present_copy(&[0xBB; 32]),
                    },
                    context_data_presence: PointerBytes::present_copy(&[0xCC; 16]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Ssl3MasterKeyDerive.
        ShapeCase {
            variant: "Ssl3MasterKeyDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::SSL3_MASTER_KEY_DERIVE,
                params: Some(CkMechanismParams::Ssl3MasterKeyDerive(Ssl3MasterKeyDeriveParams {
                    random_info: SslRandomData {
                        client_random_presence: PointerBytes::present_copy(&[0x11; 32]),
                        server_random_presence: PointerBytes::present_copy(&[0x22; 32]),
                    },
                    version_major: 3,
                    version_minor: 0,
                    version_is_null: false,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Tls12MasterKeyDerive.
        ShapeCase {
            variant: "Tls12MasterKeyDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::TLS12_MASTER_KEY_DERIVE,
                params: Some(CkMechanismParams::Tls12MasterKeyDerive(Tls12MasterKeyDeriveParams {
                    random_info: SslRandomData {
                        client_random_presence: PointerBytes::present_copy(&[0x33; 32]),
                        server_random_presence: PointerBytes::present_copy(&[0x44; 32]),
                    },
                    version_major: 3,
                    version_minor: 3,
                    version_is_null: false,
                    prf_hash_mechanism: CkMechanismType(0x250),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Tls12ExtendedMasterKeyDerive.
        ShapeCase {
            variant: "Tls12ExtendedMasterKeyDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::TLS12_EXTENDED_MASTER_KEY_DERIVE,
                params: Some(CkMechanismParams::Tls12ExtendedMasterKeyDerive(
                    Tls12ExtendedMasterKeyDeriveParams {
                        prf_hash_mechanism: CkMechanismType(0x260),
                        session_hash_presence: PointerBytes::present_copy(&[0x55; 48]),
                        version_major: 3,
                        version_minor: 3,
                        version_is_null: false,
                    },
                )),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Ssl3KeyMat.
        ShapeCase {
            variant: "Ssl3KeyMat",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::SSL3_KEY_AND_MAC_DERIVE,
                params: Some(CkMechanismParams::Ssl3KeyMat(Ssl3KeyMatParams {
                    mac_size_bits: 160,
                    key_size_bits: 128,
                    iv_size_bits: 128,
                    is_export: false,
                    random_info: SslRandomData {
                        client_random_presence: PointerBytes::present_copy(&[0x66; 32]),
                        server_random_presence: PointerBytes::present_copy(&[0x77; 32]),
                    },
                    prf_hash_mechanism: CkMechanismType(0x250),
                    client_mac_secret_handle: CkObjectHandle(101),
                    server_mac_secret_handle: CkObjectHandle(102),
                    client_key_handle: CkObjectHandle(201),
                    server_key_handle: CkObjectHandle(202),
                    client_iv_presence: PointerBytes::present_copy(&[0xA1; 16]),
                    server_iv_presence: PointerBytes::present_copy(&[0xB1; 16]),
                    returned_key_material_is_null: false,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // WtlsMasterKeyDerive.
        ShapeCase {
            variant: "WtlsMasterKeyDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::WTLS_MASTER_KEY_DERIVE,
                params: Some(CkMechanismParams::WtlsMasterKeyDerive(WtlsMasterKeyDeriveParams {
                    digest_mechanism: CkMechanismType(0x250),
                    random_info: WtlsRandomData {
                        client_random_presence: PointerBytes::present_copy(&[0x88; 16]),
                        server_random_presence: PointerBytes::present_copy(&[0x99; 16]),
                    },
                    version: 1,
                    version_is_null: false,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // WtlsPrf.
        ShapeCase {
            variant: "WtlsPrf",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::WTLS_PRF,
                params: Some(CkMechanismParams::WtlsPrf(WtlsPrfParams {
                    digest_mechanism: CkMechanismType(0x260),
                    seed_presence: PointerBytes::present_copy(&[0xAA; 20]),
                    label_presence: PointerBytes::present_copy(&[0xBB; 10]),
                    output_len: 32,
                    output: Vec::new().into(),
                    output_is_null: false,
                    output_len_is_null: false,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // WtlsKeyMat.
        ShapeCase {
            variant: "WtlsKeyMat",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::WTLS_SERVER_KEY_AND_MAC_DERIVE,
                params: Some(CkMechanismParams::WtlsKeyMat(WtlsKeyMatParams {
                    digest_mechanism: CkMechanismType(0x250),
                    mac_size_bits: 160,
                    key_size_bits: 128,
                    iv_size_bits: 64,
                    sequence_number: 42,
                    is_export: true,
                    random_info: WtlsRandomData {
                        client_random_presence: PointerBytes::present_copy(&[0xCC; 16]),
                        server_random_presence: PointerBytes::present_copy(&[0xDD; 16]),
                    },
                    mac_secret_handle: CkObjectHandle(101),
                    key_handle: CkObjectHandle(202),
                    iv_presence: PointerBytes::present_copy(&[0xA1; 8]),
                    returned_key_material_is_null: false,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // IkePrfDerive.
        ShapeCase {
            variant: "IkePrfDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::IKE_PRF_DERIVE,
                params: Some(CkMechanismParams::IkePrfDerive(IkePrfDeriveParams {
                    prf_mechanism: CkMechanismType(0x250),
                    data_as_key: true,
                    rekey: false,
                    ni_presence: PointerBytes::present_copy(&[0x01; 32]),
                    nr_presence: PointerBytes::present_copy(&[0x02; 32]),
                    new_key_handle: CkObjectHandle(0x1234),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Ike1PrfDerive.
        ShapeCase {
            variant: "Ike1PrfDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::IKE1_PRF_DERIVE,
                params: Some(CkMechanismParams::Ike1PrfDerive(Ike1PrfDeriveParams {
                    prf_mechanism: CkMechanismType(0x260),
                    has_prev_key: true,
                    keygxy_handle: CkObjectHandle(0xAAAA),
                    prev_key_handle: CkObjectHandle(0xBBBB),
                    ckyi_presence: PointerBytes::present_copy(&[0x11; 8]),
                    ckyr_presence: PointerBytes::present_copy(&[0x22; 8]),
                    key_number: 3,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Ike1ExtendedDerive.
        ShapeCase {
            variant: "Ike1ExtendedDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::IKE1_EXTENDED_DERIVE,
                params: Some(CkMechanismParams::Ike1ExtendedDerive(Ike1ExtendedDeriveParams {
                    prf_mechanism: CkMechanismType(0x270),
                    has_keygxy: true,
                    keygxy_handle: CkObjectHandle(0xCCCC),
                    extra_data_presence: PointerBytes::present_copy(&[0x33; 64]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Ike2PrfPlusDerive.
        ShapeCase {
            variant: "Ike2PrfPlusDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::IKE2_PRF_PLUS_DERIVE,
                params: Some(CkMechanismParams::Ike2PrfPlusDerive(Ike2PrfPlusDeriveParams {
                    prf_mechanism: CkMechanismType(0x250),
                    has_seed_key: true,
                    seed_key_handle: CkObjectHandle(0xDDDD),
                    seed_data_presence: PointerBytes::present_copy(&[0x44; 32]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Sp800108Kdf: CKM_SP800_108_COUNTER_KDF per default registry.
        ShapeCase {
            variant: "Sp800108Kdf",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x03AC),
                params: Some(CkMechanismParams::Sp800108Kdf(Sp800108KdfParams {
                    prf_type: CkMechanismType(0x250),
                    data_params_presence: PointerArray::present(vec![
                        PrfDataParam {
                            type_: 1,
                            value_presence: PointerBytes::present_copy(&[0xAA; 4]),
                        },
                        PrfDataParam {
                            type_: 2,
                            value_presence: PointerBytes::present_copy(&[0xBB; 8]),
                        },
                    ]),
                    additional_derived_keys_presence: PointerArray::present(vec![
                        Sp800108DerivedKey {
                            template_presence: PointerArray::present(vec![
                                CkAttribute {
                                    attr_type: CkAttributeType::LABEL,
                                    value: Some(CkAttributeValue::String(
                                        "extra-a".to_string().into(),
                                    )),
                                },
                                CkAttribute {
                                    attr_type: CkAttributeType::VALUE_LEN,
                                    value: Some(CkAttributeValue::Ulong(32)),
                                },
                            ]),
                            key_handle: CkObjectHandle(0xAA55),
                            ph_key_is_null: false,
                        },
                    ]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Sp800108FeedbackKdf: CKM_SP800_108_FEEDBACK_KDF per default registry.
        ShapeCase {
            variant: "Sp800108FeedbackKdf",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x03AD),
                params: Some(CkMechanismParams::Sp800108FeedbackKdf(Sp800108FeedbackKdfParams {
                    prf_type: CkMechanismType(0x260),
                    data_params_presence: PointerArray::present(vec![PrfDataParam {
                        type_: 3,
                        value_presence: PointerBytes::present_copy(&[0xCC; 16]),
                    }]),
                    iv_presence: PointerBytes::present_copy(&[0xDD; 16]),
                    additional_derived_keys_presence: PointerArray::present(vec![
                        Sp800108DerivedKey {
                            template_presence: PointerArray::present(vec![CkAttribute {
                                attr_type: CkAttributeType::VALUE_LEN,
                                value: Some(CkAttributeValue::Ulong(16)),
                            }]),
                            key_handle: CkObjectHandle(0xBB66),
                            ph_key_is_null: false,
                        },
                    ]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // X3dhInitiate.
        ShapeCase {
            variant: "X3dhInitiate",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::X3DH_INITIALIZE,
                params: Some(CkMechanismParams::X3dhInitiate(X3dhInitiateParams {
                    kdf: 1,
                    peer_identity_handle: CkObjectHandle(0x1111),
                    peer_prekey_handle: CkObjectHandle(0x2222),
                    prekey_signature: vec![0xAA; 64],
                    onetime_key_handle: CkObjectHandle(0x3333),
                    own_identity_handle: CkObjectHandle(0x4444),
                    own_ephemeral_handle: CkObjectHandle(0x5555),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // X3dhRespond.
        ShapeCase {
            variant: "X3dhRespond",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::X3DH_RESPOND,
                params: Some(CkMechanismParams::X3dhRespond(X3dhRespondParams {
                    kdf: 2,
                    identity_handle: CkObjectHandle(0xAAAA),
                    prekey_handle: CkObjectHandle(0xBBBB),
                    onetime_key_handle: CkObjectHandle(0xCCCC),
                    initiator_identity_handle: CkObjectHandle(0xDDDD),
                    initiator_ephemeral_handle: CkObjectHandle(0xEEEE),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // X2RatchetInitialize.
        ShapeCase {
            variant: "X2RatchetInitialize",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::X2RATCHET_INITIALIZE,
                params: Some(CkMechanismParams::X2RatchetInitialize(X2RatchetInitializeParams {
                    sk: vec![0x01; 32].into(),
                    peer_public_prekey_handle: CkObjectHandle(0x1111),
                    peer_public_identity_handle: CkObjectHandle(0x2222),
                    own_public_identity_handle: CkObjectHandle(0x3333),
                    encrypted_header: true,
                    curve: 0x0403, // CKP_EC_NIST_P256 for example
                    aead_mechanism: CkMechanismType(0x1087),
                    kdf_mechanism: CkKdf(0x0250),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // X2RatchetRespond.
        ShapeCase {
            variant: "X2RatchetRespond",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::X2RATCHET_RESPOND,
                params: Some(CkMechanismParams::X2RatchetRespond(X2RatchetRespondParams {
                    sk: vec![0x02; 32].into(),
                    own_prekey_handle: CkObjectHandle(0xAAAA),
                    initiator_identity_handle: CkObjectHandle(0xBBBB),
                    own_identity_handle: CkObjectHandle(0xCCCC),
                    encrypted_header: false,
                    curve: 0x0403,
                    aead_mechanism: CkMechanismType(0x1087),
                    kdf_mechanism: CkKdf(0x0260),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        ShapeCase {
            variant: "DsaParameterGen",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::DSA_PROBABILISTIC_PARAMETER_GEN,
                params: Some(CkMechanismParams::DsaParameterGen(DsaParameterGenParams {
                    hash: CkMechanismType::SHA256,
                    seed_presence: PointerBytes::present_copy(&[0; 32]),
                    index: 0,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // PKCS#11 3.3 draft; provider support decides.
        ShapeCase {
            variant: "Ike2PrfMultiKeyDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::IKE2_PRF_MULTI_KEY_DERIVE,
                params: Some(CkMechanismParams::Ike2PrfMultiKeyDerive(
                    Ike2PrfMultiKeyDeriveParams {
                        prf_mechanism: CkMechanismType(0x0251),
                        prf_plus: true,
                        ni_presence: PointerBytes::present_copy(&[0x01; 16]),
                        nr_presence: PointerBytes::present_copy(&[0x02; 16]),
                        key_handles_presence: PointerArray::present(vec![CkObjectHandle(0xCAFE)]),
                    },
                )),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        ShapeCase {
            variant: "Ike2PrfResumeDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::IKE2_PRF_RESUME_DERIVE,
                params: Some(CkMechanismParams::Ike2PrfResumeDerive(Ike2PrfResumeDeriveParams {
                    prf_mechanism: CkMechanismType(0x0251),
                    ni_presence: PointerBytes::present_copy(&[0x01; 16]),
                    nr_presence: PointerBytes::present_copy(&[0x02; 16]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Otp.
        ShapeCase {
            variant: "Otp",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::HOTP,
                params: Some(CkMechanismParams::Otp(OtpParams {
                    params_presence: PointerArray::present(vec![
                        OtpParam {
                            type_: 1,
                            value_presence: PointerBytes::present_copy(&[0x01; 6]),
                        },
                        OtpParam {
                            type_: 2,
                            value_presence: PointerBytes::present_copy(&[0x02; 4]),
                        },
                    ]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Kip.
        ShapeCase {
            variant: "Kip",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::KIP_DERIVE,
                params: Some(CkMechanismParams::Kip(KipParams {
                    mechanism: Some(Box::new(CkMechanism {
                        mechanism_type: CkMechanismType::SHA256,
                        params: None,
                    })),
                    key_handle: CkObjectHandle(0xBEEF),
                    seed_presence: PointerBytes::present_copy(&[0xAA; 16]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // CmsSig.
        ShapeCase {
            variant: "CmsSig",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::CMS_SIG,
                params: Some(CkMechanismParams::CmsSig(CmsSigParams {
                    certificate_handle: CkObjectHandle(0x42),
                    signing_mechanism: Box::new(CkMechanism {
                        mechanism_type: CkMechanismType::RSA_PKCS,
                        params: None,
                    }),
                    digest_mechanism: Box::new(CkMechanism {
                        mechanism_type: CkMechanismType::SHA256,
                        params: None,
                    }),
                    content_type: "1.2.840.113549.1.7.1".to_string(),
                    requested_attributes: vec![0x30, 0x00].into(),
                    required_attributes: vec![0x31, 0x00].into(),
                })),
            },
            key: ShapeKeyHint::RsaPrivate,
        },
        // SkipjackPrivateWrap: CKM_SKIPJACK_PRIVATE_WRAP.
        ShapeCase {
            variant: "SkipjackPrivateWrap",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x1009),
                params: Some(CkMechanismParams::SkipjackPrivateWrap(SkipjackPrivateWrapParams {
                    password_presence: PointerBytes::present_copy(&[0x70, 0x61, 0x73, 0x73]),
                    public_data_presence: PointerBytes::present_copy(&[0x11; 128]),
                    password_length: 4,
                    random_a_presence: PointerBytes::present_copy(&[0x22; 20]),
                    prime_p_presence: PointerBytes::present_copy(&[0x33; 128]),
                    base_g_presence: PointerBytes::present_copy(&[0x44; 128]),
                    subprime_q_presence: PointerBytes::present_copy(&[0x55; 20]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // SkipjackRelayx: CKM_SKIPJACK_RELAYX.
        ShapeCase {
            variant: "SkipjackRelayx",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x100A),
                params: Some(CkMechanismParams::SkipjackRelayx(SkipjackRelayxParams {
                    old_wrapped_x_presence: PointerBytes::present_copy(&[0x01; 24]),
                    old_password_presence: PointerBytes::present_copy(&[0x02; 8]),
                    old_public_data_presence: PointerBytes::present_copy(&[0x03; 128]),
                    old_random_a_presence: PointerBytes::present_copy(&[0x04; 20]),
                    new_password_presence: PointerBytes::present_copy(&[0x05; 8]),
                    new_public_data_presence: PointerBytes::present_copy(&[0x06; 128]),
                    new_random_a_presence: PointerBytes::present_copy(&[0x07; 20]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // MacGeneral.
        ShapeCase {
            variant: "MacGeneral",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::AES_MAC_GENERAL,
                params: Some(CkMechanismParams::MacGeneral(MacGeneralParams { mac_length: 16 })),
            },
            key: ShapeKeyHint::Aes,
        },
        // ObjectHandle: per default registry.
        ShapeCase {
            variant: "ObjectHandle",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::CONCATENATE_BASE_AND_KEY,
                params: Some(CkMechanismParams::ObjectHandle(ObjectHandleParam {
                    handle: CkObjectHandle(42),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Extract.
        ShapeCase {
            variant: "Extract",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::EXTRACT_KEY_FROM_KEY,
                params: Some(CkMechanismParams::Extract(ExtractParams { bit_position: 21 })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // SignAdditionalContext: CKM_ML_DSA per default registry.
        ShapeCase {
            variant: "SignAdditionalContext",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x001D),
                params: Some(CkMechanismParams::SignAdditionalContext(SignAdditionalContext {
                    hedge_variant: 1, // CKH_HEDGE_REQUIRED
                    hash: CkMechanismType(0),
                    context_presence: PointerBytes::present_copy(&[1, 2, 3]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Kmac: provider support decides.
        ShapeCase {
            variant: "Kmac",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::KMAC128,
                params: Some(CkMechanismParams::Kmac(KmacParams {
                    key_handle: CkObjectHandle(0xCAFE),
                    mac_length: 64,
                    customization_string_presence: PointerBytes::present_copy(b"custom"),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // MuGen: provider support decides.
        ShapeCase {
            variant: "MuGen",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::ML_DSA_EXTERNAL_MU_GEN,
                params: Some(CkMechanismParams::MuGen(MuGenParams {
                    key_handle: CkObjectHandle(0xA11CE),
                    tr_presence: PointerBytes::present_copy(b"precomputed-tr"),
                    context_presence: PointerBytes::present_copy(b"context"),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // KeyDerivationString.
        ShapeCase {
            variant: "KeyDerivationString",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType::CONCATENATE_BASE_AND_DATA,
                params: Some(CkMechanismParams::KeyDerivationString(KeyDerivationStringData {
                    data_presence: PointerBytes::present_copy(&[0xDE, 0xAD, 0xBE, 0xEF]),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Raw: representative vendor id for the raw escape hatch.
        ShapeCase {
            variant: "Raw",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x8000_0009),
                params: Some(CkMechanismParams::Raw(RawMechanismParams {
                    data: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08].into(),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Ecies: CKM_NC_ECIES per entrust-nshield example.
        ShapeCase {
            variant: "Ecies",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0xDE43_6993),
                params: Some(CkMechanismParams::Ecies(EciesParams {
                    derivation_mechanism: Box::new(CkMechanism {
                        mechanism_type: CkMechanismType::ECDH1_DERIVE,
                        params: None,
                    }),
                    encryption_mechanism: Box::new(CkMechanism {
                        mechanism_type: CkMechanismType::AES_CBC_PAD,
                        params: Some(CkMechanismParams::Iv(IvParams { iv: vec![0xAA; 16] })),
                    }),
                    mac_mechanism: Box::new(CkMechanism {
                        mechanism_type: CkMechanismType::SHA256,
                        params: None,
                    }),
                    shared_data: vec![0x01, 0x02, 0x03].into(),
                })),
            },
            key: ShapeKeyHint::EcPrivate,
        },
        // AesCmacKeyDerivation: per entrust-nshield example.
        ShapeCase {
            variant: "AesCmacKeyDerivation",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0xDE43_6991),
                params: Some(CkMechanismParams::AesCmacKeyDerivation(AesCmacKeyDerivationParams {
                    context: vec![0x10; 32].into(),
                    label: vec![0x20; 16].into(),
                })),
            },
            key: ShapeKeyHint::Aes,
        },
        // Dilithium: CKM_IBM_DILITHIUM per ibm-ep11 example.
        ShapeCase {
            variant: "Dilithium",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x8001_0023),
                params: Some(CkMechanismParams::Dilithium(DilithiumParams { version: 3, mode: 1 })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // Kyber: CKM_IBM_KYBER per ibm-ep11 example.
        ShapeCase {
            variant: "Kyber",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x8001_0024),
                params: Some(CkMechanismParams::Kyber(KyberParams {
                    version: 2,
                    mode: 1,
                    secret_handle: CkObjectHandle(0xDEAD),
                    shared_data: vec![0xAB; 32].into(),
                    blob: vec![0xCD; 64].into(),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // HdKeyDerive: CKM_IBM_BTC_DERIVE per ibm-ep11 example.
        ShapeCase {
            variant: "HdKeyDerive",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x8007_0001),
                params: Some(CkMechanismParams::HdKeyDerive(HdKeyDeriveParams {
                    derive_type: 32,              // BIP-32
                    child_key_index: 0x8000_0000, // hardened
                    chain_code: vec![0xFF; 32].into(),
                    version: 1,
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // VendorObjectExtract: CKM_CPV4_EXTRACT per thales-luna example.
        ShapeCase {
            variant: "VendorObjectExtract",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x8000_0208),
                params: Some(CkMechanismParams::VendorObjectExtract(VendorObjectExtractParams {
                    format: 1,
                    context: vec![0x42; 24].into(),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
        // VendorObjectInsert: CKM_CPV4_INSERT per thales-luna example.
        ShapeCase {
            variant: "VendorObjectInsert",
            mechanism: CkMechanism {
                mechanism_type: CkMechanismType(0x8000_0209),
                params: Some(CkMechanismParams::VendorObjectInsert(VendorObjectInsertParams {
                    format: 2,
                    context: vec![0x43; 24].into(),
                    object_data: vec![0xBE, 0xEF, 0xCA, 0xFE].into(),
                })),
            },
            key: ShapeKeyHint::GenericSecret,
        },
    ]
}

/// Fail-closed variant discriminator: exhaustive over [`CkMechanismParams`].
pub fn variant_name(params: &CkMechanismParams) -> &'static str {
    match params {
        CkMechanismParams::RsaPkcsPss(_) => "RsaPkcsPss",
        CkMechanismParams::RsaPkcsOaep(_) => "RsaPkcsOaep",
        CkMechanismParams::Gcm(_) => "Gcm",
        CkMechanismParams::Ecdh1Derive(_) => "Ecdh1Derive",
        CkMechanismParams::Iv(_) => "Iv",
        CkMechanismParams::Rc5(_) => "Rc5",
        CkMechanismParams::Rc5MacGeneral(_) => "Rc5MacGeneral",
        CkMechanismParams::Rc2MacGeneral(_) => "Rc2MacGeneral",
        CkMechanismParams::Xeddsa(_) => "Xeddsa",
        CkMechanismParams::TlsMac(_) => "TlsMac",
        CkMechanismParams::AesCtr(_) => "AesCtr",
        CkMechanismParams::CamelliaCtr(_) => "CamelliaCtr",
        CkMechanismParams::Rc2Cbc(_) => "Rc2Cbc",
        CkMechanismParams::Rc5Cbc(_) => "Rc5Cbc",
        CkMechanismParams::AesCbcEncryptData(_) => "AesCbcEncryptData",
        CkMechanismParams::DesCbcEncryptData(_) => "DesCbcEncryptData",
        CkMechanismParams::AriaCbcEncryptData(_) => "AriaCbcEncryptData",
        CkMechanismParams::CamelliaCbcEncryptData(_) => "CamelliaCbcEncryptData",
        CkMechanismParams::SeedCbcEncryptData(_) => "SeedCbcEncryptData",
        CkMechanismParams::Ccm(_) => "Ccm",
        CkMechanismParams::ChaCha20(_) => "ChaCha20",
        CkMechanismParams::Salsa20(_) => "Salsa20",
        CkMechanismParams::Salsa20ChaCha20Poly1305(_) => "Salsa20ChaCha20Poly1305",
        CkMechanismParams::GcmWrap(_) => "GcmWrap",
        CkMechanismParams::CcmWrap(_) => "CcmWrap",
        CkMechanismParams::Ecdh2Derive(_) => "Ecdh2Derive",
        CkMechanismParams::EcmqvDerive(_) => "EcmqvDerive",
        CkMechanismParams::X942Dh1Derive(_) => "X942Dh1Derive",
        CkMechanismParams::X942Dh2Derive(_) => "X942Dh2Derive",
        CkMechanismParams::X942MqvDerive(_) => "X942MqvDerive",
        CkMechanismParams::Hkdf(_) => "Hkdf",
        CkMechanismParams::Eddsa(_) => "Eddsa",
        CkMechanismParams::Gostr3410Derive(_) => "Gostr3410Derive",
        CkMechanismParams::KeaDerive(_) => "KeaDerive",
        CkMechanismParams::EcdhAesKeyWrap(_) => "EcdhAesKeyWrap",
        CkMechanismParams::RsaAesKeyWrap(_) => "RsaAesKeyWrap",
        CkMechanismParams::Gostr3410KeyWrap(_) => "Gostr3410KeyWrap",
        CkMechanismParams::KeyWrapSetOaep(_) => "KeyWrapSetOaep",
        CkMechanismParams::Pbe(_) => "Pbe",
        CkMechanismParams::Pkcs5Pbkd2(_) => "Pkcs5Pbkd2",
        CkMechanismParams::TlsPrf(_) => "TlsPrf",
        CkMechanismParams::TlsKdf(_) => "TlsKdf",
        CkMechanismParams::Ssl3MasterKeyDerive(_) => "Ssl3MasterKeyDerive",
        CkMechanismParams::Tls12MasterKeyDerive(_) => "Tls12MasterKeyDerive",
        CkMechanismParams::Tls12ExtendedMasterKeyDerive(_) => "Tls12ExtendedMasterKeyDerive",
        CkMechanismParams::Ssl3KeyMat(_) => "Ssl3KeyMat",
        CkMechanismParams::WtlsMasterKeyDerive(_) => "WtlsMasterKeyDerive",
        CkMechanismParams::WtlsPrf(_) => "WtlsPrf",
        CkMechanismParams::WtlsKeyMat(_) => "WtlsKeyMat",
        CkMechanismParams::IkePrfDerive(_) => "IkePrfDerive",
        CkMechanismParams::Ike1PrfDerive(_) => "Ike1PrfDerive",
        CkMechanismParams::Ike1ExtendedDerive(_) => "Ike1ExtendedDerive",
        CkMechanismParams::Ike2PrfPlusDerive(_) => "Ike2PrfPlusDerive",
        CkMechanismParams::Sp800108Kdf(_) => "Sp800108Kdf",
        CkMechanismParams::Sp800108FeedbackKdf(_) => "Sp800108FeedbackKdf",
        CkMechanismParams::X3dhInitiate(_) => "X3dhInitiate",
        CkMechanismParams::X3dhRespond(_) => "X3dhRespond",
        CkMechanismParams::X2RatchetInitialize(_) => "X2RatchetInitialize",
        CkMechanismParams::X2RatchetRespond(_) => "X2RatchetRespond",
        CkMechanismParams::Ike2PrfMultiKeyDerive(_) => "Ike2PrfMultiKeyDerive",
        CkMechanismParams::DsaParameterGen(_) => "DsaParameterGen",
        CkMechanismParams::Ike2PrfResumeDerive(_) => "Ike2PrfResumeDerive",
        CkMechanismParams::Otp(_) => "Otp",
        CkMechanismParams::Kip(_) => "Kip",
        CkMechanismParams::CmsSig(_) => "CmsSig",
        CkMechanismParams::SkipjackPrivateWrap(_) => "SkipjackPrivateWrap",
        CkMechanismParams::SkipjackRelayx(_) => "SkipjackRelayx",
        CkMechanismParams::MacGeneral(_) => "MacGeneral",
        CkMechanismParams::ObjectHandle(_) => "ObjectHandle",
        CkMechanismParams::Extract(_) => "Extract",
        CkMechanismParams::SignAdditionalContext(_) => "SignAdditionalContext",
        CkMechanismParams::Kmac(_) => "Kmac",
        CkMechanismParams::MuGen(_) => "MuGen",
        CkMechanismParams::KeyDerivationString(_) => "KeyDerivationString",
        CkMechanismParams::Raw(_) => "Raw",
        CkMechanismParams::Flat(_) => "Flat",
        CkMechanismParams::Null { .. } => "Null",
        CkMechanismParams::Ecies(_) => "Ecies",
        CkMechanismParams::AesCmacKeyDerivation(_) => "AesCmacKeyDerivation",
        CkMechanismParams::Dilithium(_) => "Dilithium",
        CkMechanismParams::Kyber(_) => "Kyber",
        CkMechanismParams::HdKeyDerive(_) => "HdKeyDerive",
        CkMechanismParams::VendorObjectExtract(_) => "VendorObjectExtract",
        CkMechanismParams::VendorObjectInsert(_) => "VendorObjectInsert",
    }
}

// ---------------------------------------------------------------------------
// Q07 (MAINT-02) shape-evidence dispositions.
// ---------------------------------------------------------------------------
//
// An RPC outcome and a native execution are different observations, and an
// accepted `*_init` is different from a completed cryptographic operation.
// The shape-matrix driver classifies every outcome WITHOUT native entry
// evidence, so it may claim only three dispositions:
//
// * `Success`: a COMPLETING operation returned `Ok` (`derive_key`,
//   `wrap_key`, or a full round trip). Sound: on the driver's op paths
//   every pre-backend handler return carries an error RV and every `Ok`
//   flows from a backend `Ok` — no local layer synthesizes success — and
//   the call did real provider work, not merely opened operation state.
// * `InitAccepted`: an init-only call returned `Ok` (`encrypt_init`,
//   `sign_init`, `digest_init`, or the fallback init). The provider
//   accepted operation state, but no cryptographic work completed: the
//   Eddsa `sign-init ok`, for example, never signs or verifies. NEVER
//   qualifies as real-provider evidence.
// * `Attempted`: the RPC completed with a mechanism-level error RV. The
//   same RV value can come from server transport validation, backend FFI
//   reconstruction, or the provider itself, so the origin is unproven.
//   No RV alone proves origin.
//
// `NativeEntered` needs an independent native entry record and is
// claimable only in the entry-recording oracle lane
// (`shape_evidence_test.rs`), never against SoftHSM2.
//
// Qualification rule (enforced by [`MatrixReceipt::qualified`]): ONLY
// meaningful `Success` counts as real-provider evidence. `InitAccepted`,
// `Attempted`, `NativeEntered`, and unsupported skips never qualify, by
// totals or otherwise.

/// Whether the classified call completes provider work or merely opens
/// provider operation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapeOpClass {
    /// The call completes the operation (`derive_key`, `wrap_key`, full
    /// round trip): `Ok` is meaningful success.
    Meaningful,
    /// The call only opens operation state (`encrypt_init`, `sign_init`,
    /// `digest_init`, fallback init): `Ok` is init acceptance, never
    /// meaningful success.
    InitOnly,
}

/// Evidence disposition for one shape attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapeDisposition {
    /// A completing real-provider operation returned `Ok`.
    Success,
    /// An init-only call returned `Ok`; no cryptographic work completed.
    /// Explicitly unqualified: never real-provider evidence.
    InitAccepted,
    /// RPC completed with an error RV; native origin unproven.
    Attempted,
    /// Independent native entry record exists; error RV observed at entry.
    NativeEntered,
}

impl ShapeDisposition {
    /// Stable receipt tag for per-shape lines and oracle receipts.
    pub fn tag(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::InitAccepted => "init-accepted",
            Self::Attempted => "attempted",
            Self::NativeEntered => "native-entered",
        }
    }
}

/// One executed shape's classified outcome. The native RV is preserved
/// verbatim: the taxonomy re-labels the evidence, never the value.
pub struct ShapeOutcome {
    pub disposition: ShapeDisposition,
    pub detail: String,
    pub rv: Option<CkRv>,
}

impl ShapeOutcome {
    pub fn success(detail: String) -> Self {
        Self { disposition: ShapeDisposition::Success, detail, rv: None }
    }

    pub fn init_accepted(detail: String) -> Self {
        Self { disposition: ShapeDisposition::InitAccepted, detail, rv: None }
    }

    pub fn attempted(rv: CkRv, detail: String) -> Self {
        Self { disposition: ShapeDisposition::Attempted, detail, rv: Some(rv) }
    }
}

/// Classify an RPC outcome WITHOUT entry evidence (the SoftHSM2 lane):
/// `Ok` from a completing operation is success, `Ok` from an init-only
/// call is init acceptance; any error RV is merely attempted.
pub fn classify_rv_only<T, E>(result: &Result<T, E>, op: ShapeOpClass) -> ShapeDisposition {
    match (result.is_ok(), op) {
        (true, ShapeOpClass::Meaningful) => ShapeDisposition::Success,
        (true, ShapeOpClass::InitOnly) => ShapeDisposition::InitAccepted,
        (false, _) => ShapeDisposition::Attempted,
    }
}

/// Classify an RPC outcome WITH an independent native entry count (the
/// oracle lane): `Ok` is success (meaningful op) or init acceptance
/// (init-only op) regardless of the count; an error RV with at least one
/// recorded entry is native-entered, without is attempted. Native-entered
/// is never success, and an entry record never promotes init-only `Ok`
/// to meaningful success.
pub fn classify_with_entry_record<T, E>(
    result: &Result<T, E>,
    native_entries: u64,
    op: ShapeOpClass,
) -> ShapeDisposition {
    match (result.is_ok(), native_entries, op) {
        (true, _, ShapeOpClass::Meaningful) => ShapeDisposition::Success,
        (true, _, ShapeOpClass::InitOnly) => ShapeDisposition::InitAccepted,
        (false, 0, _) => ShapeDisposition::Attempted,
        (false, _, _) => ShapeDisposition::NativeEntered,
    }
}

/// Per-shape receipt line: `shape {variant} (0x{type:08x}): [{tag}] {detail}`.
pub fn format_shape_line(variant: &str, mech_type: u64, outcome: &ShapeOutcome) -> String {
    format!(
        "shape {variant} (0x{mech_type:08x}): [{}] {}",
        outcome.disposition.tag(),
        outcome.detail
    )
}

/// How native execution was observed for a matrix receipt lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeObservation {
    /// No entry record exists in this lane: attempted shapes carry zero
    /// native information. This is NOT "zero entries observed" — entry
    /// observation is unavailable, and the receipt says so explicitly.
    Unavailable {
        /// Lane name, e.g. `"softhsm2-driver"`.
        lane: &'static str,
    },
    /// An independent native entry count was observed (oracle lane).
    Observed {
        /// Total native entries recorded across the lane's controls.
        entries: u64,
    },
}

impl NativeObservation {
    fn receipt(self) -> String {
        match self {
            Self::Unavailable { lane } => {
                format!("unavailable ({lane}; no entry record)")
            }
            Self::Observed { entries } => format!("observed (entries={entries})"),
        }
    }
}

/// Complete matrix receipt counts. `rpc_observed` is DERIVED
/// (meaningful + init-accepted + attempted + native-entered), never
/// passed in, so the receipt cannot report an inconsistent RPC total.
pub struct MatrixReceipt {
    /// Completing operations that returned `Ok`: the ONLY qualifying
    /// real-provider evidence in the lane.
    pub meaningful_success: u32,
    /// Init-only calls that returned `Ok`: explicitly unqualified.
    pub init_accepted: u32,
    /// RPC-completed error RVs: origin unproven, never qualifying.
    pub attempted: u32,
    /// Entry-proven error RPCs (an independent native entry record was
    /// observed): counted as RPC-observed, never qualifying. Nonzero
    /// only in lanes with entry observation (the oracle lane); the
    /// driver lane always reports 0 with `Unavailable` observation.
    pub native_entered: u32,
    /// Unsupported mechanisms: honestly skipped, never qualifying.
    pub unsupported_skipped: u32,
    /// Total shapes in the matrix (all five buckets must sum to this).
    pub total: usize,
    /// How (or whether) native execution was observed in this lane.
    pub native_observation: NativeObservation,
}

impl MatrixReceipt {
    /// Every shape the RPC layer completed, successfully or not:
    /// meaningful success + init acceptance + attempted observations +
    /// entry-proven (native-entered) observations. Skips never complete
    /// an RPC, so they are excluded.
    pub fn rpc_observed(&self) -> u32 {
        self.meaningful_success + self.init_accepted + self.attempted + self.native_entered
    }

    /// Conservation: every counted shape lands in exactly one bucket. A
    /// receipt whose buckets do not sum to `total` hides or double
    /// counts a shape, so receipt emission is fail-closed on this.
    pub fn assert_conserved(&self) {
        assert_eq!(
            self.meaningful_success
                + self.init_accepted
                + self.attempted
                + self.native_entered
                + self.unsupported_skipped,
            self.total as u32,
            "receipt buckets must sum to total"
        );
    }

    /// The qualification rule as code: ONLY meaningful success qualifies
    /// as real-provider evidence. Init-accepted, attempted,
    /// native-entered, and skipped shapes never add to a qualified total.
    pub fn qualified(&self) -> u32 {
        self.meaningful_success
    }
}

/// Matrix summary receipt line with the complete evidence schema:
/// meaningful-success, init-accepted (unqualified), attempted (origin
/// unproven), native-entered (entry-proven), and unsupported-skipped
/// buckets, plus the derived RPC-observed total and the explicit
/// native-observation status. Fail-closed: panics unless the buckets
/// conserve `total`.
pub fn format_matrix_summary(receipt: &MatrixReceipt) -> String {
    receipt.assert_conserved();
    format!(
        "shape matrix: {} meaningful-success, {} init-accepted (unqualified), {} attempted \
         (origin unproven), {} native-entered (entry-proven), {} unsupported-skipped \
         ({} total; {} rpc-observed; native-observation: {})",
        receipt.meaningful_success,
        receipt.init_accepted,
        receipt.attempted,
        receipt.native_entered,
        receipt.unsupported_skipped,
        receipt.total,
        receipt.rpc_observed(),
        receipt.native_observation.receipt(),
    )
}
