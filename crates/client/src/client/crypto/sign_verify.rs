use pkcs11_proxy_ng_types::*;

use crate::client::Pkcs11Client;

impl Pkcs11Client {
    /// `C_SignInit` for callers that take every signature as plain bytes. The
    /// daemon refuses the one-time password mechanisms.
    pub async fn sign_init(
        &mut self,
        session: CkSessionHandle,
        mechanism: &CkMechanism,
        key: CkObjectHandle,
    ) -> CkResult<()> {
        self.sign_init_with_otp_abi(session, mechanism, key, None).await
    }

    /// `C_SignInit` for a caller with the native ABI `otp_signature_abi`, which
    /// handles the signature of a one-time password mechanism with
    /// [`rebase_otp_signature`](pkcs11_proxy_ng_types::otp_signature::rebase_otp_signature).
    pub async fn sign_init_with_otp_abi(
        &mut self,
        session: CkSessionHandle,
        mechanism: &CkMechanism,
        key: CkObjectHandle,
        otp_signature_abi: Option<pkcs11_proxy_ng_types::shape_descriptors::ParamAbi>,
    ) -> CkResult<()> {
        let otp_signature_abi = otp_signature_abi.map_or(0, |abi| abi as u32);
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::SignInitRequest {
            client_context_id: ctx,
            session_handle: session.0,
            mechanism: Some(self.proto_mechanism(mechanism)?),
            key_handle: key.0,
            otp_signature_abi,
        };
        pkcs11_unary_ok!(self.grpc.sign_init(req), true)
    }

    pub async fn sign_init_cancel(&mut self, session: CkSessionHandle) -> CkResult<()> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::SignInitRequest {
            client_context_id: ctx,
            session_handle: session.0,
            mechanism: None,
            key_handle: 0,
            otp_signature_abi: 0,
        };
        pkcs11_unary_ok!(self.grpc.sign_init(req), true)
    }

    pub async fn sign(&mut self, session: CkSessionHandle, data: &[u8]) -> CkResult<Vec<u8>> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::SignRequest {
            client_context_id: ctx,
            session_handle: session.0,
            data: data.to_vec(),
            data_null_len: None,
        };
        pkcs11_unary_map!(self.grpc.sign(req), true, resp => resp.signature)
    }

    pub async fn sign_update(
        &mut self,
        session: CkSessionHandle,
        part: CkInBuf<'_>,
    ) -> CkResult<()> {
        let ctx = self.context_id()?;
        let mut req = pkcs11_proxy_ng_proto::SignUpdateRequest {
            client_context_id: ctx,
            session_handle: session.0,
            part: Vec::new(),
            part_null_len: None,
        };
        Self::fill_input(part, &mut req.part, &mut req.part_null_len);
        pkcs11_unary_ok!(self.grpc.sign_update(req), true)
    }

    pub async fn sign_final(&mut self, session: CkSessionHandle) -> CkResult<Vec<u8>> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::SignFinalRequest {
            client_context_id: ctx,
            session_handle: session.0,
        };
        pkcs11_unary_map!(self.grpc.sign_final(req), true, resp => resp.signature)
    }

    pub async fn sign_recover_init(
        &mut self,
        session: CkSessionHandle,
        mechanism: &CkMechanism,
        key: CkObjectHandle,
    ) -> CkResult<()> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::SignRecoverInitRequest {
            client_context_id: ctx,
            session_handle: session.0,
            mechanism: Some(self.proto_mechanism(mechanism)?),
            key_handle: key.0,
        };
        pkcs11_unary_ok!(self.grpc.sign_recover_init(req), true)
    }

    pub async fn sign_recover_init_cancel(&mut self, session: CkSessionHandle) -> CkResult<()> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::SignRecoverInitRequest {
            client_context_id: ctx,
            session_handle: session.0,
            mechanism: None,
            key_handle: 0,
        };
        pkcs11_unary_ok!(self.grpc.sign_recover_init(req), true)
    }

    pub async fn sign_recover(
        &mut self,
        session: CkSessionHandle,
        data: &[u8],
    ) -> CkResult<Vec<u8>> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::SignRecoverRequest {
            client_context_id: ctx,
            session_handle: session.0,
            data: data.to_vec(),
            data_null_len: None,
        };
        pkcs11_unary_map!(self.grpc.sign_recover(req), true, resp => resp.signature)
    }

    pub async fn verify_recover_init(
        &mut self,
        session: CkSessionHandle,
        mechanism: &CkMechanism,
        key: CkObjectHandle,
    ) -> CkResult<()> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::VerifyRecoverInitRequest {
            client_context_id: ctx,
            session_handle: session.0,
            mechanism: Some(self.proto_mechanism(mechanism)?),
            key_handle: key.0,
        };
        pkcs11_unary_ok!(self.grpc.verify_recover_init(req), true)
    }

    pub async fn verify_recover_init_cancel(&mut self, session: CkSessionHandle) -> CkResult<()> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::VerifyRecoverInitRequest {
            client_context_id: ctx,
            session_handle: session.0,
            mechanism: None,
            key_handle: 0,
        };
        pkcs11_unary_ok!(self.grpc.verify_recover_init(req), true)
    }

    pub async fn verify_recover(
        &mut self,
        session: CkSessionHandle,
        signature: &[u8],
    ) -> CkResult<SecretBytes> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::VerifyRecoverRequest {
            client_context_id: ctx,
            session_handle: session.0,
            signature: signature.to_vec(),
            signature_null_len: None,
        };
        // T13: adopt the recovered data into `SecretBytes` (no copy).
        pkcs11_unary_map!(self.grpc.verify_recover(req), true, mut resp => SecretBytes::new(std::mem::take(&mut resp.data)))
    }

    pub async fn verify_init(
        &mut self,
        session: CkSessionHandle,
        mechanism: &CkMechanism,
        key: CkObjectHandle,
    ) -> CkResult<()> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::VerifyInitRequest {
            client_context_id: ctx,
            session_handle: session.0,
            mechanism: Some(self.proto_mechanism(mechanism)?),
            key_handle: key.0,
        };
        pkcs11_unary_ok!(self.grpc.verify_init(req), true)
    }

    pub async fn verify_init_cancel(&mut self, session: CkSessionHandle) -> CkResult<()> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::VerifyInitRequest {
            client_context_id: ctx,
            session_handle: session.0,
            mechanism: None,
            key_handle: 0,
        };
        pkcs11_unary_ok!(self.grpc.verify_init(req), true)
    }

    pub async fn verify(
        &mut self,
        session: CkSessionHandle,
        data: CkInBuf<'_>,
        signature: CkInBuf<'_>,
    ) -> CkResult<()> {
        let ctx = self.context_id()?;
        let mut req = pkcs11_proxy_ng_proto::VerifyRequest {
            client_context_id: ctx,
            session_handle: session.0,
            data: Vec::new(),
            signature: Vec::new(),
            data_null_len: None,
            signature_null_len: None,
        };
        Self::fill_input(data, &mut req.data, &mut req.data_null_len);
        Self::fill_input(signature, &mut req.signature, &mut req.signature_null_len);
        pkcs11_unary_ok!(self.grpc.verify(req), true)
    }

    pub async fn verify_update(
        &mut self,
        session: CkSessionHandle,
        part: CkInBuf<'_>,
    ) -> CkResult<()> {
        let ctx = self.context_id()?;
        let mut req = pkcs11_proxy_ng_proto::VerifyUpdateRequest {
            client_context_id: ctx,
            session_handle: session.0,
            part: Vec::new(),
            part_null_len: None,
        };
        Self::fill_input(part, &mut req.part, &mut req.part_null_len);
        pkcs11_unary_ok!(self.grpc.verify_update(req), true)
    }

    pub async fn verify_final(
        &mut self,
        session: CkSessionHandle,
        signature: CkInBuf<'_>,
    ) -> CkResult<()> {
        let ctx = self.context_id()?;
        let mut req = pkcs11_proxy_ng_proto::VerifyFinalRequest {
            client_context_id: ctx,
            session_handle: session.0,
            signature: Vec::new(),
            signature_null_len: None,
        };
        Self::fill_input(signature, &mut req.signature, &mut req.signature_null_len);
        pkcs11_unary_ok!(self.grpc.verify_final(req), true)
    }
}
