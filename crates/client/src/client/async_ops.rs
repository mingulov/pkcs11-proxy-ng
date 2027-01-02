//! Client methods for PKCS#11 3.2 async operations (Wave 5, Option B).
//!
//! - `C_AsyncComplete` — real call, passes through `CKR_PENDING`
//! - `C_AsyncGetID` — always returns `CKR_STATE_UNSAVEABLE`
//! - `C_AsyncJoin` — always returns `CKR_SAVED_STATE_INVALID`

use pkcs11_proxy_ng_types::*;

use super::Pkcs11Client;

impl Pkcs11Client {
    // --- C_AsyncComplete — real RPC, may return CKR_PENDING ---

    /// The value (third item: its length) belongs into the output buffer that
    /// was passed to the call that answered `CKR_PENDING`.
    pub async fn async_complete(
        &mut self,
        session: CkSessionHandle,
        function_name: &str,
    ) -> CkResult<(u64, SecretBytes, u64, CkObjectHandle, CkObjectHandle)> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::AsyncCompleteRequest {
            client_context_id: ctx,
            session_handle: session.0,
            function_name: function_name.to_string(),
            value_goes_to_original_buffer: true,
        };
        // Use manual call pattern to pass through CKR_PENDING
        let response = self
            .grpc
            .async_complete(req)
            .await
            .map_err(|status| crate::error::grpc_status_to_ck_rv(status.code(), true))?
            .into_inner();

        let rv = CkRv(response.ck_rv);
        if rv.is_err() {
            return Err(rv);
        }

        // T12: `AsyncData` is `ZeroizeOnDrop`; take the owned field out
        // with `mem::take` instead of moving it. T13: adopt the async
        // payload into `SecretBytes` (no copy).
        let mut data = response.async_data.unwrap_or_default();
        Ok((
            data.version,
            SecretBytes::new(std::mem::take(&mut data.value)),
            data.value_len,
            CkObjectHandle(data.object_handle),
            CkObjectHandle(data.additional_object_handle),
        ))
    }

    // --- C_AsyncGetID — always CKR_STATE_UNSAVEABLE (Option B) ---

    pub async fn async_get_id(
        &mut self,
        session: CkSessionHandle,
        function_name: &str,
    ) -> CkResult<u64> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::AsyncGetIdRequest {
            client_context_id: ctx,
            session_handle: session.0,
            function_name: function_name.to_string(),
        };
        let resp = pkcs11_unary_call!(self.grpc.async_get_id(req), true);
        Ok(resp.operation_id)
    }

    // --- C_AsyncJoin — always CKR_SAVED_STATE_INVALID (Option B) ---

    pub async fn async_join(
        &mut self,
        session: CkSessionHandle,
        function_name: &str,
        operation_id: u64,
        buffer_size: u64,
    ) -> CkResult<SecretBytes> {
        let ctx = self.context_id()?;
        let req = pkcs11_proxy_ng_proto::AsyncJoinRequest {
            client_context_id: ctx,
            session_handle: session.0,
            function_name: function_name.to_string(),
            operation_id,
            buffer_size,
        };
        // T12: `AsyncJoinResponse` is `ZeroizeOnDrop`; take the owned
        // field out with `mem::take` instead of moving it. T13: adopt the
        // payload into `SecretBytes` (no copy).
        let mut resp = pkcs11_unary_call!(self.grpc.async_join(req), true);
        Ok(SecretBytes::new(std::mem::take(&mut resp.data)))
    }
}
