use std::sync::Arc;

use tonic::{Request, Response, Status};

use pkcs11_proxy_ng_backend::Pkcs11Backend;
use pkcs11_proxy_ng_types::*;

use super::super::super::context_manager::{ClientContextId, ContextManager};
use super::super::service_utils::{context_exists, spawn_backend};

pub(super) async fn get_info(
    ctx_mgr: &Arc<ContextManager>,
    backend_ref: &Arc<dyn Pkcs11Backend>,
    request: Request<pkcs11_proxy_ng_proto::GetInfoRequest>,
) -> Result<Response<pkcs11_proxy_ng_proto::GetInfoResponse>, Status> {
    let req = request.into_inner();
    let ctx_id = ClientContextId(req.client_context_id);

    if !context_exists(ctx_mgr, &ctx_id).await {
        return Ok(Response::new(pkcs11_proxy_ng_proto::GetInfoResponse {
            ck_rv: CkRv::CRYPTOKI_NOT_INITIALIZED.0,
            info: None,
            daemon_version: None,
        }));
    }

    let backend = backend_ref.clone();
    let result = spawn_backend(move || backend.get_info()).await?;
    let (ck_rv, info) = match result {
        Ok(info) => (CkRv::OK.0, Some(pkcs11_proxy_ng_proto::CryptokiInfo::from(&info))),
        Err(error) => (error.0, None),
    };
    let daemon_version = info.is_some().then(|| env!("CARGO_PKG_VERSION").to_string());
    Ok(Response::new(pkcs11_proxy_ng_proto::GetInfoResponse { ck_rv, info, daemon_version }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkcs11_proxy_ng_backend::mock::MockBackend;

    #[tokio::test]
    async fn daemon_version_is_not_told_to_a_caller_without_a_context() {
        let ctx_mgr = Arc::new(ContextManager::new(std::time::Duration::from_secs(300), 0));
        let backend: Arc<dyn Pkcs11Backend> = Arc::new(MockBackend::default_test());
        let response = get_info(
            &ctx_mgr,
            &backend,
            Request::new(pkcs11_proxy_ng_proto::GetInfoRequest {
                client_context_id: "no such context".into(),
            }),
        )
        .await
        .expect("answered in band")
        .into_inner();
        assert_eq!(response.ck_rv, CkRv::CRYPTOKI_NOT_INITIALIZED.0);
        assert_eq!(response.daemon_version, None);
    }
}
