//! The structure of the classic call as the parameter of one message call (issue #89),
//! for example `CK_AES_CTR_PARAMS` for `C_EncryptMessage`.
//!
//! It arrives as a typed mechanism and can hold key handles and data of its own.
//! It therefore passes the same checks as the mechanism of an init, and the provider
//! gets a structure that the daemon builds for this call.

use pkcs11_proxy_ng_backend::{ClassicMessageCall, Pkcs11Backend};
use pkcs11_proxy_ng_proto::convert::message_params::MessageParameterShape;
use pkcs11_proxy_ng_types::shape_descriptors::Operation;
use pkcs11_proxy_ng_types::*;

use super::super::authorization::mechanism_permitted;
use super::super::mechanism_handles::remap_mechanism_handles;
use super::super::mechanism_input::{
    check_operator_exclusion, current_registry_snapshot, daemon_validation_abis,
    sanitize_mechanism_input, validate_mechanism_transport,
};
use super::super::service_utils::parse_mechanism;
use crate::server::context_manager::ClientContextId;
use crate::server::grpc_service::HandlerContext;

/// The caller's pointer and length for a parameter that is not a message structure:
/// empty, NULL, or the structure of the classic call, which must then have arrived.
pub(in crate::server::grpc_service) fn check_parameter_spec(
    spec: &CkParameterRoundtripSpec,
    has_classic: bool,
    sanitize_inputs: bool,
) -> CkResult<()> {
    let has_bytes = spec.buffer_present && spec.buffer_len > 0;
    if spec.value.is_some() || has_bytes != has_classic {
        return Err(CkRv::MECHANISM_PARAM_INVALID);
    }
    if sanitize_inputs && !spec.buffer_present && spec.buffer_len > 0 {
        return Err(CkRv::ARGUMENTS_BAD);
    }
    Ok(())
}

/// Check the parameter of one call like the mechanism of an init. It must belong to
/// the mechanism of the running operation.
pub(in crate::server::grpc_service) async fn accept_classic_parameter(
    ctx: &HandlerContext,
    ctx_id: &ClientContextId,
    virtual_session: u64,
    session: CkSessionHandle,
    installed: MessageParameterShape,
    wire: Option<pkcs11_proxy_ng_proto::Mechanism>,
) -> CkResult<Option<ValidatedMechanismParams>> {
    if wire.is_none() {
        return Ok(None);
    }
    let parameter = parse_mechanism(wire)?;
    let mechanism_type = parameter.mechanism_type;
    if installed != (MessageParameterShape::Classic { mechanism: mechanism_type.0 })
        || matches!(parameter.params, None | Some(CkMechanismParams::Null { .. }))
    {
        return Err(CkRv::MECHANISM_PARAM_INVALID);
    }
    let registry = current_registry_snapshot(ctx)?;
    check_operator_exclusion(&registry, mechanism_type)?;
    if !mechanism_permitted(ctx, ctx_id, virtual_session, mechanism_type).await {
        return Err(CkRv::MECHANISM_INVALID);
    }
    let (local_abi, backend_abi) = daemon_validation_abis();
    let validated = validate_mechanism_transport(
        &registry,
        &parameter,
        Operation::General,
        local_abi,
        backend_abi,
    )?;
    let validated =
        remap_mechanism_handles(ctx, ctx_id, virtual_session, session.0, validated).await?;
    sanitize_mechanism_input(ctx.sanitize_inputs, validated).map(Some)
}

/// The acknowledgement of a parameter that the provider only reads.
pub(in crate::server::grpc_service) fn parameter_acknowledgement(
    ck_rv: CkRv,
    spec: &CkParameterRoundtripSpec,
) -> CkParameterRoundtripResult {
    CkParameterRoundtripResult {
        ck_rv,
        returned_len: spec.buffer_len,
        value: spec.buffer_present.then(Vec::new).map(SecretBytes::new),
    }
}

/// A message call without output. Like the other calls of this kind in
/// [`Pkcs11Backend`], `Err` is also the provider's own error.
pub(super) fn call_without_output(
    backend: &dyn Pkcs11Backend,
    session: CkSessionHandle,
    parameter: &ValidatedMechanismParams,
    call: ClassicMessageCall<'_>,
    spec: &CkParameterRoundtripSpec,
) -> CkResult<CkParameterRoundtripResult> {
    match backend.message_call_classic(session, parameter, call)?.ck_rv {
        CkRv::OK => Ok(parameter_acknowledgement(CkRv::OK, spec)),
        error => Err(error),
    }
}
