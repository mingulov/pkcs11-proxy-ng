# PKCS#11 coverage

This reference describes the interfaces and parameter shapes represented by
the proxy. The external-source inventory counts and profile tables are a
**2026-05-17 research snapshot**, not current qualification evidence; the FFI
reader limits were updated on 2026-09-22. For release support and
current validation limits, see the [support matrix](release/beta-support-matrix.md)
and [candidate notes](release/current.md).

## Reading the May 2026 inventory

Use [PKCS #11 Specification Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/os/pkcs11-spec-v3.2-os.html) and
[PKCS #11 Profiles Version 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html) for the
OASIS Standards approved on 3 June 2026. The inventory predates that approval.
The [published 3.2 function list](https://github.com/oasis-tcs/pkcs11/blob/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/published/3-02/pkcs11f.h)
has no `C_DigestXof*` entries. The six entries below come from work on a
later interface. Their absence does not count against v3.2 conformance.

By 18 November 2026, the [working header](https://github.com/oasis-tcs/pkcs11/blob/b5ecd251d63ec4bb6a73d9677c4099bcd03c18e6/working/headers/pkcs11t.h)
listed identifiers for the six KMAC, external μ and SHAKE names discussed
below. An allocation in a working header does not change the v3.2 registry.
From v0.4.1 the proxy supports the KMAC and external μ mechanisms of that
draft, but not SHAKE, as described below.

The inventory counts three interface versions. The current shim also
handles a backend that offers 3.1, using the 3.0 table layout with a 3.1
version field. See the [interface selection test](../crates/shim/src/tests/interface.rs).

## Snapshot boundary

The dated inventory compared external OASIS Markdown and published headers
with function tables, protobuf messages, Rust types, FFI conversions, shim
dispatch, and test references. Those external sources and the document parser
are not part of this standalone repository. The snapshot also read 14 local
coverage artifacts from [pkcs11-check](https://github.com/mingulov/pkcs11-check);
those counts are historical, not a fresh provider result. Mock coverage and
provider results remain separate. Neither a test citation nor a zero gap count
establishes release qualification.

Working specification text, published headers, and `cryptoki-sys` bindings
can disagree. The inventory records those differences explicitly. Published
headers supply ABI layouts and numeric mechanism values; the project does not
invent missing values or extend standard function-list layouts.

## Inventory snapshot

| Metric | Count |
|--------|-------|
| OASIS Markdown files in external reference snapshot | 107 |
| Spec functions found in Markdown | 110 |
| Published OASIS v3.2 function-list entries | 104 |
| CK_FUNCTION_LIST / 3.0 / 3.2 function fields represented by `cryptoki-sys` | 104 |
| Represented functions with local test citations | 104 |
| Standard `PKCS 11` interface catalog entries tracked | 3 |
| Modeled mechanism parameter shapes | 82 |
| Spec mechanism parameter structs tracked | 64 |
| Message parameter shapes | 3 |
| Intentional MockBackend inherited trait defaults | 2 (`C_GetFunctionStatus`, `C_CancelFunction`) |
| Working-text functions outside the published 3.2 table | 6 (`C_DigestXof*`) |
| Official published mechanism values | 463 |
| Rust generated official mechanism values checked | 463 |
| Spec mechanism names found in Markdown | 366 |
| Working-spec mechanism names without published numeric values | 6 |
| Published-header mechanism names/aliases absent from working Markdown | 119 |
| Mechanism-info flag matrix entries | 485 |
| Source-grounded mechanism-info flag entries | 358 |
| Mechanism-info flag rows without working-Markdown/header workflow evidence (research classification) | 121 |
| Header-only mechanism-info flag gaps | 119 |
| Working-Markdown mechanism-info flag gaps without workflow rows | 2 |
| Local pkcs11-check coverage artifacts read | 14 |
| Official mechanism values from published headers | 463 |
| Official mechanism names/aliases in matrix | 479 |
| Official mechanism names/aliases with provider artifact coverage | 315 |
| Official mechanism names/aliases absent from provider artifacts | 164 |

The generated JSON also emits a top-level `completion_gap_summary` for audit
triage. It derives `missing_local_test_citation_counts` from the function,
parameter-shape, message-parameter, mechanism-info flag, and MockBackend
coverage matrices, separates `actionable_mockbackend_semantic_gap_count` from
the no-working-source/no-committed-fallback rejection candidates, emits
`intentional_unsupported_function_list_gap_names` for XOF function-list
omissions with a local ABI decision, emits
`intentional_unsupported_numeric_value_gap_names` for working-spec mechanisms
without published numeric values, emits
`historical_source_only_no_workflow_names` for the dated source-only
classification and `intentional_unsupported_workflow_gap_names` only for
no-source rows without a committed mock fallback, and groups other gaps:
provider gaps and missing parameter-shape coverage. It also emits
`strict_completion_open_items`, `strict_completion_open_item_counts`,
`internal_completion_open_item_count`, and `strict_completion_open_item_count`
so that a zero actionable-MockBackend count cannot be confused with goal
completion. This summary is a navigation aid over the matrices, not a
standalone completion signal.

The six `C_DigestXof*` functions are documented in the external
`message_digesting_functions.md` but are not present in the current
OASIS published v3.2 `pkcs11f.h` function list or the current `cryptoki-sys`
0.5.0 function-list structs used by this project. The project does not add
out-of-band named shim exports or custom `CK_FUNCTION_LIST_3_2` layouts for
them, because callers discover portable PKCS#11 functions through the standard
function list and changing that struct would break ABI compatibility. They are
therefore tracked as explicit spec-only gaps with the generated reason
`cryptoki_sys_missing_function_list_field`, not silently counted as
implemented. Each XOF row also carries a structured `local_abi_decision`
object with the policy
`do_not_add_out_of_band_exports_or_custom_function_list_layout`, evidence from
the working digest spec, all published `pkcs11f.h` headers checked, and the
local function-list field table. The rows cite both the generated inventory
guard and an ignored loaded-shim export-surface test proving the shim does not
publish out-of-band `C_DigestXof*` symbols while preserving the standard
`C_GetFunctionList` export. The inventory compares sources from different stages of standardization.

The historical matrix recorded the following `PKCS 11` interfaces in the
shim catalog at that time: 2.40 (`CK_FUNCTION_LIST`), 3.0 (`CK_FUNCTION_LIST_3_0`), and 3.2
(`CK_FUNCTION_LIST_3_2`). It cites the OASIS `CK_INTERFACE` and
`C_GetInterface*` spec sections plus loaded shim tests proving catalog order,
version selection, and the default 3.2 interface. The generated interface rows
also mark MockBackend default capability and cite the backend unit test proving
it reports the same 2.40/3.0/3.2 set by default, so loaded-shim tests exercise
the 3.2 function list through the normal endpoint-probed catalog rather than a
static fallback.

`C_GetFunctionList`, `C_GetInterfaceList`, and `C_GetInterface` are local C ABI
entry points served by the shim catalog itself. They intentionally have no
proto, client, server, or backend trait path. The generated function matrix
marks them with `shim_local_function_catalog_entrypoint` and cites the loaded
shim interface tests instead of leaving those proxy-layer columns ambiguous.

The version in the table that `C_GetFunctionList` returns can differ from the
provider's. SoftHSM2 2.7.0 (the Homebrew package, for example) has no
`C_GetInterface` and writes 3.2 into this table, although the table holds only
the 68 functions of 2.40. SoftHSM2 2.6.1 writes 2.40. The shim always writes 2.40
there, and its `C_GetInterface` offers only 2.40 for such a provider. A tool that
prints this version therefore shows 3.2 directly and 2.40 through the proxy. No
function is missing: announcing 3.2 would make applications read past the end of
the provider's table. This depends on the SoftHSM2 version, not on the platform.
To check a module on macOS, run `nm -gU libsofthsm2.dylib | grep C_GetInterface`;
no output means that only `C_GetFunctionList` exists.

`C_GetFunctionStatus` and `C_CancelFunction` are legacy parallel-operation
status APIs from the 2.40 function list. `MockBackend` intentionally inherits
the `Pkcs11Backend` trait defaults for these two methods, which return
`CKR_FUNCTION_NOT_PARALLEL`, rather than simulating legacy parallel execution.
The generated `mock_backend_default_trait_decisions` matrix derives this from
the trait implementation, maps the inherited defaults back to official C
functions, and cites the backend unit test that pins the return value.

Every represented function row now cites local test evidence. The function
matrix cites proxy-layer consistency tests, shim C ABI function-list tests, and
shim panic-boundary tests for proxy-routed functions; shim-local catalog
entrypoints cite the loaded interface tests directly. The generator also emits
`local_tests_missing` in JSON for function, MockBackend default-decision,
mechanism-parameter shape, message-parameter shape, and mechanism MockBackend
coverage rows so stale test-name citations fail the local quality gate instead
of becoming silent documentation drift.
For 3.0/3.2 provider-gap APIs, the function matrix also cites behavioral gRPC
tests for async completion/status, KEM encapsulate/decapsulate, authenticated
wrap/unwrap, and message init/one-shot/begin/next/final flows instead of
relying only on function-list or handler-presence checks. The message
Begin/Next rows additionally cite ignored loaded-shim C ABI tests:
`loaded_shim_message_begin_next_round_trips_c_stack_params` covers modelled
Encrypt/Decrypt GCM parameters and all outer pointer classes through the 3.2
function list, while
`loaded_shim_sign_verify_message_preserves_empty_parameter_classes_once_per_call`
covers the distinct empty-only Sign/Verify contract.

The mechanism parameter-shape matrix compares every `CkMechanismParams` enum
variant against the Rust parameter struct, OASIS `CK_*PARAMS` source evidence,
proto message, `Mechanism.params` oneof field, backend FFI reconstruction, shim
read support, shim writeback support, and known mutable-output behavior. All
concrete spec parameter structs are either modeled, classified as message
parameters, or classified as aliases/placeholders. `CK_KMAC_PARAMS` and
`CK_MU_GEN_PARAMS` are modeled as typed mechanism parameter shapes.
`CK_EXTRACT_PARAMS` is modeled as the typed `ExtractParams` shape for
`CKM_EXTRACT_KEY_FROM_KEY`.

Every safe represented mechanism-parameter shape now cites local test evidence
in the generated matrix. That includes raw IV parameters, scalar
`CK_OBJECT_HANDLE` parameters, `CK_KEY_DERIVATION_STRING_DATA`, and
`CK_SIGN_ADDITIONAL_CONTEXT`, with proto round-trips, backend FFI
reconstruction tests, and shim C-stack read tests where applicable.
Unsupported raw and vendor-specific transport-only parameter variants are also
exercised: the backend FFI reconstruction path rejects them with
`CKR_MECHANISM_PARAM_INVALID`, and the generated matrix cites that test beside
their explicit unsupported reasons. This keeps those rows intentional without
claiming a safe OASIS ABI mapping where the local sources do not provide one.
Unsupported raw and vendor transport-only variants are likewise intentional
`mechanism_params_default.toml` omissions under the AGENTS.md §12 exception.

Real-provider evidence for a shape comes in distinct strengths, and the
matrix never conflates them. The SoftHSM2 shape driver reports `success`
only when a COMPLETING operation (derive, wrap) returned `Ok`; an init-only
`Ok` (encrypt-init, sign-init, digest-init — e.g. an EdDSA `sign-init ok`
that never signs or verifies) is reported as `init-accepted`, explicitly
unqualified, because opening operation state is not completed cryptographic
work. Any error RV is reported as `attempted` (RPC-completed, origin
unproven), because the same RV value can originate in server transport
validation, backend FFI reconstruction, or the provider — no RV alone
proves native execution. The summary receipt carries all five buckets
(meaningful-success, init-accepted, attempted, native-entered,
unsupported-skipped) plus
the derived RPC-observed total and the explicit native-observation status,
which reads `unavailable` in the SoftHSM2 lane: attempted shapes there
carry zero native information, not "zero entries". A second, explicitly
scoped strength is `native-entered`: the entry-recording oracle lane
(`shape_evidence_test.rs`, ignored) returns scenario RVs verbatim while
recording backend admissions and native entries independently, proving
that the server-local reject (0 admissions, 0 entries) and the
backend-local reject (1 admission, 0 entries) earn no native-entry credit
even on RV equality with a genuine native error (1 admission, 1 entry),
which itself earns native-entry credit but not success credit. That lane
is an error/origin oracle, not a real provider: every oracle receipt names
its provider, shape, and operation, both counts, the disposition, and the
entry-only scope limitation. A claimed qualified real-provider shape
therefore needs either a successful meaningful fixture (the dedicated
SoftHSM2 round-trip tests, or a driver `success` — `MatrixReceipt::qualified`
enforces that only meaningful success counts) or an explicitly scoped
native-entry/error oracle result plus its limitation; init-accepted,
attempted, native-entered, and unsupported-skipped shapes never qualify
by totals.

The working `chacha20_salsa20_poly1305.md` prose mentions
`CK_CHACHA20POLY1305_PARAMS`, but its C definition and the published OASIS
headers define `CK_SALSA20_CHACHA20_POLY1305_PARAMS`. The generated inventory
therefore records `CK_CHACHA20POLY1305_PARAMS` as an explicit
working-spec prose alias for the already modeled
`Salsa20ChaCha20Poly1305Params` shape, not as a missing ABI struct.

The working key-management prose uses `CK_XXX_MESSAGE_PARAMS` as a placeholder
for mechanism-specific message parameter structs such as `CK_GCM_MESSAGE_PARAMS`
and `CK_CCM_MESSAGE_PARAMS` in authenticated wrap/unwrap discussion. The
generated inventory records it under placeholder exclusions, not as a missing
concrete C ABI struct.

Some official parameter structs are represented in Rust/proto/backend FFI but
are deliberately not parsed into typed values by the shim from caller-owned C
stack memory. `CK_X3DH_*`, `CK_X2RATCHET_*`, and `CK_CMS_SIG_PARAMS` contain
byte or string pointers without sufficient bounded length information for a
safe generic shim read. Their matrix rows carry `shim_read_decision.policy =
do_not_parse_unbounded_caller_pointers_in_shim` and
`shim_read_decision.caller_visible_outcome =
direct_shim_parameterized_calls_return_CKR_MECHANISM_PARAM_INVALID`. The raw
mechanism reader preserves bytes if it is reached, but direct shim C ABI
entrypoints validate first and reject these parameterized mechanisms instead of
guessing pointer lengths. This is covered both by shim helper unit tests and by
an ignored loaded-shim C ABI test that calls through real function-list
pointers with caller-owned `CK_CMS_SIG_PARAMS`, `CK_X3DH_*`, and
`CK_X2RATCHET_*` stack structs. These rows are intentional
`mechanism_params_default.toml` omissions under the AGENTS.md §12 exception —
no TOML shape is required for them.
MockBackend still performs source-grounded semantic checks on the typed
transport representation where OASIS names real object-handle fields: X3DH and
X2Ratchet derive parameters reject invalid referenced key handles, but
lengthless byte-pointer fields are treated as opaque transported data. CMS
signature workflows validate a nonzero `certificateHandle`, while preserving
`CK_OBJECT_HANDLE(0)` as the local representation of the spec's absent
certificate case. `CKM_CONCATENATE_BASE_AND_KEY` validates its scalar
`CK_OBJECT_HANDLE` parameter, and CT-KIP validates `hKey` for derive/MAC while
leaving the same field unused for `CKM_KIP_WRAP`, matching the mechanism prose.
The EC/X9.42 dual-party derive shapes validate the source-defined
`hPrivateData` handle, and their MQV variants also validate the source-defined
`publicKey` handle.

Message-operation parameter structs are tracked in a separate message-parameter
matrix because they are not `CK_MECHANISM` parameters. That matrix currently
covers `CK_GCM_MESSAGE_PARAMS`, `CK_CCM_MESSAGE_PARAMS`, and
`CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS`, including proto fields, backend FFI
message conversion, shape-bound shim reads, and the bounded Encrypt writeback
path. These three shapes are modelled only for Encrypt/Decrypt: Encrypt is
output-capable, Decrypt is input-only, and Sign/Verify parameters are
empty-only. A materialized non-NULL/nonzero unmodelled message parameter
travels as versioned opaque bytes once the daemon advertises transport
capability 1 or later — but only for byte-buffer registry shapes (and
empty inits for registry-declared parameterless mechanisms): the shim
and client forward the exact caller bytes with the declared length,
and the daemon reconstructs the native parameter from those bytes.
Anything else (pointer-struct shapes such as `CK_CHACHA20_PARAMS`,
scalar-struct shapes, mixed-layout shapes such as `gcm_compat`, and
unknown layouts) is refused with `CKR_MECHANISM_PARAM_INVALID` at init
time, including for empty inits, since an install that can never
complete must never start (issue #37: opaque struct images embed stale
client addresses and segfaulted the daemon). Against a daemon without
the advertisement the legacy encoding still fails closed, and
classic-path (`CK_MECHANISM`) unmodelled parameters are unchanged. The
cited MockBackend exact-path tests cover
synthetic cipher output and
structured GCM, CCM, and Salsa/ChaCha Encrypt writeback without implying
structured Sign/Verify or Decrypt writeback.

The working Markdown also names six mechanism tokens that do not have numeric
`CKM_*` values in the OASIS published v2.40, v3.0, v3.1, or v3.2
headers: `CKM_KMAC128`, `CKM_KMAC256`, `CKM_ML_DSA_EXTERNAL_MU`,
`CKM_ML_DSA_EXTERNAL_MU_GEN`, `CKM_SHAKE_128`, and `CKM_SHAKE_256`. These are
tracked as explicit mechanism gaps with the generated reason
`oasis_working_spec_lacks_published_numeric_value`, because `MockBackend` can
only advertise mechanisms that have a concrete `CK_MECHANISM_TYPE` value. Their
matrix rows also carry `local_numeric_decision.policy =
do_not_assign_project_local_ckm_values_for_working_spec_names`, so future
readers can see that the project is deliberately waiting for published OASIS
values instead of assigning local numbers that could collide later.

The OASIS PKCS#11 3.3 working draft gives numbers to some of these names, and
to two more IKEv2 mechanisms. The default registry uses the draft's numbers.
They are OASIS's numbers, not the project's, but they can change until 3.3 is
published:

| Mechanism | Draft value | Parameter |
|---|---|---|
| `CKM_KMAC128` | `0x1E` | `CK_KMAC_PARAMS` |
| `CKM_KMAC256` | `0x22` | `CK_KMAC_PARAMS` |
| `CKM_IKE2_PRF_MULTI_KEY_DERIVE` | `0x54` | `CK_IKE2_PRF_MULTI_KEY_DERIVE_PARAMS` |
| `CKM_IKE2_PRF_RESUME_DERIVE` | `0x55` | `CK_IKE2_PRF_RESUME_DERIVE_PARAMS` |
| `CKM_ML_DSA_EXTERNAL_MU_GEN` | `0x403B` | `CK_MU_GEN_PARAMS` |
| `CKM_ML_DSA_EXTERNAL_MU` | `0x403C` | none, or `CK_SIGN_ADDITIONAL_CONTEXT` |

If a provider uses one of these numbers for something else, exclude or rebind
it in the daemon's registry file. The draft also numbers `CKM_SHAKE_128` (`0x2F`)
and `CKM_SHAKE_256` (`0x35`). They go with the `C_DigestXof*` functions, which the
shim does not have, so they stay intentional `mechanism_params_default.toml`
omissions under the AGENTS.md §12 exception. So do the composite signature and
KEM mechanisms of the draft (`CKM_COMP_*`), whose parameters are not modeled.

The inverse discrepancy is also explicit: 119 mechanism names or aliases have
published OASIS header values but are not named by the external working
Markdown. Those rows are still official, represented mechanisms because the
published headers provide concrete `CK_MECHANISM_TYPE` values and version
metadata. The generated matrix marks them with
`source_discrepancy_reason = oasis_published_header_not_in_working_markdown`
instead of classifying them as implementation-only behavior.
The mechanism rows also expose published-header annotations such as
`Historical` and `Deprecated` per mechanism name/alias, so old-but-official
2.40 mechanisms remain visible as official coverage rows without pretending
the current working Markdown supplies modern workflow tables for them.

Mechanism-info flag coverage is stricter than generic MockBackend workflow
coverage. The generated matrix only marks a mechanism's expected
`CK_MECHANISM_INFO` flags as source-grounded when the external OASIS sources
provide workflow evidence for that mechanism or family. Mechanisms that lack
that evidence remain represented in the official catalog when they have
published values, but their source-only flag rows carry
`no_source_workflow_evidence` and a structured `source_gap_decision`
with `policy =
do_not_infer_ckf_flags_from_mechanism_name_or_header_presence`.

The no-source rows are split by source-gap class. 119 are header-only
mechanism names or aliases that are absent from the working Markdown, such as
`CKM_BATON_KEY_GEN`. 2 are mechanisms named in working Markdown but lacking
source workflow flags: `CKM_CAMELLIA_CTR` and `CKM_DES_CBC`. Both classes cite the
specific Markdown/header evidence checked. This is a working-source research
classification, not a current runtime rejection list. The committed mock
fallback supplies nonzero flags for legacy rows including `CKM_BATON_KEY_GEN`,
`CKM_DES_CBC`, and `CKM_CAST5_CBC`; backend workflow tests accept supported
operations and the loaded-shim C ABI test preserves BATON and DES flags.
`CKM_CAMELLIA_CTR`, `CKM_TLS_MASTER_KEY_DERIVE`, and `CKM_KEA_DERIVE` have no
such fallback and are tested with zero flags. The exhaustive backend test
selects official mechanisms whose actual mock flags are zero, then verifies
mechanism-bearing workflows reject them with `CKR_MECHANISM_INVALID`. The
private inventory records fallback presence separately and excludes those
rows from its no-fallback rejection-candidate list.

The mechanism matrix therefore separates broad MockBackend catalog smoke from
source-grounded workflow semantics. `catalog_smoke_workflows` shows that an
advertised official `CKM_*` value can traverse generic simulator paths without
`CKR_MECHANISM_INVALID`. `source_grounded_workflows` is populated only when the
OASIS source evidence also supports mechanism-specific workflow flags. For
rows such as `CKM_BATON_KEY_GEN`, the source-only status remains
`no_source_workflow_evidence`, while the committed fallback still gives the
mock nonzero flags and supported operations.

## Interfaces and intentional omissions

The May inventory covered `PKCS 11` interface versions 2.40, 3.0 and 3.2.
`C_GetFunctionList`, `C_GetInterfaceList`, and `C_GetInterface` are local
shim entry points and do not need RPCs. Loaded-shim tests check catalog order
and version selection.

The six `C_DigestXof*` functions appear in working specification text but
have no fields in the published function lists or the `cryptoki-sys` layouts
used in that snapshot. The shim keeps the published v3.2 layout intact.

`MockBackend` inherits `CKR_FUNCTION_NOT_PARALLEL` defaults for
`C_GetFunctionStatus` and `C_CancelFunction`. It does not simulate legacy
parallel execution.

The following are intentional omissions from the default mechanism registry
under [the contributor rules](../AGENTS.md#12-mechanism-parameter-rules):

- Mechanisms of the 3.3 working draft that the proxy does not support:
  `CKM_SHAKE_128`, `CKM_SHAKE_256` and `CKM_COMP_*`. No name gets a
  project-local number.
- `CK_CMS_SIG_PARAMS`, `CK_X3DH_*`, and `CK_X2RATCHET_*` parameter
  shapes whose caller pointers have no usable length bounds. Their typed
  transport/FFI representations do not make a generic C pointer read safe.
  Direct parameterized shim calls are rejected with
  `CKR_MECHANISM_PARAM_INVALID`.
- `CKM_TLS10_MAC_SERVER` and `CKM_TLS10_MAC_CLIENT`. The headers give them a
  number, but the specification does not say which parameter they take. If your
  provider takes `CK_TLS_MAC_PARAMS`, bind them to the shape `tls_mac` in the
  daemon's registry file.
- Raw and vendor transport-only variants without a safe backend ABI mapping.
  Backend conversion rejects these with `CKR_MECHANISM_PARAM_INVALID`.

The inventory also distinguishes aliases and placeholders from missing types:

- `CK_ECMQV_DERIVE_PARAMS` has a published mechanism mapping.
  `CK_ECDH2_DERIVE_PARAMS` remains a helper/transport shape because there is
  no separate published `CKM_ECDH2_DERIVE` value.
- Working prose uses `CK_CHACHA20POLY1305_PARAMS` for the published
  `CK_SALSA20_CHACHA20_POLY1305_PARAMS` layout.
- `CK_XXX_MESSAGE_PARAMS` is a placeholder for mechanism-specific message
  parameters, not a concrete C type.

## What the tests cover

The generated matrices trace each function and parameter shape through the
applicable shim, client, protobuf, backend, and FFI layers. Test references
cover conversions, loaded C ABI calls, exact output behavior, and modeled
provider operations. Missing or stale test citations are reported explicitly.

Message parameters are separate from `CK_MECHANISM` parameters. The modeled
GCM, CCM, and Salsa/ChaCha message shapes apply to Encrypt/Decrypt. Encrypt
can write parameters back; Decrypt is input-only. Sign/Verify accept empty
parameters only. An unmodeled non-NULL, nonempty message parameter travels as
versioned opaque bytes once the daemon advertises transport capability 1 or
later (exact caller bytes with the declared length; the daemon owns
reconstruction) — restricted to byte-buffer registry shapes. At init, the
structure that the classic call takes (for example `CK_AES_CTR_PARAMS`) is
sent as a typed mechanism, as in the classic call (issue #89). As the
parameter of a single message, struct, scalar-struct, mixed-layout, and
unknown shapes are refused with `CKR_MECHANISM_PARAM_INVALID` (issue #37); without the advertisement
the legacy encoding is still rejected, and classic-path unmodeled
parameters are unchanged.

The tables below describe the recorded test coverage. **Full** means the
function had an implementation and tests across its applicable layers; it
does not mean exhaustive provider validation. Later support restrictions,
including nonblocking-only native slot waits, are in the
[candidate notes](release/current.md).

## Profile Area Coverage

### Core Functions (OASIS §5.1–5.7)

| Area | Functions | Coverage Level | Test Location |
|------|-----------|---------------|---------------|
| General | C_Initialize, C_Finalize, C_GetInfo, C_GetFunctionList | Full (including C_Initialize/C_Finalize reserved-pointer validation) | shim ABI tests, integration tests |
| Interface | C_GetInterfaceList, C_GetInterface | May inventory (2.40, 3.0, 3.2) | shim interface catalog tests |
| Slot/Token | C_GetSlotList, C_GetSlotInfo, C_GetTokenInfo, C_GetMechanismList, C_GetMechanismInfo, C_WaitForSlotEvent | Represented (including C ABI reserved-pointer validation, MockBackend blocking/nonblocking slot-event queue semantics, finalize/init slot-event lifecycle cleanup, and loaded-shim nonblocking lifecycle dispatch) | integration tests, provider matrix, MockBackend tests |
| Session | C_OpenSession, C_CloseSession, C_CloseAllSessions, C_GetSessionInfo | Full | integration tests, concurrency tests |
| Login/Auth | C_Login, C_Logout, C_InitToken, C_InitPIN, C_SetPIN | Full | integration tests, auth matrix |
| Random | C_SeedRandom, C_GenerateRandom | Full | unit tests, integration tests |
| Object Mgmt | C_CreateObject, C_DestroyObject, C_CopyObject, C_GetObjectSize, C_GetAttributeValue, C_SetAttributeValue, C_FindObjects* | Full (exact output + MockBackend active search state for C_FindObjects*) | object management tests, provider matrix, output_semantics tests. C_GetAttributeValue uses exact/raw path with nested `CKF_ARRAY_ATTRIBUTE` support. |

### Cryptographic Operations (OASIS §5.8–5.14)

| Area | Functions | Coverage Level | Test Location |
|------|-----------|---------------|---------------|
| Encrypt | C_EncryptInit, C_Encrypt, C_EncryptUpdate, C_EncryptFinal | Full (exact output + MockBackend gRPC `mechanism_out` for init-time and late AES-GCM output across one-shot, exact-output, and multipart paths) | integration tests, MockBackend gRPC tests, pkcs11test, output_semantics tests |
| Decrypt | C_DecryptInit, C_Decrypt, C_DecryptUpdate, C_DecryptFinal | Full (exact output) | integration tests, pkcs11test, output_semantics tests |
| Digest | C_DigestInit, C_Digest, C_DigestUpdate, C_DigestKey, C_DigestFinal | Full (exact output) | integration tests, pkcs11test, output_semantics tests |
| Sign | C_SignInit, C_Sign, C_SignUpdate, C_SignFinal | Full (exact output) | integration tests, pkcs11test, consumer tests, output_semantics tests |
| Verify | C_VerifyInit, C_Verify, C_VerifyUpdate, C_VerifyFinal | Full | integration tests, pkcs11test |
| Sign/Verify Recover | C_SignRecoverInit, C_SignRecover, C_VerifyRecoverInit, C_VerifyRecover | Full (exact output) | NSS integration test, output_semantics tests |
| Key Gen | C_GenerateKey, C_GenerateKeyPair | Full | integration tests, provider matrix |
| Key Wrap | C_WrapKey, C_UnwrapKey | Full (exact output + mechanism_out for WrapKey since 2026-05-15) | integration tests, output_semantics tests |
| Key Derive | C_DeriveKey | Full (exact output + `mechanism_out` since 2026-05-15 — covers TLS12/WTLS master-key-derive `pVersion`, SSL3/TLS/WTLS key-material handles/IV, PBE IV, SP800-108 Counter/Feedback/Double Pipeline success-path additional-key handle writeback, SP800-108 template-failure `CK_DERIVED_KEY.phKey = CK_INVALID_HANDLE` writeback on non-`CKR_OK`, SP800-108 key-handle data-param validation, SP800-108 PRF-type validation, SP800-108 mode data-param validation, and SP800-108 data-param payload/singleton validation including DKM length method values and non-empty `CK_SP800_108_BYTE_ARRAY`) | integration tests, MockBackend gRPC tests, shim writeback tests, local inventory tests |

### Combined Operations (OASIS §5.15)

| Area | Functions | Coverage Level | Test Location |
|------|-----------|---------------|---------------|
| Combined | C_DigestEncryptUpdate, C_DecryptDigestUpdate, C_SignEncryptUpdate, C_DecryptVerifyUpdate | Full (exact output) | combined operation tests, output_semantics tests |

### State Management (OASIS §5.16)

| Area | Functions | Coverage Level | Test Location |
|------|-----------|---------------|---------------|
| Operation State | C_GetOperationState, C_SetOperationState | Full (exact output for Get) | state management tests, output_semantics tests |

### PKCS#11 3.0 Extensions (OASIS §5.17+)

| Area | Functions | Coverage Level | Notes |
|------|-----------|---------------|-------|
| C_LoginUser | Full proxy path; deterministic MockBackend coverage | Internal | 3.0 interface, proxied when backend supports it |
| C_SessionCancel | Full proxy path; deterministic MockBackend coverage | Internal | Cancels and clears session-scoped simulator state |
| Message-based Encrypt/Decrypt/Sign | C_EncryptMessage*, C_DecryptMessage*, C_SignMessage* | Full (exact output) | output_semantics tests. Uses ParameterOutputExact RPC with dual output (ciphertext + parameter write-back). |
| Message-based Verify | C_VerifyMessage* | Full | Proxied, no output buffer semantics (verify returns only CK_RV). |

### PKCS#11 3.2 Extensions

| Area | Functions | Coverage Level | Notes |
|------|-----------|---------------|-------|
| KEM | C_EncapsulateKey | Full (exact output) | output_semantics tests. Uses EncapsulateKeyExact RPC (ciphertext + key handle). Mock supports size-query, data-query, buffer-too-small. |
| KEM | C_DecapsulateKey | Full | Proxied, no output buffer semantics (returns key handle only). |
| Authenticated Wrap | C_WrapKeyAuthenticated | Full (exact output) | output_semantics tests. Uses ParameterOutputExact RPC. |
| Authenticated Wrap | C_UnwrapKeyAuthenticated | Full | Proxied, no output buffer semantics (returns key handle). |
| Async | C_AsyncComplete, C_AsyncGetID, C_AsyncJoin | C_AsyncComplete for calls that return bytes; the other two are refused | 3.2 interface; needs a provider with asynchronous sessions |
| Validation | C_GetSessionValidationFlags | Full proxy path; deterministic MockBackend coverage | 3.2 interface; provider behavior depends on backend support |
| Signature Verify | C_VerifySignatureInit, C_VerifySignature, C_VerifySignatureUpdate, C_VerifySignatureFinal | Full | 3.2 interface, proxied. No output buffer semantics. |

## Mechanism Coverage

### Modeled Mechanisms And MockBackend Inventory

Mechanism parameter modeling is maintained in:

- `crates/types/src/mechanism.rs` (`CkMechanismParams`, currently 82 variants);
- `crates/proto/src/convert/message_params.rs` (three message-operation
  parameter shapes);
- `crates/proto/proto/pkcs11-proxy-ng/v1/mechanism_params.proto`;
- `crates/proto/proto/pkcs11-proxy-ng/v1/types.proto`;
- `crates/proto/src/convert/mechanism/*`;
- `crates/types/src/mechanism_params_default.toml`;
- `crates/types/src/mechanism_official.rs` (463 official v3.2 mechanism values,
  checked against the external OASIS published headers).

`MockBackend::with_default_mechanism_registry()` advertises every mechanism from
the embedded mechanism registry.
`MockBackend::with_official_mechanism_catalog_smoke()` advertises the generated
463-entry official mechanism catalog, including mechanisms that no current
provider artifact exposes, and keeps broad synthetic protocol coverage
available for every published `CKM_*` value.
`MockBackend::with_official_mechanisms()` advertises the same official catalog
but rejects mechanism-bearing operations unless the requested workflow is
backed by its `CK_MECHANISM_INFO` flags, including the committed legacy mock
fallback. The simulator returns synthetic, semantically shaped outputs; it does not claim
cryptographic correctness.

Working-spec mechanism names without published numeric values remain visible in
the generated inventory but are not advertised by `MockBackend` until a
published header value exists locally.

Each generated mechanism-matrix row includes the published `CKM_*` value,
aliases, version introduced, workflow columns, parameter structs, internal
MockBackend catalog-smoke evidence, source-grounded MockBackend workflow
evidence, the semantic MockBackend constructor, the workflow-enforcement test,
exact-output simulator coverage evidence, provider artifact status, provider
gap status, any explicit unsupported reason, and any source-discrepancy reason.
The mechanism-row parameter struct list is source-local: it is populated only
from nearby mechanism prose such as "provides the parameters to `CKM_*`" or
explicit "has a parameter" statements, not from every `CK_*PARAMS` token in the
same spec file. The separate parameter-shape matrix remains the full
row-per-struct Rust/proto/FFI/shim coverage inventory.

Provider-backed tests remain required for real cryptographic/provider behavior.
The dated inventory marked provider gaps using selected historical
`pkcs11-check` artifacts; these are not current qualification evidence. The
snapshot distinguished 463 unique published mechanism values
from 479 official mechanism names/aliases. Provider artifacts cover 315 of
those names/aliases and leave 164 names/aliases as provider gaps. Internal
MockBackend coverage is reported separately from provider artifacts and cites
the backend tests that advertise every official mechanism, run every official
mechanism through the simulator's catalog-smoke workflows, and exercise exact
size-query/data-query paths for byte-output, handle-output, and
parameter-output workflows. The same matrix carries
`workflow_semantics_status`, `semantic_constructor`,
`source_grounded_workflow_enforcement_test`, `semantic_limitation`, and
`source_grounded_workflows` so those broad smoke tests are not mistaken for
OASIS-backed mechanism-specific semantics. It also cites negative
catalog-semantics tests that reject unadvertised mechanisms and source-unsupported
workflows on mechanism-bearing paths, so the all-official simulator catalog is
both broad and explicit about semantic limits.

### Parameterless Mechanisms (transparent proxy)

CKM_RSA_PKCS, CKM_RSA_PKCS_KEY_PAIR_GEN, CKM_SHA256, CKM_AES_KEY_GEN, CKM_EC_KEY_PAIR_GEN, and all others without params.

### FFI Reader Support Limits (2026-09-22)

Shape-bound FFI readers bound what untrusted caller memory can drive
(v0.2.0-T03; the nesting constant is mirrored on shim and backend sides):

- **Nesting budget:** at most 16 nested mechanism nodes per mechanism
  parameter (`MAX_NESTED_MECHANISMS`); the 17th nested node — and any
  repeated active caller address (a reference cycle) — is rejected before
  recursion;
- **Copy caps:** whole-struct and raw-fallback copies are bounded by
  `MAX_MECHANISM_PARAM_STRUCT_LEN` (65,536 bytes); embedded data payloads
  (seed, label, AAD, IV, …) by `MAX_SERIALIZABLE_BYTES` (512 MiB
  transport cap, ADR-0010);
- **Extent arithmetic:** every variable-length read validates
  count-fits-usize, count*stride overflow, cap/`isize::MAX` bounds, and
  end-address wrap before constructing a slice. This checks arithmetic,
  not mapping: embedded sub-pointers stay independent caller pointers
  under the FFI readability contract and are not contained in
  `ulParameterLen`;
- **Alignment:** callers may pass arbitrarily aligned (including packed)
  `CK_*` structs; readers copy via `read_unaligned` and never form
  aligned references into caller memory (pinned by the `misaligned_*`
  tests).

Over-budget mechanism inputs fail with `CKR_MECHANISM_PARAM_INVALID` on
both the shim readers and the backend typed conversion instead of
truncating or guessing.

## Exact Output Semantics (2026-04-04)

The shim uses exact/raw output semantics for all output-bearing PKCS#11
functions. The design requirement is **behavioral fidelity**: an application
loading the shim `.so` must not be able to distinguish it from loading the
real backend `.so` directly, except for network latency.

### How It Works

1. The shim sends the caller's exact buffer specification (NULL vs provided,
   exact length) to the daemon via a dedicated gRPC RPC.
2. The daemon passes the specification to the backend, which performs
   **exactly one** PKCS#11 FFI call with those parameters.
3. The shim writes back the exact result — `CK_RV`, returned length, and
   bytes (when present) — without local reconstruction.

### RPCs
## Mechanism coverage

Parameter definitions and conversions live in:

- `crates/types/src/mechanism.rs` and `mechanism_params_default.toml`;
- `crates/proto/proto/pkcs11-proxy-ng/v1/mechanism_params.proto` and `types.proto`;
- `crates/proto/src/convert/mechanism/` and `message_params.rs`;
- `crates/backend/src/ffi/ffi_conversion/`.

The official numeric catalog is generated in
`crates/types/src/mechanism_official.rs`. Mechanisms without parameters,
such as `CKM_RSA_PKCS`, `CKM_SHA256`, and `CKM_AES_KEY_GEN`, need no
parameter layout.

### MockBackend

| Constructor | Purpose |
| --- | --- |
| `with_default_mechanism_registry()` | Advertise the embedded registry. |
| `with_official_mechanism_catalog_smoke()` | Exercise generic transport paths for every published mechanism value. |
| `with_official_mechanisms()` | Advertise the same catalog, but enforce the mock's mechanism-specific flags, including its committed legacy fallback. |

Mock output is synthetic. Real providers are required to test cryptographic
behavior.

Mechanisms with published values remain in the catalog even when working
Markdown omits them. The semantic mock uses its current mechanism mapping and
then its committed fallback; only mechanisms with no resulting workflow flags
are rejected with `CKR_MECHANISM_INVALID`. It does not infer flags from
mechanism names.

The inventory keeps catalog smoke, source-based workflow tests, parameter
coverage, and provider evidence separate. Its `completion_gap_summary`
groups missing test citations, intentional omissions, and remaining gaps;
the underlying rows contain the reasons and evidence.

### FFI reader limits

- **Nesting:** at most 16 nested mechanism nodes. A 17th node or a cycle in
  active caller addresses is rejected before recursion.
- **Copy sizes:** parameter structs and raw fallback copies are limited to
  65,536 bytes (`MAX_MECHANISM_PARAM_STRUCT_LEN`). Embedded data such as AAD
  and IVs is limited to 512 MiB (`MAX_SERIALIZABLE_BYTES`).
- **Address arithmetic:** readers check count, multiplication, size, and
  end-address overflow before constructing a slice. These checks cannot prove
  that memory is mapped or readable. Embedded pointers remain subject to the
  caller's FFI contract; `ulParameterLen` does not bound their allocations.
- **Alignment:** readers use unaligned copies and do not form aligned
  references into caller memory.

Inputs over these limits return `CKR_MECHANISM_PARAM_INVALID` in shim
readers and backend typed conversion.

## Exact output semantics

For output-bearing calls, the shim sends the caller's buffer presence and
capacity to the daemon. The backend makes one native PKCS#11 call; the shim
returns its `CK_RV`, lengths, and bytes. It does not simulate size queries
or reconstruct `CKR_BUFFER_TOO_SMALL` from cached output.

| RPC | Output Shape | Functions |
|-----|-------------|-----------|
| `GetAttributeValueExact` | Per-attribute results | C_GetAttributeValue (with nested CKF_ARRAY_ATTRIBUTE) |
| `ByteOutputExact` | CK_RV + length + bytes | 18 byte-output functions (sign, encrypt, digest, etc.) |
| `ParameterOutputExact` | Output bytes + parameter write-back | 7 message-crypto + auth-wrap functions |
| `EncapsulateKeyExact` | Ciphertext + key handle | C_EncapsulateKey |


## External test tools

| Tool | Integration | Coverage |
|------|------------|---------|
| Google pkcs11test | Curated filter subset | Session, object, crypto, digest operations |
| OpenSC pkcs11-tool --test | Built-in test suite | Slot/token info, crypto smoke |
| GnuTLS p11tool | Token listing, object enumeration | URI-driven access |
| OpenSSL pkcs11-provider | CSR generation and signature check via PKCS#11 provider | Provider-based crypto workflow |


Provider testing instructions are in the [test guide](../crates/server/tests/README.md).
The [March provider tables](provider-support-tables.md) are historical.
