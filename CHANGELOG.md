# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.1] - 2027-01-02

### Added

- Settings for limits that were fixed. The defaults are the values of before. In `[proxy]`:
  `rate_limit_initialize` and `rate_limit_initialize_window_secs` (600 `C_Initialize` calls
  per minute from one IP address without authentication), `max_context_idle_secs`,
  `teardown_timeout_secs`, `slot_event_timeout_secs`, `token_info_cache_secs`,
  `tls_handshake_timeout_secs` and `tcp_keepalive_retries`. Also
  `resilience.metrics_max_connections` and `audit.checkpoint_interval_records`. The operator
  runbook describes them.

### Fixed

- `C_Sign` generates one-time passwords with `CKM_HOTP`, `CKM_SECURID` and `CKM_ACTI`. Shim
  and daemon must both have this version and the same platform sizes. (#87)
- `C_AsyncComplete` finishes calls that return bytes, such as `C_Digest` and `C_Sign`, in a
  session with `CKF_ASYNC_SESSION`. Until then the daemon keeps the buffers of the call.
  Before, it freed them while the provider could still write to them. Shim and daemon must
  both have this version. (#92)
- `CKM_SALSA20_POLY1305` and `CKM_CHACHA20_POLY1305`: with the nonce length in bits, as
  the specification has it, the shim read eight times too many bytes. The program could
  crash, and up to 168 bytes of its memory after the nonce went to the daemon and the
  provider. All earlier versions are affected. Update the shim. (#91)
- `CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE` (and `_DH`) return the protocol version that the
  provider writes to `pVersion`. (#88)
- A key handle inside a mechanism parameter that is unknown, or that the client may not
  use, gets `CKR_KEY_HANDLE_INVALID`. Before, it was `CKR_OBJECT_HANDLE_INVALID`. (#93)
- `CKM_BLOWFISH_CBC`, `CKM_TWOFISH_CBC` and their `_PAD` variants work (#90). So do other
  older mechanisms that were missing from the default list, among them
  `CKM_RC5_CBC_PAD`, `CKM_KEA_DERIVE`, `CKM_KIP_*`, `CKM_GOST28147`, `CKM_WTLS_PRF` and
  `CKM_SHA512_T_HMAC`. With `mechanism_discovery = "filtered"`, clients now also see the
  HSS and XMSS mechanisms and the Blowfish and Twofish key generation.
- The message calls take the parameter structures of the classic calls, for example for
  `CKM_AES_CTR` and `CKM_RSA_PKCS_OAEP`: in `C_MessageEncryptInit` and
  `C_MessageDecryptInit`, and with each message that is encrypted, decrypted, signed or
  verified. An init without the structure works too. Before, all this was refused with
  `CKR_MECHANISM_PARAM_INVALID`. Shim and daemon must both have this version. (#89)
- Message calls work with a provider that has these functions only in its PKCS#11 3.1 or
  3.2 function list. Before, most of them returned `CKR_FUNCTION_NOT_SUPPORTED`.
- The message init calls wait for a concurrent `C_CloseSession` of their session, as all
  other calls do.
- Message decryption and `C_UnwrapKeyAuthenticated` with GCM or CCM accept any generator
  and any number of fixed bits, as PKCS#11 ignores both there. Before, values that make no
  sense for encryption were refused with `CKR_MECHANISM_PARAM_INVALID`. Shim and daemon
  must both have this version.
- Message calls and `C_WrapKeyAuthenticated` accept overlapping buffers if the result does
  not depend on it. Two examples: the tag is behind the ciphertext in one buffer, whose
  whole size is the output size, and the IV is a part of the additional data. Before, the
  shim refused both with `CKR_MECHANISM_PARAM_INVALID`. Update the shim.
- Mechanisms of the PKCS#11 3.3 working draft work with their parameters: `CKM_KMAC128`,
  `CKM_KMAC256`, `CKM_IKE2_PRF_MULTI_KEY_DERIVE`, `CKM_IKE2_PRF_RESUME_DERIVE`,
  `CKM_ML_DSA_EXTERNAL_MU_GEN` and `CKM_ML_DSA_EXTERNAL_MU`. Shim and daemon must both
  have this version. Their numbers can change until 3.3 is published. (#94)
- `CKM_DSA_PROBABILISTIC_PARAMETER_GEN`, `CKM_DSA_SHAWE_TAYLOR_PARAMETER_GEN` and
  `CKM_DSA_FIPS_G_GEN` work, and the seed comes back to the application. Before, they were
  listed as mechanisms without a parameter. The structure went to the provider with the
  application's own pointer in it, and the provider could read or write at that address in
  the daemon and crash it. Shim and daemon must both have this version.
- With `provider_mode = "separate"`, the provider of a client is loaded when the client calls
  `C_Initialize`, as in a program that loads the provider itself. Before, the daemon loaded
  providers in advance, and a client could get one that did not know a token that had been
  created or changed since. With SoftHSM2 it could also miss a token for good, and the client
  got `CKR_TOKEN_NOT_RECOGNIZED`. `C_Initialize` now takes as long as the provider needs, and
  there is one provider process for calls without a client instead of two that wait.
- `PKCS11_PROXY_CONNECT_TIMEOUT` works for values above 5 seconds. Before, the TCP connection
  still had to be there after 5 seconds and the TLS handshake after 10. Update the shim.

### Changed

- TLS connections use the hybrid post-quantum key exchange `X25519MLKEM768`. Traffic that
  someone records today cannot be decrypted later with a quantum computer. Shims and
  daemons of older versions still connect, with the key exchange they know. For this the
  TLS library is now `aws-lc-rs` instead of `ring`. The shim file grows from 6.4 to
  8.8 MB. (#75)
- Updated dependencies, among them `tokio` 1.55.1, `thiserror` 2.0.32, `hyper-util` 0.1.23,
  `uuid` 1.30.1 and `base64` 0.23.1. Building from source is tested with `protoc` 37.1.

## [0.4.0] - 2026-12-25

### Added

- `proxy.provider_mode = "separate"`: a provider process for each client. Clients no
  longer share a login, sessions or session objects, and a provider crash affects one
  client. The default is still one provider for all clients. See "Many clients" in the
  operator runbook. For Linux; not tested on macOS and not available on Windows.

### Changed

- **Building from source needs Rust 1.89 or newer** (before: 1.88), because current
  dependencies need it. The published binaries are built with Rust 1.101.0.
- The Alpine package recipe uses and supports Alpine 3.25. Before, it was tested with
  3.22 and 3.23.
- All dependencies are updated, among them `rustls`, `tokio`, `tonic`, `libloading` 0.9
  and `toml` 1.

### Fixed

- Alpine package: the service script `/etc/init.d/pkcs11-proxy-ng` is executable. Before,
  OpenRC could not start it.
- The daemon no longer waits for the whole `proxy.shutdown_grace_secs` (30 seconds by
  default) when an idle client is connected. It ends one second after the last call, or
  five seconds after it has sent a long answer.
- The end of a long answer no longer gets lost when the daemon stops while a client with
  a slow connection is reading it.
- A login counts for `per_slot_failed_login_budget` and is in the audit log also when the
  client does not wait for the answer. Before, a client could try PINs without a limit of
  the proxy and without a record. The token's own limit always applied.
- The older `GetAttributeValue` call now has the time limit and counts for the limit of
  parallel calls, as all others do. The shim does not use it.

## [0.3.4] - 2026-12-25

### Added

- `/metrics` now exports backend call timeouts and circuit-breaker trips as
  counters, and stuck calls, in-flight calls and the breaker state as gauges.
  Before, these appeared only in the daemon log.
- `pkcs11-proxy-ng-cli get-info` shows the version of the daemon. Only a client
  that holds a context is told. Older daemons are shown as
  `unknown (older than 0.3.4)`; older clients work with a newer daemon.
- The operator runbook describes `audit verify`, its exit codes and what it
  cannot detect.
- Dependabot proposes weekly updates of the Cargo dependencies (including
  `fuzz/`) and of the GitHub Actions.

### Changed

- Several grants for one token no longer lift each other's limits. One grant must
  allow both the class and the `CKA_UNIQUE_ID` of an object. Before, a grant with
  only `classes` and one with only `objects` together allowed everything. Check
  policies that have several grants for one token.

### Security

- `C_GetOperationState` gave clients the provider's internal state, which with
  openCryptoki and NSS contains memory addresses of the daemon. `C_SetOperationState`
  passed a changed state to the provider. A client could end the daemon this way and
  choose the address that it jumps to. All earlier versions are affected. The state is
  now encrypted and authenticated, which makes it 28 bytes longer. It can be restored
  only unchanged, by the client that saved it and on the same token, until that client
  calls `C_Finalize` or the daemon ends. Anything else gets `CKR_SAVED_STATE_INVALID`.
  A client also can no longer use a state made elsewhere for a mechanism that its grant
  denies.
- NSS ignores the size of the buffers in `C_GetAttributeValue` and writes the whole
  value; version 5.27.1 of the Cosmian library does too. Through the proxy that overwrote
  the memory of the daemon with data that the client can choose, for example a long label
  read into a small buffer. All earlier versions are affected. The daemon now keeps enough
  unused address space behind these buffers: at least 64 MiB, and more if `CKA_VALUE` is
  longer. The space takes memory only if a provider writes there.
- Templates inside attributes (`CKA_WRAP_TEMPLATE` and relatives) contain pointers. The
  daemon accepted them as plain bytes too, so a modified client could make SoftHSM2 read
  any address of the daemon and return the content. `CKA_ENCAPSULATE_TEMPLATE` and
  `CKA_DECAPSULATE_TEMPLATE` were always sent this way: with Kryoptic, an ordinary
  application that uses them ended the daemon. All earlier versions are affected. The
  daemon now refuses such bytes, and the two attributes work. They need a shim of
  this version; with an older one they fail with `CKR_ATTRIBUTE_VALUE_INVALID`.
- `classes` and `objects` grants hold when another program replaces a key on the
  token. Before, a client that stayed logged in could use the new key through its
  old handle if the provider gave both the same number, as openCryptoki does. The
  daemon now checks the class and `CKA_UNIQUE_ID` of a token object at every use.
- Generating a one-time password (`C_SignInit` with `CKM_HOTP`, `CKM_SECURID` or
  `CKM_ACTI`) now fails with `CKR_MECHANISM_INVALID`. The result is a structure with
  pointers. The proxy returned them unchanged, so the client received memory addresses
  of the daemon instead of the password.

### Fixed

- `CKM_SHA512_T` works, and `CKM_HOTP`, `CKM_SECURID` and `CKM_ACTI` can verify a
  one-time password with parameters. They failed with
  `CKR_MECHANISM_PARAM_INVALID`. `discovery_mode = "filtered"` no longer
  hides 45 standard mechanisms without parameters, such as `CKM_SHA512_256` and
  `CKM_SHA256_KEY_GEN`.
- A provider that writes past the end of an output buffer no longer brings the daemon
  down. openCryptoki does this when it rejects a corrupted AES-KWP ciphertext, so one
  client could end the daemon for all clients. The daemon now keeps 1 KB of spare
  room behind the buffers for keys, random numbers and the results of cryptographic
  operations, and logs the first overrun as a warning.
- One client could make the daemon run out of memory by declaring large buffers for
  small results or attributes: 512 MiB for each call. The daemon now uses only as much
  memory as the provider writes, also when its memory is locked: on Linux 4.4 and later
  it locks pages when they are first used. Random numbers, mechanism parameters and
  other data that go back as a whole are limited to 64 MiB, the most that a response
  can carry. Many parallel calls with large results can still use much memory.
- Calls over TCP no longer stop for about 40 ms now and then. The daemon did not
  set `TCP_NODELAY`, so small responses waited for the client's delayed
  acknowledgment. `C_Initialize` over TCP on one machine took 43 ms instead of 2 ms.
- Shim: a process that is forked while another thread connects to the daemon no
  longer hangs in `C_GetFunctionList` or `C_Initialize`. A forked child also no
  longer keeps what the shim remembered about the parent's sessions.
- Script tests no longer fail on a busy machine because of short time limits.

## [0.3.3] - 2026-12-24

v0.3.3 closes gaps in authorization policies, keeps objects of different slots
apart, and fixes crashes of applications that use the shim. The remote listener
now needs TLS 1.3. Upgrade both the daemon and the shim. See the
[release notes](doc/release/v0.3.3-release-notes.md).

### Added

- Renew TLS certificates without a restart. On SIGHUP the daemon now also
  re-reads the server certificate, private key and client CA files and uses them
  for new connections. Open connections keep their sessions and logins. If the
  new files cannot be used, the daemon logs an error and keeps the complete old
  set. Windows has no SIGHUP and still needs a restart.

### Changed

- The remote listener now accepts TLS 1.3 only. Every released client uses it
  already. A load balancer or health probe that is limited to TLS 1.2 can no
  longer connect.

### Security

- `objects` and `classes` grants now hold after a login ended. Before, an old
  object handle kept its approval after `C_Logout`, or after the last session
  closed. Providers that use handle numbers again, such as openCryptoki, can give
  the number to another object, and the client could then use a key that its grant
  denies. The same was possible with a template that sets `CKA_TOKEN` twice to
  different values, when a creation or a search overlapped a logout or the close of
  a session, and when a search returned a key whose creation had been cancelled.
  Versions 0.2.0 to 0.3.2 are affected.
- An `objects` grant lets a client use the objects it created itself. That now
  ends with the login. Afterwards only the listed objects can be used.
- When one thread closed a session while another opened one, and the provider gave
  both the same number, the daemon could free mechanism parameters that the
  provider still used. It could also refuse calls on the new session.
- Object-class grants (`auth.policy.tokens.classes`) now also apply to keys made
  by unwrap, authenticated unwrap, encapsulate and decapsulate. Before, an
  identity that was not allowed secret or private keys could still store one on
  the token this way, although it could not use it afterwards. The call now
  returns `CKR_ATTRIBUTE_VALUE_INVALID`, as it does for create, copy, generate
  and derive.
- `C_SetOperationState` now applies object-class grants to its keys. A key that
  a grant denies now returns `CKR_KEY_HANDLE_INVALID`. Before, a key denied by an
  `objects` grant was left out, as if the state needed no key.
- Generating domain parameters now needs a grant for the class
  `domain_parameters`, also when the template does not name the class.
- The same check, for every operation, now covers a `CKA_CLASS` that a modified
  client sends in another encoding or more than once.
- One `C_DeriveKey` call can create several keys (SP 800-108). The checks for
  class grants and for private objects now cover all of them, not only the first.
- The check for private objects now reads `CKA_PRIVATE` in every encoding a
  modified client can send.
- An identity with a class grant must name `CKA_CLASS` when it unwraps, derives,
  encapsulates or decapsulates a key, because the key used for that can set
  another class. For SP 800-108 this includes the template of every additional key.
- A modified client can no longer make a provider read past the end of a buffer
  in the daemon with SKIPJACK private-wrap or KEA parameters. A length that is
  larger than the data sent with it now returns `CKR_MECHANISM_PARAM_INVALID`.

### Fixed

- Policies with a `classes` grant now work with providers that have no
  `CKA_UNIQUE_ID`, such as SoftHSM2 and NSS. Before, no key could be used there,
  not even by identities without any limit. Only an `objects` grant needs that
  attribute.
- `mechanisms` grants now know the names of the TLS 1.0 key derivation and DSA
  parameter generation mechanisms. Before, these needed the number.
- Calls that use a destroyed object or key now return the provider's own error
  code. Before, the proxy always answered `CKR_KEY_HANDLE_INVALID` or
  `CKR_OBJECT_HANDLE_INVALID`, where many providers use another code. Keys inside
  mechanism parameters and in `C_SetOperationState` still get the proxy's code.
- Objects of different slots no longer get mixed up when the provider gives them
  the same number, as NSS does. Before, destroying an object in one slot also
  invalidated the handle of the unrelated object in the other slot. A handle also
  reached the other slot's object when it was used there, even if that object
  belonged to another client. A handle now works only with sessions of its own
  slot. SoftHSM2 also accepts it with sessions of other slots; through the proxy
  that now returns the error for an unknown handle.
- A new object no longer loses its handle when the provider gives it the number of
  an older session object, for example after `C_Logout`, and the older session
  closes later. The same goes for an object that got the number of one that was
  created and destroyed while it was being made.
- Destroying an object no longer invalidates the object of a creation that
  started later and got the same handle from the provider.
- When two calls destroy the same object at once, the second one now waits for
  the first and then finds the object gone. Before, it could destroy a new object
  of another client that had got the same handle.
- A destroy that finishes after its request timed out or was cancelled now
  retires the handle. Before, the dead handle stayed in use and could later refer
  to another object.
- The shim no longer lets SIGPIPE end the application when the daemon closes the
  connection, for example on a restart. Applications that ignore or handle the
  signal were not affected, and neither was macOS. The fix is in the shim.
- `C_GetInterface` now returns `CKR_ARGUMENTS_BAD` when the provider does not have
  the requested version. Before, it returned `CKR_OK` and a NULL interface, which
  crashed OpenSSL with `pkcs11-provider` when the token was SoftHSM2 or another
  PKCS#11 2.40 provider.
- `C_DeriveKey` no longer returns `CKR_OBJECT_HANDLE_INVALID` because of leftover
  values in handle fields that the provider does not read. These are the returned
  key material of the SSL, TLS and WTLS key derivations, the HKDF salt key when
  the salt type is not a key, and the optional IKE keys. When such a derivation
  fails, the returned key material now stays as the caller left it.
- `CKM_TLS_KEY_AND_MAC_DERIVE` and `CKM_TLS_MASTER_KEY_DERIVE_DH` now work. Before,
  every call with parameters returned `CKR_MECHANISM_PARAM_INVALID`.
- The metrics socket now reads the whole request before it answers. A client that
  sent the request in several writes could get a 404 or a broken connection.

## [0.3.2] - 2026-12-24

v0.3.2 fixes a regression that has been in the daemon since v0.3.0: an
application that made no call for about 20 seconds lost its sessions and login.
Upgrading the daemon is enough; existing shims do not need to change. See the
[release notes](doc/release/v0.3.2-release-notes.md).

### Security

- Move to ed25519-dalek 3.0.0, curve25519-dalek 5.1.0 and sha2 0.11 for
  RUSTSEC-2026-0620, RUSTSEC-2026-0649, RUSTSEC-2026-0650 and
  RUSTSEC-2026-0659, and replace the yanked pin-project-lite 0.2.17 and
  serde 1.0.229. Audit checkpoint signatures are unchanged and existing audit
  logs still verify.
- Bound memory the client can make the daemon allocate for output. A request
  for very large attribute buffers or mechanism output fields is now refused
  with `CKR_HOST_MEMORY` before anything is allocated (limit: 512 MiB per call).
- Refuse operations in fail-closed audit classes while the audit log cannot be
  written, for example on a full disk. Before, only a full queue refused them,
  and a failed write was just logged.
- An audit write that is cut short, by a full disk or a crash, no longer makes
  the whole log fail verification. The unfinished line is removed before the
  next record, and records lost while writes failed are reported as a gap.
- Create audit log, checkpoint and anchor files readable by their owner only,
  whatever the umask. Existing files keep their mode.
- `C_GetInterfaceList` in the shim no longer writes past the caller's array when
  the interface catalog is refreshed during the call.
- Bump pulldown-cmark to 0.13.6 for RUSTSEC-2026-0414
  (exponential event growth with `ENABLE_WIKILINKS`, fixed in
  0.13.5). The crate reaches the proxy only as a prost-build
  build-time dependency: prost-build parses .proto doc comments
  with wikilinks enabled, but the input is the repository's own
  trusted schema files, never untrusted Markdown. Root + fuzz
  locks only.

### Fixed

- Idle applications keep their sessions and login. The daemon used to send
  HTTP/2 pings that a shim can answer only during a call, dropped the
  connection when none came back, and then discarded everything the
  application had open.
- A lost connection no longer discards sessions at once. The client has its
  lease (`proxy.lease_seconds`) to reconnect, which it does on its next call. A
  new client can still take over a disconnected client's slot immediately.
- An application that has been running for more than a day keeps its sessions
  when it pauses for longer than the lease, for example overnight. The 24-hour
  limit on idle sessions used to count from `C_Initialize`; it now counts from
  the last call.
- One slow object-creating call, such as an RSA key generation, no longer blocks
  object creation, searches, destroys and session closes in other sessions.
- The daemon no longer grows with every object a long-lived client creates and
  destroys.
- The function lists the shim returns no longer contain uninitialized padding
  bytes, so applications that compare them byte for byte see equal lists.

### Changed

- `proxy.http2_keepalive_interval_secs` and `proxy.http2_keepalive_timeout_secs`
  now set TCP keepalive, which the client's kernel answers. Names and defaults
  are unchanged, so existing configuration files need no edit.
- After a client crashes, its sessions stay open on the token for up to
  `proxy.lease_seconds` (default one hour) unless a new client takes the slot.
  In v0.3.0 and v0.3.1 they closed within seconds. Lower the lease if that
  matters to you.
- Amazon Linux service unit: `systemctl reload`, a stop timeout that outlasts
  the default drain, and managed runtime and log directories.

### CI

- The nightly provider matrix reported success while failing, since
  2026-09-26. It now fails when a lane fails and runs the remaining lanes too.
  The failures it had hidden were defects in the tests, not in the proxy, and
  are fixed.
- Pull requests run the SoftHSM2 tests against a real SoftHSM2. They used to
  skip and pass.
- Dependency advisories are checked daily, and a failing scheduled workflow
  opens an issue.
- `cut-release` refuses to tag a commit whose CI is not green, checks the
  version first, and pushes the receipt commit and tag together. `release`
  refuses to continue when it cannot read the existing release.

### Documentation

- Add `SECURITY.md` and `CONTRIBUTING.md`, a certificate-renewal procedure, and
  corrections to the runbook, error reference and install guides.

## [0.3.1] - 2026-10-27

v0.3.1 is a release-process release with no proxy behavior changes: it
simplifies the release path and leaves the v0.3.0 stabilization
baseline otherwise intact. The provider-matrix qualification planned
for this version did not land; see the [release
notes](doc/release/v0.3.1-release-notes.md).

### Changed

- Simplify the release path for development speed: no environment
  approvals (`release-tag`, `crates-io`, `release`) and no
  provider-qualification evidence on any of `cut-release.yml`,
  `publish.yml`, or `release.yml`. The dispatcher is the sole
  authorizer; the eight receipt gates, tag/CI binding, registry
  verification, and the non-destructive asset compare are unchanged.
  The retired contracts stay in `doc/release/` for history and can be
  restored if a gated flow is ever needed again.

## [0.3.0] - 2026-10-27

v0.3.0 is a stabilization release with no new features: it ships the
engineering-audit remediation campaign on top of v0.2.2 as a stable baseline
for the provider-matrix qualification that follows in v0.3.1. See the
[release notes](doc/release/v0.3.0-release-notes.md) and
[scope](doc/release/v0.3.0-scope.md).

### Security

- Refresh compatible dependency locks, including rustls 0.23.46 and
  rustls-webpki 0.103.16 for RUSTSEC-2026-0346 through RUSTSEC-2026-0349
  and RUSTSEC-2026-0382, and tokio 1.54.1 for RUSTSEC-2026-0384 and
  RUSTSEC-2026-0386 (tokio 1.54.0 is yanked). Applicability depends on the
  enabled TLS features and trust configuration; this is not a claim that
  every advisory was reachable in the proxy.

### Changed

- Refresh compatible CI action pins and mise while retaining Rust 1.98.1,
  the Rust 1.88 MSRV, and existing dependency policy and CI gates.
- Pin pkcs11-module to 0.2.0 for both workspace and packaged consumers until
  its libloading 0.9 API transition can be migrated together with the loader.

## [0.2.2] - 2026-10-05

v0.2.2 is a testing candidate that follows the published v0.2.1
release. Its theme is client-blocker repair: three v0.2.1 regressions
reported against a real client project are fixed with failing-first
regression tests and A/B base-vs-patched validation. See the [candidate
notes](doc/release/v0.2.2-release-notes.md).

### Fixed

- Daemon crash on `C_MessageEncryptInit` with `CK_CHACHA20_PARAMS` (#37):
  unmodeled message-opaque parameter bytes are no longer forwarded
  verbatim when the mechanism declares a pointer-struct shape. A strict
  shape gate (`message_opaque_admits_shape`) admits only byte-buffer and
  parameterless shapes and fails closed on unknown shapes; the shim
  refuses locally with `CKR_MECHANISM_PARAM_INVALID` (zero RPC), and the
  server backstop refuses opaque struct images at message-init, plain
  encrypt/decrypt init, and authenticated-wrap validation. Flat-byte
  opaque (e.g. CBC IV) and typed classic ChaCha20 paths are unchanged.
- Private `CKO_DATA` objects lost across logout/login (#35): providers
  that rotate private handles at logout no longer strand session-scoped
  objects. Positively session-scoped (`CKA_TOKEN=false`) unmapped
  handles are admitted when the session is the sole holder on the slot,
  with post-scan re-verification; shared-slot handles stay hidden per
  CROSS-PROC-001 isolation.
- `CKO_CERTIFICATE` objects never found (#36): providers that omit
  `CKA_PRIVATE` when unset (absent means public) are honored via the
  mint-record fallback, which admits recorded-public objects and keeps
  recorded-private, unrecorded, and foreign handles hidden.
- Last-mile message-opaque backstop (review F-01): fresh message-init
  construction re-checks admission against the request registry
  snapshot carried by the validated mechanism — the same snapshot the
  server gate used, so the two cannot disagree. Begin/Next/OneShot
  byte-reuse splits into a separate documented constructor.
- Cross-context destroy eviction (review F-02): `C_DestroyObject`
  now evicts the backend handle's mappings, privacy bits, and cached
  metadata in every context, closing the daemon-mediated
  handle-recycling ABA leg. Out-of-band provider mutation stays an
  accepted residual (see notes).

### Changed

- Version bookkeeping is single-sourced: `scripts/sync-versions.sh`
  mirrors the workspace `Cargo.toml` version into crate pins,
  packaging files, and the README token (with a `--check` mode wired
  into the packaging smoke); docs prose and workflow examples are
  version-free, so future bumps touch no documentation by hand.

### Known limitations

- All v0.2.1 limits carry forward, including the single logical client in
  one trusted security domain per daemon/provider instance. The v1
  typed-presence wire is decode-side only at the Phase-2 gate where
  noted; mixed shim/daemon versions are unsupported. Backend token
  objects outlive the client's Finalize/Initialize cycle (#27);
  stale-session message calls answer SHI by default and may differ
  from args-first native providers (#23 defect 4).
- Message-path mechanisms whose parameter shape is unmodeled are refused
  with `CKR_MECHANISM_PARAM_INVALID` instead of forwarding caller bytes;
  typed support for additional message parameter shapes is future work.

## [0.2.1] - 2026-10-04

v0.2.1 is a release that supersedes the published v0.2.0
release. Its theme is shape truthfulness: caller-NULL versus empty
distinctions are now preserved exactly across the shim, wire, daemon, and
backend FFI, with machine-checkable mechanism-parameter shapes and
transport validation at every server site. See the [release
notes](doc/release/v0.2.1-release-notes.md).

### Added

- Typed presence v1 wire schema (`Flat`/`Null`, version 83) with a
  machine-checkable mechanism-parameter manifest: shared shape
  descriptors, resolver, fingerprints, and a Phase-2 gate. The shim emits
  typed v1 readers with presence; the server validates transport shape
  (`PointerBytes`, `ValidatedMechanismParams`) at every handler site; the
  backend reconstructs Flat/Null at the FFI boundary with guarded backing.
  Verbatim and completeness quality gates pin the behavior, and exotic-tail
  envelopes cover the remaining input-pointer tail under decision D1(a).
- End-to-end `C_GetAttributeValue` template presence (FIX-1): a
  `template_null` wire bit travels from the shim through the daemon to the
  backend FFI, which materializes a real NULL for absent templates. The
  daemon fail-closed rejects an absent marker with a non-empty payload.
  Proven against a real Kryoptic backend, where NULL versus empty is
  provider-observable.
- Truthful 3.0 advertisement from slot provenance with 3.0 to 3.1 to 3.2
  dispatch, plus discovery of explicit `{3,1}` interfaces.
- Packed-32 (win32 ILP32) as a fourth v1 ABI, with
  `ParamAbi::native()` for 32-bit Windows.
- Shim regression nets: read-after-destroy canary (#26), NULL-shape
  termination/parity net (#30, #31), blocking slot-wait refusal with
  finalize regression (#25), async fixed-refusal 16-leg matrix (#24), and
  post-restart stale-handle `0x82` regression (#32).
- Assurance: cargo-fuzz harnesses with corrected seeds, expanded Miri
  scope, Kani proofs adopted for the width-translation laws, a coverage
  ratchet, and secret-boundary canaries with attribute classifier laws.
- Performance instrumentation: T1 comparator with receipts, RSA/EC keygen
  template parity gate, sign-pair latency bench receipts, degraded-
  operation control qualification (T3), and direct-leg bench mode (T4).
- macOS arm64 bundle packaging with smoke, CI lanes, and install doc.
- Release engineering: single-invocation workspace repackaging, tag
  checkout with out-of-repo artifact staging, CI candidate resolution from
  the green tag run, and cut-release dispatch fixes.

### Fixed

- Message-path shape handling: request-shape validation before session
  resolution (S1D4), residual auth-blocking gates hoisted above the
  session lock (SDD T4), NULL/nonzero preservation on `VerifyMessageNext`
  (S1D3), CK_ULONG-aligned provider-written query output (SDD T5), Raw
  auth-input negative branch coverage (SDD T1), Raw message parameters
  accepted at the backend FFI boundary, and D6(1)-gated operations
  forwarded after a contended PIN login.
- Verify-then-fix campaigns for independent review findings (F1-F6,
  NF1-NF7) and the deferred-minor wave (R16/R18/R19/R21/R23).
- Pre-existing i686/Windows test failures, win32 `ParamAbi::native()`,
  and win32 manifest failures on CRLF checkouts.
- Recorded decisions: RF-MC-ORDER option (a) — session arms stay
  SHI-first with an arm-difference pin; S1D4 AB-beats-stale-session
  scoped to `sanitize_inputs` on with a spec-precedence pin (#23).
- Solved decisions: memory token objects survive the client
  Finalize/Initialize cycle by design, pinned by a restart-lifecycle
  lock test (#27, known issue); #23 defect 4 solved as an accepted
  limitation — default SHI-first per spec §5.1.7 with a sanitize-on
  AB-first exception, native Kryoptic args-first order pinned as
  provider evidence.

### Known limitations

- All v0.2.0 limits carry forward, including the single logical client in
  one trusted security domain per daemon/provider instance. The v1
  typed-presence wire is decode-side only at the Phase-2 gate where
  noted; mixed shim/daemon versions are unsupported. Backend token
  objects outlive the client's Finalize/Initialize cycle (#27);
  stale-session message calls answer SHI by default and may differ
  from args-first native providers (#23 defect 4).

## [0.2.0] - 2026-09-28

v0.2.0 is a release for one logical client in one trusted security
domain per daemon/provider instance. Restart both before switching independent
clients or domains. Multi-client isolation and final platform/provider
validation remain open; see the [release notes](doc/release/v0.2.0-release-notes.md).

### Added

- Optional authorization policies based on client certificate identity, with
  object, class, mechanism, and extraction grants; per-principal rate and
  session quotas; and per-slot failed-login limits. Unmatched identities are
  denied when a policy is configured. `allow_all_authenticated` is an explicit
  override; `anonymous_principal` is an audit label and never grants access.
  Policies and allow-all settings require authenticated listeners.
- Tamper-evident audit logs with a hash chain and signed checkpoints. Records
  contain operational metadata, never PINs, keys, or raw payloads. Data-plane
  records can be dropped with gap reporting; fail-closed security records can
  reject a request after a backend side effect.
- Startup backend attestation using the module hash and library/token identity.
  Configuration hashes and reconnect/hot-swap re-attestation are not included.
- Backend object-population limits, authenticated local metrics, and optional
  context-scoped attribute coalescing.
- `[proxy] sanitize_inputs = true` to reject NULL data pointers with nonzero
  lengths and NULL init mechanism pointers before calling the provider. It
  defaults to `false`. Rejections return `CKR_ARGUMENTS_BAD` and leave the
  active backend operation intact.
- Server-managed mechanism registry, reloadable with SIGHUP and distributed
  to shims through `GetBackendInterfaces`. Operator exclusions hide mechanisms
  from discovery and reject their use with `CKR_MECHANISM_INVALID`.
  `PKCS11_PROXY_DISABLE_SERVER_REGISTRY=1` selects the local registry for testing.
- Startup and shutdown timeouts (30 seconds by default), a configurable backend
  health failure threshold, rejection of the shipped placeholder module path,
  and a startup warning for explicitly enabled unauthenticated TCP.
- Legacy `PKCS11_PROXY_SOCKET=tcp://host:port` support.
  `PKCS11_PROXY_ENDPOINT` takes precedence when both are set.
  `LOG_FORMAT=plain` selects readable logs; JSON remains the default.
- Alpine 3.22/3.23 APK and Amazon Linux 2023 RPM builds in GitLab CI. Packages
  are split into shim, daemon, and CLI, with an optional compatibility symlink
  package. Carrier images expose packages at `/apk` or `/rpm`.
- Windows x64/MSVC daemon and shim builds, a Windows ZIP release bundle, and
  additional Linux cross-width, musl, and platform checks. Validation limits
  are listed in the [release notes](doc/release/v0.2.0-release-notes.md).
- Typed X3DH transport and backend FFI conversion. The shim still rejects
  direct parameterized X3DH calls because their caller pointers lack bounded
  lengths; see [parameter support](doc/oasis-profile-coverage.md).
- Mechanism parameter layouts for DES CFB/OFB, SSL3/TLS keygen and MAC,
  CAMELLIA/ARIA/SEED encrypt-data derivation, BLAKE2B HMAC_GENERAL, and
  ECDH-X/COF AES-wrap.

### Changed

- Workspace MSRV is `1.88`; Alpine 3.22 and Amazon Linux 2023 use a
  rustup-managed toolchain because their stock Rust is older. Edition `2024` is
  preserved. See `AGENTS.md` rule 5 for the rationale.
- `[profile.release]` now sets `lto = "thin"`, `strip = "symbols"`, and
  `codegen-units = 1`. The shim cdylib and daemon binary shrink ~25-30%
  at the cost of ~30s additional CI build time.
- Shim's `MECHANISM_REGISTRY` storage changed from
  `OnceLock<MechanismRegistry>` to
  `OnceLock<RwLock<Arc<MechanismRegistry>>>` so the registry can be
  atomically swapped on reprobe. `state::mechanism_registry()` now
  returns `Arc<MechanismRegistry>` (cheap clone); callers never hold
  the read lock across FFI/RPC calls.
- `Pkcs11Client::get_backend_interfaces()` now returns a
  `BackendProbe { interfaces, mechanism_registry }` struct.
  `BackendProbe` is re-exported from the client crate.
- `Pkcs11ProxyService::new()` gains a `MechanismRegistrySource`
  argument; test helpers use the embedded default.
- Split the shim's 6078-line `helpers.rs` into a `helpers/` directory
  module (no behavior change).
- tonic features are now selected per-crate, so client-side artifacts
  no longer pull in the server stack.
- Workspace builds clippy-clean under `-D warnings`.
- `C_Login` on a slot held by another live context returns
  `CKR_USER_ALREADY_LOGGED_IN` faithfully and mints no logical login; the
  cached-PIN verifier is removed (ADR-0008 superseded by the ADR-0002
  rewrite). One-login-holder-per-slot is the mandated trade-off, bounded by
  the last-context-out and refcounted-teardown release paths. Login also
  self-heals a holderless-but-logged-in backend (F-01 reconcile: one logout
  + single retry → `OK`).
- `pkcs11-module` is now consumed from crates.io (version 0.2, which also
  provides the `pkcs11-abi` layout catalog) instead of the nested
  `crates/module`; the nested crate is removed. The backend keeps using the same
  `pkcs11_module::{function_list, tables::{...}}` API via the upstream
  re-export, so runtime behavior is unchanged. `pkcs11-proxy-ng-types` stays
  nested: it carries proxy-specific exact-output contracts and registry
  policy (effect validation, apply flags, operator exclusion, wiping secret
  owners) that the generic upstream `pkcs11-types` does not provide.
- Secret-classified `Pkcs11Client` results now return the wiping
  `SecretBytes` owner instead of `Vec<u8>` (T13; pre-release API migration,
  no compatibility shim): `wrap_key`, `wrap_key_authenticated` (both tuple
  members), `wrap_key_authenticated_typed` (wrapped blob),
  `unwrap_key_authenticated` (opaque parameter member),
  `get_operation_state`, `generate_random`, `async_complete` (payload
  member), `async_join`, the decrypt family (`decrypt`, `decrypt_update`,
  `decrypt_final`, the three `*_with_mechanism_out` byte members,
  `decrypt_digest_update`, `decrypt_verify_update`), `verify_recover`,
  and the message-API opaque members (`encrypt_message`,
  `encrypt_message_begin/next`, `decrypt_message`,
  `decrypt_message_begin/next` bytes and recovered data, `sign_message`,
  `sign_message_begin/next` parameter members). Read bytes inside
  `SecretBytes::expose`; exact-output result shapes are unchanged and
  their buffers are now adopted without copying. Public outputs stay
  plain `Vec<u8>`: ciphertext, digests, signatures, KEM ciphertext, and
  generated mechanism parameters (IVs).

### Removed

- `state::init_mechanism_registry` (the back-compat wrapper) — all
  callers migrated to `replace_mechanism_registry`.
- The minimum Rust version is 1.88, with edition 2024. CI checks that version;
  packaging uses rustup where the distribution compiler is older.
- Release builds use thin LTO, symbol stripping, and one codegen unit.
  Client artifacts no longer include the server's tonic features.
- The shim replaces its mechanism registry atomically when reprobed.
  `state::mechanism_registry()` now returns `Arc<MechanismRegistry>`;
  `replace_mechanism_registry` replaces `init_mechanism_registry`.
- `Pkcs11Client::get_backend_interfaces()` returns `BackendProbe`, containing
  interfaces and the mechanism registry. `Pkcs11ProxyService::new()` takes a
  `MechanismRegistrySource`.
- Module loading and ABI layouts come from the published
  [pkcs11-components](https://github.com/mingulov/pkcs11-components) crates
  on crates.io (version 0.2).
  Proxy-specific types remain in this repository.
- Admitted `C_Login` and `C_LoginUser` calls reach the backend even when a
  context already holds the slot login. Provider PIN errors and `ALREADY`
  results are preserved; `ALREADY` does not establish a logical login.
  Reconciliation of a backend login with no logical holder still uses one
  logout and one login retry.
- Secret-classified `Pkcs11Client` results return `SecretBytes` instead of
  `Vec<u8>`. Read them through `SecretBytes::expose`. This affects
  `wrap_key`, `wrap_key_authenticated` (both tuple members),
  `wrap_key_authenticated_typed` (wrapped blob),
  `unwrap_key_authenticated` (opaque parameter), `get_operation_state`,
  `generate_random`, `async_complete` (payload), `async_join`, the decrypt
  family (including `*_with_mechanism_out`, `decrypt_digest_update`, and
  `decrypt_verify_update`), `verify_recover`, and opaque or recovered-data
  members of message encrypt/decrypt/sign results. Ciphertext, digests,
  signatures, KEM ciphertext, and generated IVs remain plain `Vec<u8>`.

### Fixed

- NULL data pointers and NULL `C_VerifyInit`/`C_DigestInit` mechanism pointers
  reach the backend with their original lengths when sanitization is disabled.
  The backend determines the return value and operation state.
- Oversized or overflowing input lengths return `CKR_ARGUMENTS_BAD`.
  Embedded mechanism data is checked before reading; oversized parameters
  return `CKR_MECHANISM_PARAM_INVALID`. The 64 KiB struct limit no longer
  rejects valid embedded data, which has a separate 512 MiB transport limit.
- Native handles and mechanism IDs are range-checked before conversion to
  narrower `CK_ULONG` values, returning `CKR_FUNCTION_FAILED` on overflow.
- Native allocations remain owned while a provider may retain their pointers.
  Finalization closes admission and drains active calls before native cleanup.
  Failed initialization/finalization cannot recycle unsafe state. Unresolved
  retention uses the platform-specific whole-process stop described in the
  [ownership contract](doc/release/native-mechanism-ownership.md).
- Caller-NULL templates, empty GCM/CCM IV and AAD pointers, and OAEP source
  pointers retain their NULL/present distinction in the covered conversion
  paths.
- Interface discovery rejects a backend interface older than the requested
  version.
- SSL3/TLS/WTLS and SP800-108 derived output handles are virtualized and
  registered as private.
- Nested attribute queries preserve the caller's requested attribute types.
  Present zero-capacity attribute buffers keep their original capacity and
  output-length semantics. Oversized output capacities return
  `CKR_ARGUMENTS_BAD`.
- `C_FindObjects` uses the querying context's login state and object class.
  Storage objects with unknown privacy are hidden from logged-out queries.
  These checks do not establish multi-client isolation.
- Session cache eviction occurs on every close attempt. Closing the final
  session or all sessions releases the last logical holder's backend login
  before closing the native session.
- Successful `C_CopyObject` uses the copied object's `CKA_TOKEN` value when
  available. If its lifetime cannot be determined, native success is retained
  with a session-scoped virtual handle that may expire before the native object.
- Deriving with an explicitly destroyed base-key handle returns
  `CKR_KEY_HANDLE_INVALID`.
- NULL credential pointers with nonzero lengths are rejected locally with
  `CKR_ARGUMENTS_BAD` because the wire format cannot preserve that shape.
  This is a transport limit; protected-authentication providers may accept
  such inputs directly.
- Restored missing ARIA, SEED, and Camellia exclusions in the FIPS example.

### Security

- Completed the 2026-06-04 full-project review remediation (67 verified
  findings, all closed). Highlights: cross-client logical-login PIN validation and
  per-request context ownership enforcement (ADR-0009); object handles
  virtualized everywhere, including handles embedded in mechanism
  parameters; injective mTLS identity keys and validation of every
  certificate in a PEM bundle; zeroization of password material held in
  FFI parameter backings; fork-safe current-thread runtime in the shim;
  per-context concurrency caps; per-slot login/logout serialization
  closing a first-login race; bind-time umask for UDS socket
  permissions; `C_WaitForSlotEvent` authorization with unauthorized
  slot events suppressed; strict `cargo-deny` policy.
- Daemon login-family secret holders (login PIN, SO PIN, user PIN,
  old/new PINs, protected-auth username) moved from `Zeroizing` to
  the redacting `SecretBytes` owner: buffers are still wiped on drop
  and now also redact in `Debug`, so no current or future log line
  capturing a holder can leak secret bytes. The unused `zeroize`
  dependency was removed from the server crate.
- ADR-0013 secret migration complete: all 162 manifest-secret fields travel
  in wiping `SecretBytes` owners from the conversion boundary to the PKCS#11
  ABI with 0 waivers; secret wire messages carry redacted `Debug`; and a
  descriptor-aware pre-decode tower layer rejects duplicate fields, repeated
  oneof members, groups, truncation, and depth bombs before prost allocates.
  Independent 7.4 security review ACCEPT (0 Critical); all findings addressed.
- Privacy verification evidence (C3M Task 8): audit suites, 6-canary 0-leak
  checks, 5-drop sentinels, exit-70 honesty, and 34/34 + 32/32 static audits
  re-derived by the reviewer, mapped in `privacy.md`; plus a handler-level
  fail-closed-after-side-effect regression test.
- Closed the Wave 3 F1 authorization hole: a logically logged-out context's
  private-object create/copy/use is refused with `CKR_USER_NOT_LOGGED_IN`
  even when another tenant holds the backend logged in (D6; re-verified live
  on kryoptic, regressions 1→0).
- Added request-context ownership checks, object-handle virtualization,
  certificate-bundle validation, per-context concurrency limits, serialized
  slot login/logout, and bind-time Unix-socket permissions. Multi-client
  authentication-state and privacy isolation still required the then-planned
  v0.3 work (now the v0.4 scope; see `doc/release/v0.4.0-scope.md`).
- Secret buffers use wiping owners with redacted `Debug` output. Secret wire
  fields are classified, and malformed or ambiguous protobuf input is rejected
  before secret-bearing generated messages are allocated. See the
  [privacy contract](doc/release/privacy.md) for memory-lifetime limits.
- Added private-object create/copy/use checks for attempts to borrow another
  context's backend login.

### Known limitations

- `C_WaitForSlotEvent` accepts nonblocking calls only; blocking calls return
  `CKR_FUNCTION_NOT_SUPPORTED`.
- Message-AEAD parameter shapes and unqualified mechanism/wrap pointer shapes
  have compatibility limits. `GetAttributeValue` query probes still collapse
  a NULL zero-length template to a present zero-length template. See the
  [runbook](doc/runbooks/operating-pkcs11-proxy-ng.md). Shim and daemon versions
  must match.
- The musl daemon must use dynamic linking to load providers. The static CLI
  can be used with it; a static daemon cannot serve native modules.
- Platform builds, stub tests, and historical provider runs do not qualify the
  final candidate. Current evidence and remaining release work are listed in
  the [release notes](doc/release/v0.2.0-release-notes.md).

## [0.1.0] - 2026-05-15

Initial release of the Rust PKCS#11 remote proxy.

### Added

- **`pkcs11-proxy-ng`** daemon: gRPC/protobuf server that forwards PKCS#11
  operations from clients to backend tokens and HSMs.
- **`pkcs11-proxy-ng-cli`**: administrative and smoke-test command-line tool
  for managing daemon configuration, auth policy, and provider backends.
- **`libpkcs11_proxy_ng_shim.so`**: loadable PKCS#11 v2.40 / v3.0 / v3.2 shim
  library that consumers (NSS, OpenSC, GnuTLS, application code) link against
  to talk to the daemon. 104 functions implemented across all three interface
  versions.
- mTLS-authenticated transport with configurable authorization policy and
  identity-based access control.
- Provider isolation: per-backend test state and capability matrix probes.
- Hardening passes covering session lifecycle, attribute-template validation,
  wrap-handle return-value priority, NULL PIN pointer preservation, admin
  entrypoint guards, and sensitive config debug redaction.
- Concurrency stress, resource exhaustion, and config validation test suites.
- Protobuf contract drift checks ratcheted in CI.
- Provider-free release dry run (`scripts/release-dry-run.sh`) producing
  daemon, CLI, and shim artifacts under a staged install layout.
- Consumer integration scripts for SoftHSM2, NSS, OpenSC/GnuTLS, Python,
  and provider-backed end-to-end tests.
- Clippy static gate, local CI parity gate, and nightly workflow.

[0.1.0]: https://github.com/mingulov/pkcs11-proxy-ng/releases/tag/v0.1.0
[0.2.0]: https://github.com/mingulov/pkcs11-proxy-ng/releases/tag/v0.2.0
