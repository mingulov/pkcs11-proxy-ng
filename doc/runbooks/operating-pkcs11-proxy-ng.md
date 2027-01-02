# Operating pkcs11-proxy-ng — Runbook

| Companion docs | |
| --- | --- |
| CK_RV reference | [`doc/error-reference.md`](../error-reference.md) |
| Reference k8s manifests | [`examples/k8s/`](../../examples/k8s/) |
| Example configs (dev/staging/prod) | [`examples/configs/`](../../examples/configs/) |

## One client or many

By default all clients of a daemon share one loaded provider, and with it the
login. For more than one client, set `proxy.provider_mode = "separate"`: then each
client gets a provider process of its own. See [Many clients](#4d-many-clients).

The rest of this section is about the default mode, `"single"`.

Use one logical client in one trusted security domain per daemon and provider
instance. Restart both before handing the instance to an independent client or
domain, even after disconnect or logout. `[proxy] max_contexts = 1` limits
admission but does not clear native login state. Independent clients need
separate daemon/provider instances; shared HSM or token isolation needs its
own validation. The [v0.4 scope](../release/v0.4.0-scope.md) says what is promised
for many clients.

## v0.2 native-lifetime stop (implemented; candidate qualification separate)

If native shutdown cannot safely finish, the daemon attempts a whole-process
exit with status 70. A completed stop ends other client threads in a direct
embedding. Use one managed provider chain per process. The admitted Linux
paths use raw `exit_group(70)` on GNU/musl x86_64, x86, and aarch64; target
admission is separate from release qualification. See the
[native ownership contract](../release/native-mechanism-ownership.md).

Configure the supervisor to restart on exit status 70. For systemd,
`Restart=on-failure` or `always` can cover it; `on-abnormal` and `on-abort`
do not. Container entrypoints must pass through the daemon's exit status.

Allow `exit_group(70)` under seccomp and other syscall filters. Arbitrary
syscall denial or interception is unsupported, and there is no strict exit
deadline. This stop does not run cleanup, wipe retained secrets, or flush the
audit tail; token effects may be unresolved. Configure core dumps, collectors,
storage, and process inspection accordingly. `RLIMIT_CORE=0` alone does not
disable piped core collectors.

## 0. Prerequisites

* Kubernetes 1.28 or newer and `kubectl`; `jq` helps with log triage.
* A backend PKCS#11 module accessible to each daemon replica. SoftHSM2 is
  suitable for the demo; production deployments need their intended provider.
* For mTLS, a CA and certificates for the daemon and each shim client.

## 1. Install (first deploy)

Build and publish a runnable daemon image to your registry. The APK
carrier image (`packaging/alpine/Dockerfile.alpine`) is FROM scratch —
it only stages APKs at `/apk` and cannot run. Likewise
`tests/r2_resilience/Dockerfile.daemon` builds a test-only fixture
(weak PINs, `auth="none"`): use it as the pattern for your runtime
Dockerfile, not as a release image.

The commands below use the Kubernetes demo manifests, which contain fixed PINs
and unauthenticated TCP. For a real deployment, use the
[mTLS guide](../release/mtls-setup.md), set per-client authorization, and
provide your own runtime image and manifests.

```bash
# 1) Package the daemon and provider in a runnable image and publish it.
#    Dockerfile.alpine produces APKs only; it is not the runtime image.
docker build --build-arg ALPINE_BUILD_IMAGE=alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e \
  -f packaging/alpine/Dockerfile.alpine \
  -t pkcs11-proxy-ng:test-alpine3.25 .
docker build -f "<your-runtime-Dockerfile>" \
  -t "<registry>/pkcs11-proxy-ng:<version>-alpine3.25" .
docker push "<registry>/pkcs11-proxy-ng:<version>-alpine3.25"

# 2) Apply the reference manifests (or your Helm overlay), pointed at
#    the image you just published.
kubectl apply -f examples/k8s/
kubectl -n pkcs11-proxy-demo set image deploy/daemon \
  "daemon=<registry>/pkcs11-proxy-ng:<version>-alpine3.25"

# 3) Edit the ConfigMap to point at your backend module.
kubectl -n pkcs11-proxy-demo edit configmap daemon-config
# Replace [backend].module with the path inside the daemon container.

# 4) Trigger a rollout to pick up the edited config.
kubectl -n pkcs11-proxy-demo rollout restart deploy/daemon
kubectl -n pkcs11-proxy-demo rollout status deploy/daemon
```

**Smoke test.** List slots and sign once through the shim. The
`examples/k8s/` consumer also runs a repeated signing check; its manifests
use demo credentials and unauthenticated TCP.

## 2. Rolling upgrade

```bash
# 1) Bump the image tag in the daemon Deployment.
kubectl -n "<ns>" set image "deploy/<daemon-deploy>" "daemon=<registry>/pkcs11-proxy-ng:<new-version>-alpine3.25"

# 2) Watch the rolling update.
kubectl -n "<ns>" rollout status "deploy/<daemon-deploy>"

# 3) Verify consumer traffic stayed clean. If you have the
#    reference consumer StatefulSet, its log shows
#    `success`/`recoverable`/`unrecoverable` counts every 20 ops.
```

The demo manifests use `sessionAffinity: ClientIP`, `maxSurge: 1`, and
`maxUnavailable: 0`. Check consumer results during and after the rollout;
the observed demo result is not a guarantee for a different provider.

**Upgrade shim and daemon together.** Mixed versions are unsupported. Older
peers can lose the distinction between a NULL parameter pointer and a present
empty buffer for GCM, OAEP, and CCM; providers may return different results.
Since FIX-1 (v0.2.1) the same applies to `C_GetAttributeValue` templates: a
new shim against an old daemon (or vice versa) flattens caller-NULL to an
empty template, so a NULL-distinguishing provider such as kryoptic answers
`CKR_OK` where the matched pair answers `CKR_ARGUMENTS_BAD`.
Validate the parameter shapes your deployment uses before the rollout.

**If consumer reports unrecoverable errors during the rollout:**

1. Check pod readiness: `kubectl -n <ns> get pods -l app=<daemon-deploy>`.
2. If a new replica fails readiness, the rollout pauses. Investigate with
   `kubectl describe pod` and `kubectl logs`.
3. If consumer hits `Private/secret key not found` errors, the new
   replica is using its own SoftHSM2 token store instead of the
   shared one. Verify the `tokens` volume is mounted from the
   shared `hostPath` / PVC, not `emptyDir`.

## 2a. Mechanism-parameter transport v1 — daemon-first rollout

Since the v1 advertisement, the daemon's discovery response carries
`mechanism_parameter_transport_version = 1` plus the daemon's mechanism
ABI, and current shims emit versioned (v1) mechanism-parameter encodings
when they see that capability. The transport version is negotiated per
connection at probe time and is a monotonic maximum capability: newer
daemons keep accepting older (legacy) encodings.

**Roll daemons first, then shims.** The supported mixed pairs during the
rollout window are:

- New daemon + old shim: the old shim predates the capability field and
  emits legacy only; the new daemon accepts it.
- New shim + old daemon: the capability is absent, so the shim uses
  legacy emission automatically (absence/failure disables v1 — this
  fallback is correct behavior, not an error).

So: roll the daemon Deployment to the new version, verify consumer
traffic is clean, then roll the shim/consumer side. Do not roll shims
first: a new shim against an old daemon works (legacy fallback), but you
lose v1 coverage until the daemons follow, and a mid-window daemon
rollback under v1-emitting shims churns the negotiated version.

**No silent downgrade.** Once a daemon advertises v1 it honors v1 for
v1-emitting peers — it never silently processes a v1 encoding as legacy.
If a consumer that negotiated v1 is moved to an old daemon it re-probes
on reconnect and falls back to legacy; that is why mixed fleets need the
next paragraph, not version pinning.

**Sticky affinity + drain for mixed fleets.** Keep consumers pinned to
one daemon replica across the window (`sessionAffinity: ClientIP` as in
the demo manifests) so the negotiated capability cannot flap between 1
and absent from one RPC to the next. Keep `maxUnavailable: 0` and drain
old replicas: let in-flight operations finish and allow consumers to
reconnect (re-probe) before the old pod goes away. Keep the mixed window
short and validate the parameter shapes your deployment uses on both
sides before and after.

**Freeze refusal.** If a daemon logs `R23 FREEZE REFUSAL` at discovery
time, its mechanism-parameter manifest is incomplete and it deliberately
stays legacy (capability 0) rather than advertise a partial v1. That
happens only in inconsistent builds — treat it as a failed rollout:
stop, replace the daemon image with a qualified build, and do not
proceed to the shim rollout.

**Scope note.** The "mixed versions are unsupported" rule in §2 still
stands for behavior versions in general; the transport-version dimension
above is the explicit, designed exception for daemon-first mixed
operation *during the rollout window only*. Steady state is always
matched versions.

## 3. Rollback

```bash
# kubectl tracks rollout history. List previous revisions:
kubectl -n "<ns>" rollout history "deploy/<daemon-deploy>"

# Roll back to the previous version:
kubectl -n "<ns>" rollout undo "deploy/<daemon-deploy>"

# Or roll to a specific revision:
kubectl -n "<ns>" rollout undo "deploy/<daemon-deploy>" "--to-revision=<N>"
```

After rollback, verify that consumers reconnect, reopen sessions if needed,
and can sign or perform their normal operation.

## 4. Scaling daemon replicas

```bash
# Scale up / down (the Service's sessionAffinity keeps existing
# consumers stuck to their current backend; new consumer pods get
# the new replica).
kubectl -n "<ns>" scale "deploy/<daemon-deploy>" "--replicas=<N>"
```

**Capacity sizing.** Each replica's `proxy.max_concurrent_backend_calls`
(default 200) limits simultaneous backend calls; `proxy.max_blocking_threads`
(default 512) is the thread ceiling. Size these for the provider's measured
capacity and watch for circuit-breaker trips.

Keep the mechanism registry consistent across replicas so clients see the
same mechanism list after reconnecting.

## 4a. Crash isolation & blast radius — run multiple instances

**The vendor PKCS#11 module is loaded in-process in each daemon.** A SIGSEGV inside
the vendor `.so` therefore takes down **that daemon process** and drops the consumers
pinned to it. (In-process worker isolation was evaluated and
**deliberately deferred**: it cannot make a crash transparent, because PKCS#11
session/login/operation state is un-serializable and dies with the backend regardless,
and its remaining wins were not worth the complexity.)

**Supported mitigation — "safety" / stable-channel deployment: run multiple daemon
instances and partition consumers across them.** This is the same multi-replica
topology as §4. A backend crash is then contained to the **one** replica's consumers;
the other replicas and their consumers are unaffected, and the orchestrator restarts
the dead replica. No in-process feature is needed.

**Sticky routing is mandatory.** A PKCS#11 session handle is valid **only on the
replica that created it** (sessions live in that replica's backend process). So:

* ✅ Pin each consumer to one replica for its lifetime — the reference manifests do
  this with `sessionAffinity: ClientIP` (§4); a static per-consumer endpoint works too.
* ❌ Never put a round-robin L4 load balancer that spreads a single consumer's calls
  across replicas — you will get `CKR_SESSION_HANDLE_INVALID` storms.

**Consumers must reconnect after a replica restart.** A restart re-initialises the
backend fresh, so the consumer's sessions/login/in-progress operations are gone. The
shim auto-reconnects the gRPC channel with bounded backoff, but the **application** must
call `C_Finalize` and `C_Initialize`, reopen its sessions, and log in again — see §6
`CKR_CRYPTOKI_NOT_INITIALIZED`. A consumer that keeps using its pre-crash handles keeps
failing.

**For stronger containment,** partition more finely: a dedicated instance per token /
trust-domain, or per high-value consumer, so one consumer's crash-inducing input cannot
affect another's. The cost is N× backend `C_Initialize` and N× resource use.
The vendor PKCS#11 module runs inside the daemon. A crash in that module ends
the daemon process and drops its clients' sessions and in-progress operations.

Run separate daemon instances for separate trusted clients or domains. A
provider crash then affects clients assigned to that instance; the supervisor
can restart it.

**Keep each consumer on one replica.** A session handle is valid only on the
replica that created it.

* Use `sessionAffinity: ClientIP` as in the demo, or a fixed endpoint per client.
* Do not spread one client's calls across replicas; its handles will fail with
  `CKR_SESSION_HANDLE_INVALID`.

After a replica restart, the shim reconnects, but the application must reopen
sessions, log in again, and reestablish operations. Old handles are invalid.

Dedicated instances cost more provider connections and memory. Size the
deployment for those costs.

## 4b. Windows daemon operations (x64/MSVC)

The Windows daemon runs Windows provider DLLs over mTLS/TCP. The release ZIP
is produced by `scripts/release-windows.sh`.

- Configure `[listener.remote]` with `auth = "mtls"`. Windows rejects
  `[listener.local]` because Unix peer credentials are unavailable.
- Restart the daemon to apply mechanism-registry or config changes. Run it
  under a service or scheduled-task supervisor.
- Install the MSVC C runtime (`vcruntime140.dll`); otherwise the executable
  fails before it can log.
- For SoftHSM2 testing, initialize the token with `softhsm2-util.exe` on the
  Windows host. Set `SOFTHSM2_CONF`, put SoftHSM2's `lib/` directory on
  `Path`, and confirm initialization with a slot listing.
- An unsafe native shutdown attempts to end the whole process with status 70.
  Configure the supervisor to restart when it observes that status; see the
  [native ownership contract](../release/native-mechanism-ownership.md).

## 4c. Co-located consumer transport (latency)

When the consumer and the daemon run on the same host, prefer the
unix-socket listener over TCP loopback: per-RPC latency is dominated
by fixed transport cost (~57 µs TCP vs ~43 µs unix per cheap RPC in
the sign-pair bench), and the unix path cuts the measured sign-pair
p50 by ~29% (121 µs → 86 µs; MockBackend, release, host-dependent —
see `scripts/perf/README.md` for the decomposition recipe and
re-run before quoting).

```toml
[listener.local]
path = "/run/pkcs11-proxy/proxy.sock"
auth = "peer_cred"
```

```bash
# Consumer side (shim / CLI):
export PKCS11_PROXY_ENDPOINT="unix:/run/pkcs11-proxy/proxy.sock"
```

Authentication on this listener is Unix peer credentials (ADR-0005),
not mTLS. Remote consumers still use `[listener.remote]` with
`auth = "mtls"`; both listeners can be configured at once. Windows
daemons reject `[listener.local]` (§4b) — serve mTLS/TCP only there.
macOS arm64 deployments use the same unix listener (peer credentials
are supported on macOS); see `doc/release/macos-install.md`, shipped
in the macOS bundle.

## 4d. Many clients

A PKCS#11 provider has one login for the whole process. When several clients share
one provider, the second one gets `CKR_USER_ALREADY_LOGGED_IN`, and a logout of one
client logs out all. With

```toml
[proxy]
provider_mode = "separate"
max_contexts = 100
```

the daemon starts a process for each client context, and that process loads the
provider. To the provider it looks like 100 programs on one computer. One daemon and
one address remain, and clients need no change.

| | `"single"` (default) | `"separate"` |
| --- | --- | --- |
| Login, sessions, session objects | shared by all clients | each client has its own |
| Token objects | shared | shared |
| Provider crash | ends the daemon, all clients lose their sessions | only this client loses its sessions |
| Memory | one provider | one provider for each client and one more |
| Connections to the HSM | those of one program | those of one program for each client |

**Before you use it**

* Set `proxy.max_contexts` to the number of clients. The default is 1. A client over
  the limit gets `CKR_HOST_MEMORY` from `C_Initialize`. The same error comes when clients of
  one IP address call `C_Initialize` more than 600 times in a minute over TCP without
  authentication. Change that with `proxy.rate_limit_initialize`. There is no such limit
  with mTLS or a Unix socket.
* Ask the vendor how many programs or connections the HSM and its license allow. The
  daemon needs `max_contexts` and one more, and for a moment also those of processes that
  are just ending.
* `C_Initialize` takes as long as the provider needs to load. The daemon waits for
  `proxy.startup_timeout_secs` (30). If you set more than 60, also raise
  `PKCS11_PROXY_RPC_TIMEOUT_SECS` at the clients.
* The provider must allow several processes at once. A token that a provider keeps in
  its own memory is not shared: each client sees another one.
* SoftHSM2 with its file store is only good for tests here. While one process logs in,
  another one can read a file that is half written. The daemon lets only one client
  log in to a token at a time, but a client that calls `C_Initialize` at that moment may not
  see the token, or gets `CKR_GENERAL_ERROR` from `C_GetSlotList`,
  `CKR_TOKEN_NOT_RECOGNIZED` from `C_OpenSession`
  or `CKR_USER_PIN_NOT_INITIALIZED` from `C_Login`. Calling `C_Finalize` and
  `C_Initialize` helps. Without the proxy the same happens to programs that share such
  a token. openCryptoki and Kryoptic had no such problem with 100 clients.
* Plan memory: with SoftHSM2, 100 clients need about 300 MB. Other providers need more.
* All provider processes run as the same user. This mode keeps clients apart that trust
  each other. It is not a boundary between clients that do not.

**What is different**

* `proxy.max_concurrent_backend_calls`, `proxy.max_stuck_backend_calls` and
  `proxy.max_blocking_threads` count for each client, not for the daemon. With
  `max_stuck_backend_calls`, only the process of that client ends.
* `proxy.backend_health_consecutive_failures` has no effect: failures of one client's
  provider do not make the daemon `NOT_SERVING` for all others.
* The limits in `[rate_limit]` are shared by all clients of one identity or one token,
  as with one provider. Clients without authentication share one identity. There is one audit
  log and one metrics endpoint. When a provider process ends during a call, the audit
  log has a `System` record for that call with the result `CKR_DEVICE_ERROR`.
* A state from `C_GetOperationState` can be restored only while the process of the
  client that saved it runs.
* After a crash of its provider, a client gets an error for the running call and
  `CKR_CRYPTOKI_NOT_INITIALIZED` for the next ones. It must call `C_Initialize` and log
  in again, as after a restart of the daemon.
* The daemon reports `NOT_SERVING` after the provider of a client could not be loaded,
  until it can load one again. It tries every `proxy.eviction_interval_secs`. For this, and
  for calls that belong to no client, it keeps one provider process that no client gets.
* If the mechanism file is broken at a SIGHUP, new clients get the last good version.

In the process list, the processes of the clients are `--worker` children of the
daemon. They end with the client, when its lease ends, or with the daemon. When the
daemon stops, a process whose call hangs is killed five seconds after
`proxy.shutdown_grace_secs` at the latest. Do not start or stop them yourself. The log line `client has its worker` connects a context ID with a
process ID.

This mode is for Linux. The daemon also accepts it on macOS, but it is not tested
there. On Windows the daemon refuses to start with it.

## 5. Updating mechanism registry (vendor extensions, e.g. CloudHSM)

```bash
# 1) Edit the ConfigMap.
kubectl -n "<ns>" edit configmap "<daemon-config>"
# (Or update your Helm values and apply.)

# 2) The daemon reloads the registry on SIGHUP. The simplest way
#    to get the new registry live across all replicas is a rolling restart.
#    Alternatively, exec into each pod and `kill -HUP 1`.
kubectl -n "<ns>" rollout restart "deploy/<daemon-deploy>"

# 3) Restart consumer services so their next C_Initialize fetches
#    the new registry. The shim doesn't background-poll the
#    registry — it picks up changes only via reprobe (which runs at
#    every C_Initialize) or full process restart.
kubectl -n "<consumer-ns>" rollout restart "deploy/<consumer-deploy>"
```

**Confirm the new revision is live.**

```bash
kubectl -n "<ns>" logs "deploy/<daemon-deploy>" | jq -c 'select(.fields.message=="mechanism registry ready") | .fields'
# {"discovery_mode":"transparent","param_shapes":52,"parameterless":162,"revision":"05b1bd2c615bde04"}
```

The `revision` field is a SHA-256-prefix of the loaded TOML. New
contents produce a new revision.

### Shipped vendor overlays

`examples/vendors/` retains example registry entries for provider integration.
The following standard mechanisms are already in the embedded default registry:

- `bouncyhsm-blake2b.toml` — `BLAKE2B_*_HMAC_GENERAL`
  (OASIS v3.2 standard `0x400E/0x4013/0x4018/0x401D`, single-`CK_ULONG`
  `mac_general` shape).
- `opencryptoki-ecdh-x-cof.toml` — `CKM_ECDH_X_AES_KEY_WRAP` /
  `CKM_ECDH_COF_AES_KEY_WRAP` (`0x4038/0x4039`, `ecdh_aes_key_wrap`
  shape).

No overlay is needed to enable those standard entries. For a customized registry,
set `[mechanisms].config_path` (or `PKCS11_PROXY_MECHANISMS` for a local shim),
then reload per §5. Mechanism discovery still reflects the selected provider.

### ConfigMap `subPath` caveat

K8s ConfigMaps mounted with `subPath` **do not auto-update** when the
ConfigMap is edited. Use a regular volume mount so the daemon sees
edits to `mechanism_params.toml` within ~60 s of `kubectl apply`,
then send SIGHUP to reload. The reference manifest at
`examples/k8s/20-daemon-deployment.yaml` already
uses the directory-mount pattern.

```yaml
# RIGHT: full directory mount, picks up updates.
volumeMounts:
  - name: proxy-config
    mountPath: /etc/pkcs11-proxy-ng
volumes:
  - name: proxy-config
    configMap:
      name: pkcs11-proxy-ng-config

# WRONG: subPath stays frozen at pod-create time. Only fix is
# kubectl rollout restart, defeating the SIGHUP reload flow.
# volumeMounts:
#   - name: proxy-config
#     mountPath: /etc/pkcs11-proxy-ng/proxy.toml
#     subPath: proxy.toml
```

### Authorization policy edits require a restart

Unlike the mechanism registry above, the `[auth.policy]` token policy is
loaded once at startup and is NOT reloaded on SIGHUP. Editing the policy
therefore requires a daemon restart (`kubectl rollout restart`), and
contexts already open keep the grants captured at their `C_Initialize`.

### Certificate renewal

On SIGHUP the daemon reads `ca_cert`, `server_cert`, and `server_key` again and
uses them for new connections. Open connections keep their sessions and logins.
The daemon does not read `proxy.toml` again, so keep the same paths. To renew:

1. Install all new files under the configured paths, keeping the private key at
   mode `0600`. When the CA changes, first deploy a bundle containing both the
   old and new CA to the daemon and to every client.
2. Send SIGHUP before the old certificate expires: `kill -HUP <daemon-pid>`,
   `systemctl reload pkcs11-proxy-ng` with the packaged service, or
   `kill -HUP 1` in each pod. This also reloads the mechanism registry.
3. Look for `TLS certificates reloaded` in the log. On
   `TLS certificate reload failed`, the daemon keeps using the complete old set.
   The files get the same checks as at startup; fix the reported problem and
   send SIGHUP again.
4. A client needs no action if it already trusts the CA of the new server
   certificate. After changing a client's own certificate or CA file, have it
   call `C_Finalize` and `C_Initialize`, or restart it.

Files mounted into a pod with `subPath` never update; see the caveat above.
Windows has no SIGHUP: restart the daemon there. A restart loses all contexts,
sessions, and logins.

Mapped client identities can change with a new client certificate; check the
`[auth.policy]` keys before rolling one out. The daemon does not check CRLs or
OCSP. To revoke a client, remove its policy entry or rotate the client CA, then
restart the daemon. SIGHUP alone is not enough: it does not reload the policy,
and connections that are already open stay open after the client CA changes.

## 6. Troubleshooting common CK_RV codes

### CKR_DEVICE_ERROR (0x30)

**Most likely cause — ambiguous, two sources.** Either (a) a transport-level
failure to the daemon — pod restart, network partition; or (b) a
**backend-reported error** forwarded unchanged. (Daemon overload /
circuit-breaker trips surface as `CKR_HOST_MEMORY`, and backend-call
timeouts as `CKR_FUNCTION_FAILED` — see `doc/error-reference.md`
for the full proxy-originated mapping.)
Some modules use `CKR_DEVICE_ERROR` as a catch-all: e.g. kryoptic returns it for its
crypto-backend (OpenSSL) path, so a rejected `C_Verify`, an integrity failure, or an
unmapped crypto error surfaces here too. The proxy does not invent a "network error"
code (ADR-0003 §5), so this value alone cannot tell the two apart. **To distinguish:**
a transport failure clears on the shim's automatic reconnect/retry; a backend error
persists on retry. The authoritative "daemon restarted, re-initialize" signal is
`CKR_CRYPTOKI_NOT_INITIALIZED` (below), **not** this code.
Providers can also return `CKR_DEVICE_ERROR` for their own failures. Match
the request ID in daemon logs to determine whether the provider returned it.
Do not infer the cause from this code alone. A lost context after restart
surfaces as `CKR_CRYPTOKI_NOT_INITIALIZED`.

**Triage.**

1. Is the consumer pod stable? `kubectl get pods -l app=<consumer>`.
2. Can the consumer reach the daemon? Run the CLI's `list-slots` command
   from the consumer environment using the configured endpoint and mTLS files.
3. Are the daemon's logs showing circuit-breaker trips?
   `kubectl -n <ns> logs deploy/<daemon> | jq -c '. | select(.fields.message | startswith("Backend circuit breaker"))'`.
4. If breakers are tripping, check backend (HSM) capacity vs.
   `proxy.max_concurrent_backend_calls`.
5. With `resilience.metrics_socket` set, the same signals are metrics:
   `curl --unix-socket <socket> http://localhost/metrics`. A growing
   `pkcs11_proxy_backend_stuck_calls` points at a wedged token;
   `pkcs11_proxy_breaker_open` with no stuck calls points at overload.

**Recovery.** The shim reconnects after a transient transport failure. For
persistent errors, inspect the provider and recent changes before deciding
whether to roll back or add capacity. Reconcile state before retrying a
non-idempotent call.

### CKR_CRYPTOKI_NOT_INITIALIZED (0x190)

**Most likely cause.** The daemon restarted, or the context lease
(`proxy.lease_seconds`, default 3600) expired. Contexts are held only in
daemon memory, so any restart drops them, however short.

The lease runs from the application's last call. While the application stays
connected, open sessions keep its context alive past the lease, until it has
made no call for 24 hours. Once the connection is lost, they no longer do.

**Triage.**

1. Was the daemon restarted? `kubectl -n <ns> get pods -l app=<daemon> -o wide`
   — check pod ages.
2. If yes, the application must call `C_Finalize` and `C_Initialize`, then
   reopen its sessions.

**Recovery.** Bounce the consumer service so it gets a fresh
`C_Initialize`. If the consumer keeps hitting this repeatedly, the
daemon may be unstable — investigate via daemon logs.

### CKR_TOKEN_NOT_PRESENT (0xE0)

**Most likely cause.** Slot/token-scoped RPC (e.g. `C_GetSlotList`)
hit while the daemon was unreachable.

**Triage / recovery.** Same as `CKR_DEVICE_ERROR`. The CK_RV
difference is which entry point the application hit; the underlying
remedy is the same.

### NOT_SERVING readiness probe

The daemon's health endpoint reports `NOT_SERVING` after repeated
unhealthy backend outcomes reach `backend_health_consecutive_failures`
(full contract: [health-contract.md](../release/health-contract.md)).
Kubernetes pulls the pod out of the Service endpoint pool. During
graceful-shutdown drain the daemon does not flip to `NOT_SERVING` —
it stops accepting, so probes fail or stall past their timeout
instead of reporting a verdict.

**Triage.**

1. Is the daemon draining? Then probes fail to connect; they do not report
   `NOT_SERVING`. `kubectl logs ... | jq -c 'select(.fields.message | contains("SIGTERM"))'`.
2. Backend hang? `kubectl logs ... | jq -c 'select(.fields.message | contains("Backend call timed out"))'`.
3. Persistent NOT_SERVING + healthy daemon = wedged backend; restart
   the daemon to force `populate_slots` to re-discover.

### "Private/secret key not found" / CKR_OBJECT_HANDLE_INVALID

**Likely cause.** A new daemon replica cannot see the key in its provider's
store. The demo uses shared SoftHSM2 storage on one node; other deployments
need provider-appropriate shared access.

**Triage / recovery.** Verify the `tokens` (or provider-specific) volume
is shared by the intended replicas, or confirm each replica reaches the same
network HSM. A per-pod `emptyDir` creates separate token stores.

### CKR_USER_ALREADY_LOGGED_IN on a consumer that never logged in (0x100)

A previous context may still hold the slot login. The provider can return
`CKR_USER_ALREADY_LOGGED_IN` without checking the new PIN, so this result
cannot establish that the new client authenticated. Do not retry with a
different PIN.

Check daemon logs for the login holder and wait for it to log out, close its
last session, finalize, or expire. If the holder has stopped but the warning
`Login reconciling holderless-but-logged-in backend` repeats, inspect the
matching `last-holder backend logout` warning and provider behavior. Use a
fresh daemon/provider instance for a new independent client or a test that
requires pristine state.

## 7. On-call checklist

1. Check daemon pod health and recent restarts with `kubectl -n <ns> get pods`.
2. If a rollout is running, check its status and the consumer's operation
   results. If a pod is failing, use `kubectl describe pod` and daemon logs to
   identify startup, resource, or provider errors.
3. If pods are healthy but calls fail, match the request ID in daemon logs.
   Check the provider and the [error reference](../error-reference.md) before
   retrying a call whose outcome may be unknown.
4. After a daemon restart, have the application reopen sessions and log in
   again. Confirm its normal operation succeeds.

## 8. Useful one-liners

```bash
# Stream all daemon JSON logs across replicas, jq-parsed:
kubectl -n "<ns>" logs -f -l "app=<daemon>" | jq -c .

# Just WARN/ERROR levels:
kubectl -n "<ns>" logs -f -l "app=<daemon>" | jq -c 'select(.level=="WARN" or .level=="ERROR")'

# Watch backend-call counters via the daemon's own internal eviction-task log:
kubectl -n "<ns>" logs -f -l "app=<daemon>" | jq -c 'select(.fields.message | contains("backend call usage"))'

# Check which mechanism registry revision a daemon replica loaded:
kubectl -n "<ns>" logs "deploy/<daemon>" | jq -c 'select(.fields.message=="mechanism registry ready") | .fields.revision'

# Force a daemon registry reload without restarting:
kubectl -n "<ns>" exec "deploy/<daemon>" -- kill -HUP 1

# Which version does the running daemon have? (plus the TLS flags, if any)
pkcs11-proxy-ng-cli --endpoint "<endpoint>" get-info | grep '^Daemon version'
```

`get-info` initializes a client context, so it needs the same credentials as
any other client, and a context slot under `proxy.max_contexts`. The daemon
does not tell its version to the `health` or `diagnostics` probes. A daemon
older than 0.3.4 is shown as `unknown (older than 0.3.4)`.

## 8a. Environment variable overrides

The daemon honours a small set of env vars that override TOML fields,
useful in container/k8s deployments where the TOML is supplied via a
ConfigMap and per-pod values need late-binding.

| Variable | TOML field | Notes |
| --- | --- | --- |
| `PKCS11_PROXY_BIND` | `listener.remote.bind` | TCP listen address; with no `[listener.remote]` block it creates an unauthenticated listener only if `PKCS11_PROXY_ALLOW_INSECURE=1`. |
| `PKCS11_PROXY_BACKEND_MODULE` | `backend.module` | Absolute path to the backend PKCS#11 `.so` the daemon dlopens. |
| `PKCS11_PROXY_BACKEND_ARGS` | `backend.initialize_args` | Backend-specific `C_Initialize` args string (e.g. NSS config dir spec). |
| `PKCS11_PROXY_MECHANISMS_CONFIG` | `mechanisms.config_path` | Path to the mechanism_params.toml registry served to shims. |
| `PKCS11_PROXY_ALLOW_INSECURE` | `listener.remote.allow_insecure_tcp` | Set to 1 to let `PKCS11_PROXY_BIND` create an unauthenticated TCP listener. |
| `PKCS11_PROXY_RESILIENCE_METRICS_SOCKET` | `resilience.metrics_socket` | Unix-domain metrics endpoint path; serves Prometheus text on GET /metrics (mode 0600). |
| `PKCS11_PROXY_RESILIENCE_FIND_THRESHOLD` | `resilience.find_result_warn_threshold` | `C_FindObjects` result size above which a pathological-population event is counted and logged. |
| `PKCS11_PROXY_TEST_HOOKS_CONTROL_SOCKET` | `test_hooks.control_socket` | Hook-gated control endpoint path (mode 0600); requires a native-owner-test-hooks build, default builds fail closed. |

**Precedence (lowest → highest):** TOML defaults < TOML file < environment.

The same table can be printed from the binary itself:

```
pkcs11-proxy-ng --print-env-vars
```

`--print-env-vars` exits 0 without loading the config — safe to call
from a healthcheck or a Dockerfile-style sanity probe.

## 8b. Shim env vars (consumer side)

The shim is a `.so` loaded by the application; it has no CLI, so its
configuration is purely via env vars. The application's environment
controls which proxy the shim connects to and how.

### Connection

| Variable | Purpose | Notes |
| --- | --- | --- |
| `PKCS11_PROXY_ENDPOINT` | gRPC endpoint URL, e.g. `http://daemon:7512`, `https://daemon:7512`, or `unix:/run/proxy.sock` | Canonical. Wins over `PKCS11_PROXY_SOCKET` if both are set. |
| `PKCS11_PROXY_SOCKET` | Back-compat with the original C `pkcs11-proxy`. Accepts only `tcp://host:port`; `tls://` is **not** supported (use mTLS via `PKCS11_PROXY_ENDPOINT=https://…` + `PKCS11_PROXY_TLS_*`). | `tls://` is a loud error that fails the connection (never falls back to the default endpoint); other non-`tcp://` values log a warning and use the default. |
| `PKCS11_PROXY_CONNECT_TIMEOUT` | Limit for one connection attempt with its TLS handshake, seconds. Default `5`. | Plain integer. Before v0.4.1, values above 5 had only a partial effect. |
| `PKCS11_PROXY_CONNECT_ATTEMPTS` | Max gRPC connect attempts per `C_Initialize` (bounded backoff + jitter). Default `10`. | Lower it to fail fast on an unreachable daemon; clamped to `1..=10` — it cannot raise the cap. |
| `PKCS11_PROXY_RPC_TIMEOUT_SECS` | Per-RPC client deadline, seconds. Default `60`. | Positive integer; unset, unparseable, or `0` falls back to `60` with a warning. Raise it for tokens whose operations legitimately run longer — but only together with the server's `proxy.request_timeout_secs` (also default `60`): the daemon independently abandons a backend call at its own timeout, so raising the client deadline alone does not let an operation run any longer. |

### mTLS (client side)

| Variable | Purpose |
| --- | --- |
| `PKCS11_PROXY_TLS_CA_CERT` | Path to a PEM trust anchor for verifying the daemon's server cert. |
| `PKCS11_PROXY_TLS_CLIENT_CERT` | Path to the shim's client cert PEM. |
| `PKCS11_PROXY_TLS_CLIENT_KEY` | Path to the shim's client private key PEM. |
| `PKCS11_PROXY_TLS_DOMAIN` | SNI / cert-name override; usually unnecessary when the endpoint hostname matches the cert. |

The first three are required together — setting only one or two is
an error that fails the connection. `PKCS11_PROXY_TLS_DOMAIN` is
optional: an SNI / server-cert-name override for when the endpoint
hostname does not match the certificate.

### Mechanism registry

| Variable | Purpose |
| --- | --- |
| `PKCS11_PROXY_MECHANISMS` | Path to a TOML override file the shim layers on top of its embedded default registry at `C_Initialize`. Used only until the server-published registry arrives via `GetBackendInterfaces`. |
| `PKCS11_PROXY_DISABLE_SERVER_REGISTRY` | If set (except an explicit falsy `0`/`false`/`no`/`off`, which re-enables), the shim ignores the server-published registry and uses only the embedded default + `PKCS11_PROXY_MECHANISMS` override. Test/debug use only — production should leave this unset so vendor mechanisms picked up by the daemon's `[mechanisms].config_path` are honoured. Value parsing is defined by `server_registry_disabled` in `crates/shim/src/interface_probe.rs`: empty, unrecognized, and non-UTF8 values keep the legacy disable (deliberate fail-legacy). |

## 8c. Private diagnostic bundles

Run `scripts/collect-debug-bundle.sh` to create an archive under
`target/debug-bundles/`, or use `--output-dir` for an owned directory. The
collector requires a private output directory and creates the archive with
mode `0600`. It fails if the output path changes during collection.

The archive includes an allowlist of system and tool versions, Git state,
provider/build artifact presence, and whether selected environment variables
are set. It excludes environment values, raw logs, config files, command
errors, and workspace contents. `--include-logs` is rejected because arbitrary
logs cannot be sanitized automatically.

Extract and inspect every file before sharing the archive. If logs or config
fragments are needed, review and redact them separately; share only the
relevant excerpt.

## 8d. Operator knob reference (daemon TOML)

Every daemon knob below is sourced from `crates/server/src/config.rs`
(the reference named by the shipped `packaging/config/proxy.toml.default`).
Unknown fields are rejected at parse time, and every constraint in the
tables is enforced loud at startup — the daemon refuses to start rather
than running degraded. Only the 8 vars in §8a are env-overridable;
everything else comes from the TOML file. The shim (consumer) side is
env-only and lives in §8b — note in particular
`PKCS11_PROXY_RPC_TIMEOUT_SECS`, the client half of the deadline pair
with `proxy.request_timeout_secs`.

A doc-sync test (`operator_knob_list_matches_config_source` +
`runbook_knob_table_covers_every_operator_knob`) pins this section:
adding a config field without a row here fails CI.

### [backend]

| Knob | Default | Notes |
| --- | --- | --- |
| `backend.module` | (required) | Absolute path to the backend PKCS#11 `.so`. The shipped placeholder is refused at startup; the path must exist and must not be group/world-writable. |
| `backend.initialize_args` | unset | Backend-specific `C_Initialize` args string (e.g. NSS config dir spec). |

### [proxy]

| Knob | Default | Notes |
| --- | --- | --- |
| `proxy.mechanism_discovery` | `transparent` | Deprecated and ignored; any other value only logs a warning. To filter discovery, set `discovery_mode = "filtered"` in the mechanism registry file (`mechanisms.config_path`). |
| `proxy.lease_seconds` | `3600` | Context lease, seconds since the client's last call. Must be > 0. A connected client with open sessions is exempt until it has been idle for `proxy.max_context_idle_secs`. For a client that crashed, this is how long its sessions and login stay open on the token, unless a new client needs the slot first (`proxy.max_contexts`). |
| `proxy.max_context_idle_secs` | `86400` (24 h) | How long a connected client with open sessions may be idle, seconds. Then it loses its sessions and login. Has no effect below `lease_seconds`. Must be > 0. |
| `proxy.max_message_bytes` | `67108864` (64 MiB) | gRPC per-message ceiling, both directions. Must be 1..=64 MiB; matches the client cap so no leg truncates below another. |
| `proxy.request_timeout_secs` | `60` | Deadline pair (daemon half): backend-call and gRPC request timeout, seconds. Past it the daemon stops waiting and returns `CKR_FUNCTION_FAILED`; the backend call may still complete. Must be > 0. Raise together with the shim's `PKCS11_PROXY_RPC_TIMEOUT_SECS` (§8b) — raising the client deadline alone does not extend the daemon's abandonment. |
| `proxy.max_concurrent_backend_calls` | `200` | Breaker cap on concurrent backend calls. Must be > 0 and ≤ `max_blocking_threads`. |
| `proxy.max_blocking_threads` | `512` | Tokio blocking pool for backend FFI calls. Must be > 0. |
| `proxy.eviction_interval_secs` | `5` | Eviction-task sweep period, seconds. Must be > 0. |
| `proxy.max_contexts` | `1` | Max active contexts; `0` = unlimited. The default `1` is the single-logical-client admission guardrail. |
| `proxy.provider_mode` | `"single"` | `"single"`: all clients share one provider. `"separate"`: a provider process for each client, up to `max_contexts` ([many clients](#4d-many-clients)). |
| `proxy.http2_keepalive_interval_secs` | `15` | Idle seconds before the daemon probes a TCP client with TCP keepalive. `0` = disabled. (The name is historical.) |
| `proxy.http2_keepalive_timeout_secs` | `5` | Seconds between unanswered probes. |
| `proxy.tcp_keepalive_retries` | `3` | Unanswered probes that end the connection. Must be 1..=127. |
| `proxy.tls_handshake_timeout_secs` | `10` | Limit for the TLS handshake of a new connection, seconds. Must be > 0. |
| `proxy.startup_timeout_secs` | `30` | `populate_slots` deadline at startup; the daemon exits 1 past it. With `provider_mode = "separate"` also the limit for loading the provider of each client. Raise for slow hardware HSMs. Must be > 0. |
| `proxy.shutdown_grace_secs` | `30` | Single overall shutdown deadline (listener drain, eviction stop, audit completion, native retirement share it). k8s `terminationGracePeriodSeconds` must exceed this plus the 10 s runtime-teardown tail. Must be > 0. |
| `proxy.backend_health_consecutive_failures` | `3` | Consecutive backend-call failures before tonic-health flips to `NOT_SERVING` (drives k8s readiness); the next success flips it back. Must be > 0. |
| `proxy.rate_limit_get_backend_interfaces` | `0` | Max `GetBackendInterfaces` RPCs per peer IP per `rate_limit_window_secs`. `0` = disabled. |
| `proxy.rate_limit_window_secs` | `1` | Per-peer limiter window, seconds. Must be > 0. |
| `proxy.rate_limit_initialize` | `600` | Max `C_Initialize` calls from one IP address per `rate_limit_initialize_window_secs`, over TCP without authentication. mTLS and Unix sockets have no such limit. Raise it if many programs start behind one address. `0` = disabled: then one client can use up `max_contexts` faster. |
| `proxy.rate_limit_initialize_window_secs` | `60` | Window for `rate_limit_initialize`, seconds. Must be > 0. |
| `proxy.sanitize_inputs` | `false` | Opt-in: reject spec-invalid inputs at the daemon before the module (ADR-0010; off by default). |
| `proxy.max_stuck_backend_calls` | unset | Opt-in self-exit: the daemon exits nonzero once stuck backend calls exceed this, so a supervisor restarts it. Unset = never self-exit. Must be > 0 if set. |
| `proxy.login_lock_timeout_secs` | `10` | Per-slot login-lock hold for in-flight `C_Login`/`C_Logout`, seconds. Must be > 0. |
| `proxy.teardown_timeout_secs` | `5` | Limit for each provider call that closes the sessions or the login of a client that is gone, seconds. Raise it if the HSM needs longer for that. Must be > 0. |
| `proxy.slot_event_timeout_secs` | `5` | Limit for the provider to answer `C_WaitForSlotEvent` with `CKF_DONT_BLOCK`, seconds. Past it the client gets `CKR_FUNCTION_FAILED`. Must be > 0. |
| `proxy.token_info_cache_secs` | `5` | How long authorization may use the label and serial number of a token before it reads them again, seconds. If a token is replaced, the grants of the old one can apply for this long. `0` = read them for every check. |
| `proxy.grpc_concurrency_limit_per_connection` | `256` | Transport flood bound: max in-flight gRPC requests per connection (TCP and Unix). Must be > 0. |
| `proxy.grpc_max_concurrent_streams` | `256` | Transport flood bound: HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` per connection. Must be > 0. |
| `proxy.grpc_load_shed` | `true` | Reject (vs buffer) requests past the per-connection cap with `RESOURCE_EXHAUSTED`. |

### [listener.local]

| Knob | Default | Notes |
| --- | --- | --- |
| `listener.local.path` | (required) | Unix socket path. |
| `listener.local.auth` | `peer_cred` | `peer_cred` (authenticated) or `none`. |
| `listener.local.allow_insecure_unix` | `false` | Explicit opt-in required for `auth = "none"` (every local user reaches every token). |

### [listener.remote]

| Knob | Default | Notes |
| --- | --- | --- |
| `listener.remote.bind` | (required) | `IP:port` listen address. Must parse as a `SocketAddr`; hostnames are not resolved. |
| `listener.remote.auth` | `mtls` | `mtls` (authenticated) or `none`. |
| `listener.remote.ca_cert` | (mtls: required) | PEM trust anchor for client certs. Must exist. |
| `listener.remote.server_cert` | (mtls: required) | PEM server cert. Must exist. |
| `listener.remote.server_key` | (mtls: required) | PEM server key. Must exist. |
| `listener.remote.allow_insecure_tcp` | `false` | Explicit opt-in required for `auth = "none"`. |

At least one of `[listener.local]` / `[listener.remote]` must be configured.

### [auth]

| Knob | Default | Notes |
| --- | --- | --- |
| `auth.allow_all_authenticated` | `false` | Blanket grant to every authenticated peer. Refused at startup with any `auth = "none"` listener. |
| `auth.policy` | `[]` | `[[auth.policy]]` entries (rows below). Refused at startup with any `auth = "none"` listener — a policy cannot apply to unauthenticated peers. |
| `auth.anonymous_principal` | unset | Audit-identity label for unauthenticated peers; relaxes the audit+`auth = "none"` refuse-to-start guard. Audit-identity only — never an authz grant; must not also appear as a policy identity. |
| `auth.policy.identity` | (required) | `uid=<n>` (Unix `peer_cred`) or `x509:spki=<hex>` / legacy `x509:issuer=<dn>;subject=<dn>` (mTLS). Must be producible by a configured authenticated listener; duplicates rejected. |
| `auth.policy.tokens` | (required) | `"all"` (or `"*"` alias) for blanket access, or a list of bare selectors (`"label:X"`, `"serial:Y"`) and/or rich grant tables (rows below; the forms mix). |
| `auth.policy.tokens.token` | (required in a rich grant) | Token selector, same syntax as bare strings. |
| `auth.policy.tokens.classes` | all | Object-class allow-list (e.g. `secret_key`, `private_key`, `domain_parameters`). Absent = all classes. Applies to using objects and to creating them, including by unwrap and decapsulate. With a class list, templates for unwrap, derive, encapsulate and decapsulate must name `CKA_CLASS`, and so must the template of every additional key of an SP 800-108 derivation. |
| `auth.policy.tokens.mechanisms` | all | Mechanism allow-list (e.g. `CKM_AES_GCM`). Absent = all mechanisms. |
| `auth.policy.tokens.extract` | `allow` | `allow` or `deny` extraction of sensitive key material. |
| `auth.policy.tokens.objects` | all | `CKA_UNIQUE_ID` allow-list (bare hex strings or rich `{ id, extract }` tables). Absent = all objects. A client can also use objects that it created itself, but only until its login on the token ends: by `C_Logout` or because its last session closes. Requires a v3.0+ backend; refused with any `auth = "none"` listener (silently inert there). |
| `auth.policy.tokens.objects.id` | (required in a rich object entry) | `CKA_UNIQUE_ID` as hex bytes. |
| `auth.policy.tokens.objects.extract` | inherit | Per-object `allow`/`deny` override. Absent = inherit the grant-level extract policy. |

If several grants of an identity match a token, one of them must allow an object
completely: its class and its `CKA_UNIQUE_ID`. A list that a grant does not have
allows everything. `mechanisms` is looked up separately: a mechanism is allowed if
any of these grants lists it or has no list. For `extract`, a `deny` in any of these
grants wins, unless an `objects` entry for that object has its own `extract`.

With `classes` or `objects`, the daemon asks the provider for the class and
`CKA_UNIQUE_ID` of a token object before every operation that starts with it. So a
client cannot use a key that took the place of an allowed one, even if the provider
gives it the same handle number, as openCryptoki does. This costs two more
short provider calls per operation. Objects without a `CKA_UNIQUE_ID` cannot be told apart: if
another program replaces such an object, end the client's login afterwards.

### [mechanisms]

| Knob | Default | Notes |
| --- | --- | --- |
| `mechanisms.config_path` | unset (embedded default) | Mechanism registry TOML served to shims over `GetBackendInterfaces`. Set only to layer vendor extensions; a set path must exist. |

### [resilience]

| Knob | Default | Notes |
| --- | --- | --- |
| `resilience.find_result_warn_threshold` | unset (unbounded) | `C_FindObjects` result size above which a pathological-population event is counted and logged; also bounds each filter scan (loud failure past it instead of draining unboundedly). |
| `resilience.metrics_socket` | unset | Unix-domain metrics endpoint path (mode 0600), serving Prometheus text on `GET /metrics`. Besides the request counters it exports `pkcs11_proxy_backend_timeouts_total`, `pkcs11_proxy_breaker_trips_total`, `pkcs11_proxy_backend_stuck_calls`, `pkcs11_proxy_backend_in_flight` and `pkcs11_proxy_breaker_open`; the full list is in the [health contract](../release/health-contract.md). |
| `resilience.metrics_max_connections` | unset (`32`) | Connections that the metrics endpoint serves at the same time. Further ones are closed. Must be > 0. |
| `resilience.coalesce_attributes` | `false` | Opt-in session-scoped cache of repeated non-secret `C_GetAttributeValue` results. Read-heavy single-writer workloads only — a second writer's mutations are not invalidated. Secret attributes are never cached. Hits/misses surface as `pkcs11_proxy_attr_coalesce_{hits,misses}_total`. |

### [audit]

| Knob | Default | Notes |
| --- | --- | --- |
| `audit.dir` | unset (disabled) | Directory for rotated JSONL audit logs + anchor ([verifying them](#8e-verifying-the-audit-log)). Unset = audit off. Enabled audit with an `auth = "none"` listener requires `auth.anonymous_principal` (else refuse-to-start). |
| `audit.signing_key` | unset (hash-chain only) | Ed25519 private-key file (raw 32-byte seed) for signed checkpoints. Loaded, never generated. |
| `audit.rotate_max_bytes` | `67108864` (64 MiB) | Rotation size trigger. Must be > 0. |
| `audit.rotate_keep_files` | `10` | Retained rotated files. Must be > 0. |
| `audit.checkpoint_interval_secs` | `300` | Time-triggered signed checkpoint, seconds. `0` disables. Only effective with `signing_key`. |
| `audit.checkpoint_interval_records` | `100` | Signed checkpoint after this many records. Only effective with `signing_key`. Must be > 0. |
| `audit.data_plane` | `false` | Emit DataPlane-class records (fail-open admission: dropped near capacity rather than blocking). |
| `audit.channel_capacity` | `4096` | Emitter→writer channel slots. Must be > 0. |
| `audit.fail_closed_reserve` | `256` | Slots reserved for fail-closed classes (Auth, KeyMgmt, System, Deny). Must be strictly < `channel_capacity`. |

### [rate_limit]

| Knob | Default | Notes |
| --- | --- | --- |
| `rate_limit.per_principal_max_in_flight` | unset (no cap) | Max concurrent in-flight ops per principal (mTLS SPKI or Unix peer-cred). Must be > 0 if set (`0` would block everything; omit to disable). |
| `rate_limit.per_principal_max_sessions` | unset (no cap) | Max concurrent open sessions per principal. Must be > 0 if set. |
| `rate_limit.per_slot_failed_login_budget` | unset (no budget) | Consecutive failed `C_Login` attempts per slot before a cooldown. Must be > 0 if set. |
| `rate_limit.per_slot_failed_login_cooldown_secs` | `60` (when a budget is set) | Cooldown after the budget is exhausted. Must be > 0 if set; inert without a budget. |

### [test_hooks]

| Knob | Default | Notes |
| --- | --- | --- |
| `test_hooks.control_socket` | unset (inert) | Hook-gated control endpoint path (mode 0600) for fault-injection tests. Requires a `native-owner-test-hooks` build; default builds fail closed. |

## 8e. Verifying the audit log

`pkcs11-proxy-ng-cli audit verify <dir>` checks the files in `audit.dir`. It
reads them from disk and does not contact the daemon.

**Verify a stopped daemon's directory, or a copy taken after it stopped.** The
daemon updates `audit.anchor.json` only at a checkpoint (every 100 records,
every `audit.checkpoint_interval_secs` when a signing key is set), at a
rotation and at shutdown. A running daemon, or one that was killed, usually
has records newer than the anchor, and the check then fails as shown below
although nothing was tampered with.

Pass the public key to check the checkpoint signatures. It is the public half
of the 32-byte seed in `audit.signing_key`; derive it where the seed already
is, and keep it somewhere the daemon host cannot change:

```bash
{ printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20'; cat audit.key; } |
  openssl pkey -inform DER -pubout -outform DER | tail -c 32 |
  od -An -tx1 -v | tr -d ' \n'
```

A log that passes:

```text
$ pkcs11-proxy-ng-cli audit verify audit --public-key-hex "$PUB"
Audit directory: audit
  files       : 1
  records     : 12
  seq range   : 0..=11
  chain_ok    : true
  anchor      : matches
  gaps        : 0
  checkpoints : 2 verified, 0 failed
  dropped     : 0
OK
```

The same log after one record was edited (a failed `C_Login`, `ck_rv` 160,
rewritten to 0). The report goes to stdout, the last line to stderr:

```text
Audit directory: audit
  files       : 1
  records     : 12
  seq range   : 0..=11
  chain_ok    : false
  anchor      : MISMATCH
  gaps        : 0
  checkpoints : 1 verified, 1 failed
  dropped     : 0
Error: "audit verify: hash chain is broken"
```

A removed record also shows in `gaps`, with the missing numbers listed:

```text
  records     : 3
  seq range   : 0..=3
  chain_ok    : false
  anchor      : MISMATCH
  gaps        : 1
  gap seqs    : [2]
  checkpoints : 1 verified, 1 failed
  dropped     : 0
```

A wrong public key leaves `anchor : matches` and fails every checkpoint. A line
that is not a record stops the check before any report:

```text
Error: "audit verify failed: malformed audit record: audit/audit.jsonl:5: expected ident at line 1 column 2"
```

| Exit code | Meaning |
| --- | --- |
| `0` | All checks passed (`OK`). |
| `1` | A check failed, or the directory or a file could not be read or parsed. |
| `2` | Wrong command line. |

What `OK` does not prove:

- An existing but empty directory passes, with `records : 0`. Check the record
  count and that you named the right directory.
- Without `--public-key-hex` no signature is checked. The hash chain and anchor
  are unkeyed, so anyone who can write the directory can recompute them.
- Records at the end of the log can be removed without detection, even with a
  key, by also rewriting the anchor: checkpoints past the new end are ignored.
  Records removed from the start look like normal rotation pruning. Ship the
  log or its checkpoints to another host, and compare `seq range` with what you
  saw there.
- `dropped` above 0 does not fail the check: data-plane records are fail-open,
  and a sentinel record counts the lost ones.

## 9. Known limitations

These limits may affect a deployment:

| Limitation | Workaround | Owner |
| --- | --- | --- |
| FOLLOWUP-fork-safety: a forked child starts uninitialized: it must call `C_Initialize` itself, and the parent's sessions are not valid in it | Call `C_Initialize` in the child, or use fork-then-exec | Application code (not daemon-side) |
| Backend crash blast radius: a vendor-`.so` SIGSEGV downs the whole daemon process (backend is in-process; A2/in-process-worker deferred) | Run **multiple instances + sticky routing** (§4a); consumers reconnect + re-open (§6) | Deployment + application code |
| Multiplexed daemon vs pristine token: N logical clients share one backend instance per slot — no per-context pristine state (see below) | Rotate/restart the daemon for pristine-state cases; partition daemons per tenant (§4a) | Test harness / deployment |
| Message-Init struct strictness: classic param structs on message Init fail closed (`CKR_MECHANISM_PARAM_INVALID`); lenient backends accept them direct (see below) | Pack the `CK_*_MESSAGE_PARAMS` struct for the mechanism on message Init | Application code |
| Login-timing observer: an authorized session owner can tell proxy-cooldown `CKR_PIN_LOCKED` (fast, no backend contact) from a forwarded attempt, and observes its own login state (see below) | Accepted residual — no constant-latency guarantee by design | — |
| Suspended session handles count toward the per-principal session quota; unset quotas bound nothing (see below) | Set `per_principal_max_sessions` where tenants are untrusted | Deployment |
| Daemon memory lock is best-effort (`mlockall`, loud on denial); shim has no process-wide lock; swap residual stands (see below) | Grant `CAP_IPC_LOCK` / `LimitMEMLOCK`, confirm the startup log line | Deployment |
| Registry-sourced dependencies need network unless the cargo cache is pre-populated; no vendored sources ship (see below) | Pre-populate the cargo cache for air-gapped builds | Build |
| `tests/consumers/Dockerfile.daemon.kryoptic` is unpinned/unhashed fixture-only (see below) | Never use fixture images outside provider-matrix testing | Test harness |

### Multiplexed daemon vs pristine token (in-memory backends)

One daemon = one loaded backend module = **one token state per slot shared
by every logical client** (ADR-0002 §6, ADR-0007). The proxy multiplexes
handles, sessions, and login scoping, but it does **not** give each context a
pristine token. In-memory backends (kryoptic, jcardsim, non-persistent
SoftHSM) make this visible: token objects, backend login state, and
find-enumeration all accumulate across tenants sharing the daemon.

What the daemon does and does not reset between tenants:

* **Per-context cleanup (always):** a departing context's backend sessions
  are closed (only when unreferenced by live contexts), its virtual handles
  invalidated, its session objects destroyed with their sessions.
* **Shared state (by design, persists):** the backend login while any live
  context holds it (released on last-context-out, D6(2)/D9); token objects
  any tenant created; anything the backend itself remembers (jcardsim
  key files, kryoptic in-memory tables).
* **Consequences for assertions:** a case that logs in while a prior case's
  context still lives gets `CKR_USER_ALREADY_LOGGED_IN` (§6) — correct
  multiplexed behavior, not a bug. A case asserting an empty token, a
  logged-out token, or a private-object population it did not create is
  asserting **pristine** state and is invalid against a shared daemon.
* **Find-enumeration login filtering (F-04, fixed):**
  `C_FindObjects` results are filtered by the querying context's login
  state: a logged-out context observes only known-public objects' bare
  (virtual) handles/counts, even while another tenant holds the backend
  logged in (unknown privacy hides fail-closed). Attribute reads, every
  use path, and private-object create/copy/generate still refuse with
  `CKR_USER_NOT_LOGGED_IN` as before.

**Rule for harnesses:** cases needing pristine state must rotate to a fresh
daemon (restart, or a per-case backend namespace/volume) — the D9-harness
rotation option. Cases tolerant of multiplexing may share, but must treat
`ALREADY` as "slot held" and must scope their assertions to objects they
created. For strict tenant isolation in production, partition daemons per
tenant exactly as for crash containment (§4a).
| a forked child starts uninitialized: it must call `C_Initialize` itself, and the parent's sessions are not valid in it | Call `C_Initialize` in the child, or use fork-then-exec | Application code (not daemon-side) |
| A vendor module crash ends the daemon process | Use `provider_mode = "separate"` (§4d), or separate instances and keep each client on one replica (§4a); reopen sessions after restart (§6) | Deployment + application code |
| Message-Init struct strictness: classic param structs on message Init fail closed (`CKR_MECHANISM_PARAM_INVALID`); lenient backends accept them direct | Pack the `CK_*_MESSAGE_PARAMS` struct for the mechanism on message Init | Application code |
| Login attempts in proxy cooldown return `CKR_PIN_LOCKED` sooner than forwarded attempts | No constant-latency guarantee | Application |
| Suspended session handles count toward the per-principal session quota; unset quotas bound nothing | Configure the quota for the trusted testing client; quotas do not qualify untrusted multi-tenancy | Deployment |
| Daemon memory lock is best-effort (`mlockall`, loud on denial); shim has no process-wide lock; swap residual stands | Grant `CAP_IPC_LOCK` / `LimitMEMLOCK`, confirm the startup log line | Deployment |

### Single-client lifetime and backend-authoritative login

Restart the daemon/provider before handing it to an independent client.
Persistent token objects may remain after a restart; tests needing an empty
token must provision one separately.

An admitted `C_Login` reaches the provider, which decides whether to check
the PIN and which return value to send. `CKR_USER_ALREADY_LOGGED_IN` does
not establish a new logical login. Object filtering and context cleanup do
not qualify this daemon for mutually untrusted clients; see the
[privacy contract](../release/privacy.md).

### Message-Init struct strictness (classic structs fail closed)

`C_MessageEncryptInit` and `C_MessageDecryptInit` require the message
parameter struct for the mechanism (`CK_GCM_MESSAGE_PARAMS`,
`CK_CCM_MESSAGE_PARAMS`, or `CK_SALSA20_CHACHA20_POLY1305_MSG_PARAMS`).
Classic structs such as `CK_GCM_PARAMS` and `CK_CCM_PARAMS` return
`CKR_MECHANISM_PARAM_INVALID` before reaching the provider. Some providers
accept those classic structs directly, so check the caller's packed struct
when this error appears only through the proxy.

### Login-timing observer

After session checks pass, a login attempt in the shared per-slot cooldown
returns `CKR_PIN_LOCKED` without contacting the provider. An authorized
session owner can distinguish that quick refusal from a forwarded attempt.
There is no constant-latency guarantee.

### Suspended handles and session quotas

A session close in progress suspends its handle until the provider reports
completion. Suspended handles count toward an enabled per-principal session
quota. Quotas are unset by default; set `per_principal_max_sessions` to
bound session use for the trusted client. Quotas do not add support for
mutually untrusted clients.

### Memory lock and swap

At startup the daemon attempts `mlockall(MCL_CURRENT | MCL_FUTURE)` so
PIN/key pages cannot swap. On Linux 4.4 and later it adds `MCL_ONFAULT`: pages
are locked when they are first used. Denial (typically missing `CAP_IPC_LOCK`
or a restrictive `RLIMIT_MEMLOCK`) and non-Unix platforms log a loud
warning with remediation and the daemon still starts. A limit that is
merely too low (rather than outright denied) is worse: `mlockall`
succeeds, then the first worker-thread stack mmap fails with `EAGAIN`
and the runtime panics at startup — so grant headroom, not just the
call. The packaged services already do (`rc_ulimit` / `LimitMEMLOCK`).
The shim has no
process-wide lock. Without the lock, daemon pages can reach swap
under memory pressure and outlive the process — wiping clears live
copies on drop but cannot reach already-swapped pages (see
[privacy](../release/privacy.md)). Operators who need the guarantee
grant the capability (systemd `LimitMEMLOCK=infinity` +
`CapabilityBoundingSet=CAP_IPC_LOCK`, or `setcap cap_ipc_lock+ep`)
and confirm the startup log shows the pages-locked line.

### Login-timing observer (accepted residual)

After context/session checks pass, a login attempt that hits the
shared per-slot failed-login budget answers `CKR_PIN_LOCKED` fast,
without contacting the backend — measurably faster than a forwarded
attempt. An authorized session owner can therefore observe (a) whether
the slot is in proxy cooldown (shared budget state) and (b) its own
resulting login state. There is deliberately no constant-latency
guarantee: no jitter, no generic return code, no extra HSM calls to
mask the difference. The observer must already hold an authorized
session, which bounds the exposure; accept it as designed.

### Suspended handles and session quotas (accepted residual)

A session close in flight parks its handle "suspended" (safety
quarantine): stale completions are no-ops, and the handle either
reactivates on transient failure or is removed on terminal
completion. Suspended handles keep their slot registration, so the
opt-in per-principal session quota counts them — fail-closed against
quota evasion via rapid open/close churn. With quotas unset (the
default), in-flight closes are unbounded in principle: completions
always resolve them, but no bound was proven under adversarial
scheduling. A new cap needs resource-policy design and is deferred;
set `per_principal_max_sessions` where tenants are untrusted.

### Memory lock and swap residual (accepted residual)

At startup the daemon attempts `mlockall(MCL_CURRENT | MCL_FUTURE)` so
PIN/key pages cannot swap. On Linux 4.4 and later it adds `MCL_ONFAULT`: pages
are locked when they are first used. Denial (typically missing `CAP_IPC_LOCK`
or a restrictive `RLIMIT_MEMLOCK`) and non-Unix platforms log a loud
warning with remediation and the daemon still starts. The shim has no
process-wide lock. Without the lock, daemon pages can reach swap
under memory pressure and outlive the process — wiping clears live
copies on drop but cannot reach already-swapped pages (see
[privacy](../release/privacy.md)). Operators who need the guarantee
grant the capability (systemd `LimitMEMLOCK=infinity` +
`CapabilityBoundingSet=CAP_IPC_LOCK`, or `setcap cap_ipc_lock+ep`)
and confirm the startup log shows the pages-locked line.

### Registry-sourced dependencies (accepted residual)

`pkcs11-module` (backend, shim) is consumed from crates.io (version 0.2),
and no vendored sources ship with the release. Builds fetch it over the
network unless the cargo cache is already populated. For air-gapped builds,
pre-populate the cache (a normal online build once) — offline distribution
beyond that is deferred, not part of v0.2.

### Unpinned provider-matrix fixtures (accepted residual)

`tests/consumers/Dockerfile.daemon.kryoptic` builds from unpinned
`alpine:3.25` bases, an unhashed kryoptic checkout, an unhashed
OpenSSL source pull, and an unlocked rustup stable toolchain: the
image is not reproducible and makes no release claim. It is a
provider-matrix test fixture only. Fixture pinning is separate,
optional work — it is not part of the release dependency closure,
which stays fully locked (`Cargo.lock`, digest-pinned release
images).

## 10. Escalation

If the daemon is repeatedly crashing or returning errors and this
runbook does not resolve the issue:

1. Run `scripts/collect-debug-bundle.sh`, extract the resulting archive, and
   review every file before attaching it.
2. If the allowlisted bundle is insufficient, collect only the relevant daemon
   or consumer log interval. Review it for PINs, key material, credentials,
   object values, and identifying metadata before sharing it. The bundle
   collector does not sanitize or include logs.
3. Describe the non-secret configuration fields and the change that preceded
   the symptoms (image bump, config edit, scale change, backend HSM rotation,
   and so on). Do not attach a rendered ConfigMap or full environment dump by
   default; these commonly contain credentials.
