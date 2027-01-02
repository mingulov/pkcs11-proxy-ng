#!/usr/bin/env python3
"""Direct-vs-proxied transparency gate (cross-platform CI core).

Runs the SAME pkcs11-check suite (from PyPI) twice -- once against the
SoftHSM module directly, once through the proxy shim + release daemon --
then compares the results test by test. The
shim must be indistinguishable from the backend (AGENTS.md rule 2); this
gate checks that claim within the scope below.

Rule: a test that fails through the proxy but not directly is a proxy bug
until somebody shows otherwise, and fails the gate. A test that also fails
directly is a matter of the provider or the framework: the gate prints it and
goes on. So no list of known provider failures is needed, and such a test is
still run and compared.

The gate fails when

- a run ends with an exit code other than 0 or 1, or its result is incomplete.
  Only the direct run may be incomplete, and only when a call of the provider
  hung in it: SoftHSM2 on Windows never returns from making an RSA key with the
  public exponent 1, and the rest of that file is then missing in the direct run;
- a test is red (failed, error, crashed, timeout) proxied and not direct;
- more than ``MAX_LOST_PASSES`` tests pass directly and do not pass proxied
  (one crash of the provider ends a shared daemon, and the rest of that file is
  then skipped; this bound keeps such a loss small). Haskoki does not crash, so
  there each lost pass must be in ``HASKOKI_LOST_PASSES``, with its reason;
- the daemon ended more often than the direct run saw the provider crash;
- a known-answer test (wycheproof, ACVP, cctv) has another outcome. These are
  deterministic, so here every change counts.

``pkcs11-check differential`` is not used: it refuses a report in which a test
process crashed, and the provider crashes in some tests.

Known residual: another test that changes between pass, skip and xfail without being
red is not compared, except for the lost passes.

The provider runs inside the daemon, so a crash of the provider ends the
daemon. The direct run loses one test process then; this script starts the
daemon again, so that the proxied run loses about the same.

Flow mirrors scripts/test-softhsm2-smoke.sh, generalized to Linux/macOS/
Windows with stdlib only (no shell/PowerShell twin to keep in sync):

  1. provision SoftHSM2 (system install on unix; pinned disig portable
     zip, hash-verified, on Windows);
  2. for each run prepare a token directory of its own with the same
     parameters (Review-A M-2: the tests leave token objects behind, so no
     run may see the token of another one);
  3. at the same time, run pkcs11-check against SoftHSM directly and through
     the shim + daemon (loopback only, auth="none", CI-only -- same
     insecure-TCP shape the smoke script asserts, never a default); on Linux
     the proxied run is done once per provider mode (single, separate);
  4. compare each proxied run with the direct one.

``--haskoki DIR`` uses the module of an unpacked haskoki release instead of
SoftHSM2. pkcs11-check skips the tests of a mechanism that the provider does
not have, and SoftHSM2 lacks many, so only both providers together show that
the proxy carries them. With it, a small application (tests/regressions/app.c)
runs as well, for reported faults that no test of pkcs11-check notices. Its
output must be the same directly and through the proxy.

Extra pkcs11-check args (subset tuning) pass through EXTRA_P11CHECK_ARGS
(shell-quoted; parsed with shlex.split).

Usage (after ``cargo build --release``)::

    python3 scripts/ci-direct-vs-proxy.py [--release-dir target/release]
"""

import argparse
import concurrent.futures
import difflib
import functools
import hashlib
import glob
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile

USER_PIN = "1234"
SO_PIN = "abcd"
TOKEN_LABEL = "ci-compare"

# Same pin the pkcs11-check win lanes use (win-ctr/setup.ps1).
SOFTHSM_WIN_URL = (
    "https://github.com/disig/SoftHSM2-for-Windows/releases/download/"
    "v2.5.0/SoftHSM2-2.5.0-portable.zip"
)
SOFTHSM_WIN_SHA256 = "85273BCC1A6B90E877F7BB4F7E90221D57103D8F5241D154A79DD730A135B910"

SOFTHSM_UNIX_LIB_CANDIDATES = [
    "/usr/lib/softhsm/libsofthsm2.so",
    "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/lib/aarch64-linux-gnu/softhsm/libsofthsm2.so",
    "/usr/local/lib/softhsm/libsofthsm2.so",
    "/opt/homebrew/lib/softhsm/libsofthsm2.dylib",
    "/usr/local/lib/softhsm/libsofthsm2.dylib",
    # T2run: brew softhsm 2.7.0 installs the module flat in lib/ as .so
    # (upstream .so naming on all platforms; proven by run-3 macOS
    # diagnostic -- lib/softhsm/ carries no loadable module there).
    "/opt/homebrew/lib/libsofthsm2.so",
    "/usr/local/lib/libsofthsm2.so",
]

DAEMON_LOG_TCP_WARN = "listening on tcp without authentication"
DAEMON_LOG_REGISTRY = "mechanism registry ready"

RED_OUTCOMES = frozenset({"failed", "error", "crashed", "timeout"})
MAX_LOST_PASSES = 150
# (beginning of the test name, runs, reason). Only documented limits of the proxy, and
# tests that skip themselves when calls are slow.
BOTH_MODES = ("proxied-single", "proxied-separate")
HASKOKI_LOST_PASSES = (
    (
        "ckr/test_ckr_v32_raw.py::TestAsyncErrors::test_async_get_id_",
        BOTH_MODES,
        "C_AsyncGetID returns CKR_STATE_UNSAVEABLE",
    ),
    (
        "test_async_sessions.py::TestCancel::"
        "test_a_canceled_operation_gives_no_result[with_identifier]",
        BOTH_MODES,
        "C_AsyncGetID returns CKR_STATE_UNSAVEABLE",
    ),
    (
        "test_async_sessions.py::TestHandover::test_the_operation_outlives_c_finalize",
        BOTH_MODES,
        "C_AsyncGetID returns CKR_STATE_UNSAVEABLE",
    ),
    (
        "security/test_recover_length_boundary.py::TestRecoverInputLengthBoundary::",
        BOTH_MODES,
        "a length that no buffer can have is refused with CKR_ARGUMENTS_BAD",
    ),
    (
        "test_mutex_callback_safety.py::TestMutexCallback",
        BOTH_MODES,
        "the mutex functions of the application are not called",
    ),
    (
        "test_profiles.py::TestPublicCertificates::",
        ("proxied-single",),
        "the clients share one login, so a logout does not end it",
    ),
    (
        "security/test_multipart_total_length.py::TestMultipartTotalLength::",
        BOTH_MODES,
        "skips itself when many calls take too long",
    ),
)
# The direct run reports a crash of a helper process only in the text.
CRASH_TEXT = "module crashed with"
KNOWN_ANSWER_PATHS = ("wycheproof/", "acvp/", "test_cctv_")

# Fail-loud network bound for the Windows SoftHSM fetch (Review-A m-6:
# urlretrieve has no timeout parameter at all, hence urlopen below).
DOWNLOAD_TIMEOUT_S = 60


def log(msg):
    print(f"[ci-compare] {msg}", flush=True)


def run(cmd, env=None, cwd=None, stdout=None):
    merged = dict(os.environ)
    if env:
        merged.update(env)
    log("+ " + shlex.join(str(c) for c in cmd))
    return subprocess.run(
        cmd, env=merged, cwd=cwd, stdout=stdout, stderr=subprocess.STDOUT if stdout else None
    )


def p11check_cwd():
    # T2run: on Windows, pytest emits EMPTY node-id paths when the CWD and
    # the collected tree sit on different drives (workflow checkout on D:,
    # installed package on C:) — and the comparison needs the file names.
    # Run from the installed package dir (same drive as the collected tree,
    # located via this same interpreter) so node-ids carry testcases/...
    # paths. Selection is unaffected (pytest -k matches names, not node-id
    # paths).
    if os.name != "nt":
        return None
    out = subprocess.run(
        [
            sys.executable,
            "-c",
            "import os, pkcs11_check; "
            "print(os.path.dirname(os.path.abspath(pkcs11_check.__file__)))",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port, proc, timeout_s=30):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False


def extra_p11check_args():
    raw = os.environ.get("EXTRA_P11CHECK_ARGS", "").strip()
    return shlex.split(raw) if raw else []


def download_file(url, dest, timeout_s=DOWNLOAD_TIMEOUT_S):
    """Fetch ``url`` to ``dest`` with a fail-loud timeout (Review-A m-6)."""
    log(f"downloading {url} (timeout {timeout_s}s)")
    with urllib.request.urlopen(url, timeout=timeout_s) as resp, open(
        dest, "wb"
    ) as out:
        shutil.copyfileobj(resp, out)


def safe_extractall(zip_path, dest):
    """Unpack ``zip_path`` into ``dest``, refusing ZipSlip escapes (m-6).

    The pinned-hash check upstream mitigates a hostile zip, but the guard
    costs nothing and fails loud on absolute members or ``..`` escapes.
    """
    base = os.path.realpath(dest)
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            target = os.path.realpath(os.path.join(dest, member.filename))
            if target != base and not target.startswith(base + os.sep):
                raise SystemExit(f"zip member escapes destination: {member.filename!r}")
        zf.extractall(dest)


def init_token_argv(softhsm_util):
    """softhsm2-util argv that provisions the scratch token (Review-A M-2).

    Single source of the init params (label/PINs): both phases call this
    same helper, so identical provisioning holds by construction.
    """
    return [
        softhsm_util,
        "--init-token",
        "--free",
        "--label",
        TOKEN_LABEL,
        "--so-pin",
        SO_PIN,
        "--pin",
        USER_PIN,
    ]


def init_scratch_token(softhsm_util, env=None):
    r = run(init_token_argv(softhsm_util), env=env)
    if r.returncode != 0:
        raise SystemExit("softhsm2-util --init-token failed")


def prepare_token(run_dir, softhsm_util):
    """A fresh token in ``run_dir`` (M-2); returns the environment that selects it.

    Every run has its own: objects that one run leaves on the token cannot
    change the result of another one.
    """
    token_dir = os.path.join(run_dir, "tokens")
    shutil.rmtree(token_dir, ignore_errors=True)
    os.makedirs(token_dir)
    conf = os.path.join(run_dir, "softhsm2.conf")
    with open(conf, "w", encoding="utf-8") as f:
        f.write(
            f"directories.tokendir = {token_dir}\n"
            "objectstore.backend = file\n"
            "log.level = INFO\n"
            "slots.removable = false\n"
            "slots.mechanisms = ALL\n"
            "library.reset_on_fork = false\n"
        )
    env = {"SOFTHSM2_CONF": conf}
    init_scratch_token(softhsm_util, env)
    return env


def haskoki_token_argv(haskoki_dir, token_dir):
    """haskoki-ctl argv for a fresh token with the same label and PINs."""
    return [
        os.path.join(haskoki_dir, "bin", "haskoki-ctl"),
        "token",
        "new",
        "--dir",
        token_dir,
        "--label",
        TOKEN_LABEL,
        "--so-pin",
        SO_PIN,
        "--user-pin",
        USER_PIN,
    ]


def prepare_haskoki_token(run_dir, haskoki_dir):
    """As `prepare_token`, for the module of a haskoki release."""
    token_dir = os.path.join(run_dir, "token")
    shutil.rmtree(token_dir, ignore_errors=True)
    if run(haskoki_token_argv(haskoki_dir, token_dir)).returncode != 0:
        raise SystemExit("haskoki-ctl token new failed")
    return {"HASKOKI_CONFIG": os.path.join(token_dir, "haskoki.toml")}


def proxy_config_text(module_toml, port, provider_mode="single"):
    """Daemon config (``proxy.toml``) text for the direct-vs-proxy harness.

    ``module_toml`` is the already TOML-escaped backend module path.
    """
    # max_contexts: the production default stays 1 (D3 single-logical-client
    # guardrail; crates/server/src/config.rs default_max_contexts). This
    # harness is a multi-process driver -- pkcs11-check runs one parent
    # process per test file and spawns transient probe children that each
    # C_Initialize concurrently while the parent holds its context, and
    # exited children are reaped via transport-dead detection -- so it
    # declares its own topology here instead of inheriting the single-client
    # default. 32 is bounded headroom for parent + concurrent probes.
    # The key name must be exact: ProxyConfig is deny_unknown_fields, so a
    # typo would be rejected at daemon startup rather than ignored.
    # lease_seconds: some tests kill their process while it is logged in. With
    # one shared provider that login stays until the lease ends, and the next
    # programs cannot log in (documented for this mode). One minute keeps that
    # short.
    return (
        "[backend]\n"
        f'module = "{module_toml}"\n'
        "\n[proxy]\n"
        "request_timeout_secs = 30\n"
        "startup_timeout_secs = 30\n"
        "shutdown_grace_secs = 30\n"
        "backend_health_consecutive_failures = 3\n"
        "max_contexts = 32\n"
        "lease_seconds = 60\n"
        f'provider_mode = "{provider_mode}"\n'
        "\n[listener.remote]\n"
        f'bind = "127.0.0.1:{port}"\n'
        'auth = "none"\n'
        "allow_insecure_tcp = true\n"
        "\n[auth]\n"
    )


class Daemon:
    """The daemon, started again on the same port when a provider crash ends it."""

    def __init__(self, daemon, config, port, log_path, env=None):
        self.argv = [daemon, config]
        self.port = port
        self.log_path = log_path
        self.env = dict(os.environ, **(env or {}))
        self.env.setdefault("RUST_LOG", "pkcs11_proxy_ng=info")
        self.exits = []
        self._stopping = threading.Event()
        self._proc = None
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _spawn(self):
        with open(self.log_path, "ab") as logfh:
            self._proc = subprocess.Popen(
                self.argv, stdout=logfh, stderr=subprocess.STDOUT, env=self.env
            )

    def _serve(self):
        while True:
            code = self._proc.wait()
            if self._stopping.is_set():
                return
            log(f"daemon ended with {code}; starting it again")
            self.exits.append(code)
            self._spawn()

    def start(self):
        self._spawn()
        if not wait_for_port(self.port, self._proc):
            self._proc.kill()
            raise SystemExit(f"daemon did not bind within 30s; see {self.log_path}")
        self._thread.start()

    def stop(self):
        self._stopping.set()
        # A restart can be under way: ask until the thread has seen the end.
        for _ in range(30):
            self._proc.terminate()
            self._thread.join(timeout=1)
            if not self._thread.is_alive():
                return
        self._proc.kill()


def test_name(nodeid):
    """Node id without the place where the framework is installed."""
    path, separator, rest = nodeid.partition("::")
    path = path.replace("\\", "/")
    return path.rpartition("testcases/")[2] + separator + rest


def load_red(results):
    """Red tests of a results.json as {name: outcome}; a red file without one counts."""
    red = {}
    for unit in results["units"]:
        tests = [t for t in unit.get("tests") or [] if t.get("outcome") in RED_OUTCOMES]
        for test in tests:
            name = test_name(test["nodeid"])
            if test.get("lifecycle"):
                # Not a test: C_Finalize at the end of a file, without its name.
                name = f"{test_name(unit['target'])}::{name}"
            red[name] = test["outcome"]
        if not tests and unit.get("status") not in ("passed", "skipped", "empty"):
            red[test_name(unit["target"])] = unit.get("status")
    return red


def load_outcomes(report_jsonl):
    """{name: outcome of its call}, or of its setup when that skipped it."""
    outcomes = {}
    with open(report_jsonl, encoding="utf-8") as src:
        for line in src:
            record = json.loads(line) if line.strip() else {}
            if record.get("$report_type") != "TestReport":
                continue
            outcome = record.get("outcome")
            if record.get("when") != "call" and outcome != "skipped":
                continue
            if "wasxfail" in record:
                outcome = "xpassed" if outcome == "passed" else "xfailed"
            outcomes[test_name(record["nodeid"])] = outcome
    return outcomes


def is_known_answer(name):
    return name.startswith(KNOWN_ANSWER_PATHS)


def excused_teardowns(results):
    """C_Finalize records of the files in which the provider crashes directly.

    The daemon started again does not know the program that was running, so its
    C_Finalize returns CKR_CRYPTOKI_NOT_INITIALIZED.
    """
    return {
        f"{test_name(unit['target'])}::C_Finalize::teardown"
        for unit in results["units"]
        if any(
            t.get("outcome") == "crashed" or CRASH_TEXT in str(t.get("longrepr"))
            for t in unit.get("tests") or []
        )
    }


def count_crashes(results):
    """Crashes of the provider: lost test processes, and helper processes."""
    crashes = 0
    for unit in results["units"]:
        for test in unit.get("tests") or []:
            if test.get("outcome") == "crashed":
                # It ran again alone, to confirm.
                crashes += 2
            elif test.get("outcome") == "failed" and CRASH_TEXT in str(test.get("longrepr")):
                crashes += 1
    return crashes


def unexpected_lost_passes(name, lost_passes, known):
    """Lost passes that no entry of ``known`` explains for this run."""
    return [
        test
        for test in sorted(lost_passes)
        if not any(test.startswith(start) and name in runs for start, runs, _ in known)
    ]


def judge(
    name, direct, proxied, direct_outcomes, proxied_outcomes, daemon_exits, known_lost=None
):
    """Reasons why this proxied run fails the gate; empty when it passes.

    With ``known_lost`` (see HASKOKI_LOST_PASSES) no other pass may be lost.
    """
    reasons = []
    for label, results in (("direct", direct), (name, proxied)):
        if results["summary"].get("incomplete"):
            if label == "direct" and results["summary"].get("timeout"):
                log(f"{name}: the provider hung in the direct run, which is incomplete")
            else:
                reasons.append(f"the result of the {label} run is incomplete")
        if not results["summary"].get("passed"):
            reasons.append(f"nothing passed in the {label} run")
    direct_red, proxied_red = load_red(direct), load_red(proxied)
    only_direct = sorted(set(direct_red) - set(proxied_red))
    only_proxied = sorted(set(proxied_red) - set(direct_red) - excused_teardowns(direct))
    log(
        f"{name}: {len(direct_red)} red direct, {len(proxied_red)} red proxied, "
        f"{len(set(direct_red) & set(proxied_red))} in both"
    )
    for test in only_direct:
        log(f"  red direct only ({direct_red[test]}): {test}")
    for test in only_proxied:
        reasons.append(f"red proxied only ({proxied_red[test]}): {test}")
    for test in sorted(set(direct_outcomes) | set(proxied_outcomes)):
        before, after = direct_outcomes.get(test), proxied_outcomes.get(test)
        if is_known_answer(test) and before != after and test not in proxied_red:
            reasons.append(f"known answer differs ({before} direct, {after} proxied): {test}")
    lost_passes = {
        test
        for test, outcome in direct_outcomes.items()
        if outcome == "passed" and proxied_outcomes.get(test) != "passed"
    }
    if known_lost is not None:
        for test in unexpected_lost_passes(name, lost_passes, known_lost):
            after = proxied_outcomes.get(test, "missing")
            reasons.append(f"passes directly, {after} proxied: {test}")
    elif len(lost_passes) > MAX_LOST_PASSES:
        reasons.append(f"{len(lost_passes)} tests pass directly and not proxied")
    for test in sorted(lost_passes)[:MAX_LOST_PASSES]:
        log(f"  passes directly, not proxied: {test}")
    crashes = count_crashes(direct)
    if len(daemon_exits) > crashes:
        reasons.append(
            f"the daemon ended {len(daemon_exits)} times {daemon_exits}, "
            f"the provider crashed {crashes} times in the direct run"
        )
    return reasons


def provider_modes():
    """`separate` needs Unix and is meant for Linux (doc/release/v0.4.0-scope.md)."""
    return ("single", "separate") if sys.platform.startswith("linux") else ("single",)


def load_results(path):
    with open(path, encoding="utf-8") as src:
        return json.load(src)


def provision_softhsm_windows(workdir):
    """Fetch the pinned disig portable zip (hash-verified) and unpack it."""
    dl_dir = os.path.join(workdir, "dl")
    os.makedirs(dl_dir, exist_ok=True)
    zippath = os.path.join(dl_dir, "softhsm2.zip")
    download_file(SOFTHSM_WIN_URL, zippath)
    digest = sha256_file(zippath)
    if digest != SOFTHSM_WIN_SHA256:
        raise SystemExit(f"SoftHSM zip hash mismatch: {digest}")
    log("hash verified, extracting")
    safe_extractall(zippath, os.path.join(workdir, "softhsm-win"))
    root = os.path.join(workdir, "softhsm-win", "SoftHSM2")
    lib = os.path.join(root, "lib", "softhsm2-x64.dll")
    util = os.path.join(root, "bin", "softhsm2-util.exe")
    if not os.path.isfile(lib):
        raise SystemExit(f"expected {lib} after extraction")
    if not os.path.isfile(util):
        raise SystemExit(f"expected {util} after extraction")
    # T2run: the portable README requires the lib/ dir on PATH --
    # softhsm2-util.exe LoadLibrary()s "softhsm2.dll" by bare name
    # (run-5 win64: 0x7E without it, despite a correct desktop CRT).
    os.environ["PATH"] = os.path.join(root, "lib") + os.pathsep + os.environ.get("PATH", "")
    return lib, util


def _resolve_brew_softhsm():
    """Locate the brew SoftHSM module without hard-coding its layout.

    T2run: brew's softhsm layout varies by version (2.7.0 keeps the
    module under lib/softhsm/ reached via the lib/softhsm symlink;
    older layouts used lib/softhsm/*.dylib), so glob the live
    prefixes and the versioned Cellar instead of trusting one path.
    Static archives (.a) are never loadable modules and are skipped
    (run-5 macOS picked libsofthsm2.a first). Returns the first
    loadable-looking module or None.
    """
    prefixes = ["/opt/homebrew", "/usr/local"]
    brew = shutil.which("brew")
    if brew is not None:
        try:
            out = subprocess.run(
                [brew, "--prefix", "softhsm"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if out.returncode == 0 and out.stdout.strip():
                prefixes.insert(0, out.stdout.strip())
        except (OSError, subprocess.SubprocessError):
            pass
    patterns = []
    for prefix in prefixes:
        patterns.append(os.path.join(prefix, "lib", "libsofthsm2.*"))
        patterns.append(os.path.join(prefix, "lib", "softhsm", "libsofthsm2.*"))
    for cellar in ("/opt/homebrew/Cellar/softhsm", "/usr/local/Cellar/softhsm"):
        patterns.append(os.path.join(cellar, "*", "lib", "libsofthsm2.*"))
        patterns.append(os.path.join(cellar, "*", "lib", "softhsm", "libsofthsm2.*"))
    for pattern in patterns:
        for hit in sorted(glob.glob(pattern)):
            if hit.lower().endswith(".a"):
                continue  # static archive: never dlopenable
            if os.path.isfile(hit):  # follows links; drops dangling ones
                return hit
    return None


def provision_softhsm_unix():
    lib = next((c for c in SOFTHSM_UNIX_LIB_CANDIDATES if os.path.isfile(c)), None)
    if lib is None and sys.platform == "darwin":
        lib = _resolve_brew_softhsm()
    if lib is None:
        raise SystemExit("SoftHSM2 module not found; install softhsm2 first")
    util = shutil.which("softhsm2-util")
    if util is None:
        raise SystemExit("softhsm2-util not on PATH; install softhsm2 first")
    return lib, util


class Suite:
    """One run of pkcs11-check per call, each in its own directory."""

    def __init__(self, workdir, module, new_token, shim, daemon, slot, cwd):
        self.workdir = workdir
        self.module = module
        # Makes a token in the directory of a run and returns its environment.
        self.new_token = new_token
        self.shim = shim
        self.daemon = daemon
        self.slot = slot
        self.cwd = cwd

    def _check(self, run_dir, module, env):
        """Run the suite; its output goes to run.log, so that runs do not mix."""
        run_log = os.path.join(run_dir, "run.log")
        started = time.time()
        with open(run_log, "wb") as out:
            result = run(
                [
                    "pkcs11-check",
                    "test",
                    "--module",
                    module,
                    "--output-file",
                    os.path.join(run_dir, "results.json"),
                    # The defaults are files in the current directory, which all runs share.
                    "--state-file",
                    os.path.join(run_dir, "state.json"),
                    "--policy-file",
                    os.path.join(run_dir, "policy.json"),
                    "--slot",
                    str(self.slot),
                    "--pin",
                    USER_PIN,
                    "--so-pin",
                    SO_PIN,
                    "--skip-slow",
                    "--output",
                    "json",
                ]
                + extra_p11check_args(),
                env=env,
                cwd=self.cwd,
                stdout=out,
            )
        name = os.path.basename(run_dir)
        log(f"{name} exit: {result.returncode} after {time.time() - started:.0f} s")
        if result.returncode not in (0, 1):
            with open(run_log, encoding="utf-8", errors="replace") as f:
                log(f"{name}: end of run.log\n{f.read()[-4000:]}")
        return result

    def direct(self):
        run_dir = os.path.join(self.workdir, "direct")
        os.makedirs(run_dir, exist_ok=True)
        env = self.new_token(run_dir)
        return self._check(run_dir, self.module, env)

    def proxied(self, name, mode):
        """Returns the finished process and how often the daemon ended."""
        run_dir = os.path.join(self.workdir, name)
        os.makedirs(run_dir, exist_ok=True)
        env = self.new_token(run_dir)
        port = free_port()
        proxy_toml = os.path.join(run_dir, "proxy.toml")
        # T2run: escape backslashes for the TOML basic string — a raw Windows
        # path (D:\a\...) fails to parse (`\a` is an invalid escape) and the
        # daemon never binds. No-op on Unix (no backslashes in the path).
        module_toml = self.module.replace("\\", "\\\\")
        with open(proxy_toml, "w", encoding="utf-8") as f:
            f.write(proxy_config_text(module_toml, port, mode))
        daemon_log = os.path.join(run_dir, "daemon.log")
        endpoint = f"http://127.0.0.1:{port}"
        log(f"{name}: starting daemon on {endpoint} (auth=none, loopback only)")
        server = Daemon(self.daemon, proxy_toml, port, daemon_log, env)
        server.start()
        try:
            with open(daemon_log, encoding="utf-8", errors="replace") as f:
                daemon_text = f.read()
            for needle in (DAEMON_LOG_TCP_WARN, DAEMON_LOG_REGISTRY):
                if needle not in daemon_text:
                    raise SystemExit(f"daemon log missing {needle!r}; see {daemon_log}")
            log(f"{name}: daemon up; startup assertions observed")
            result = self._check(
                run_dir,
                self.shim,
                dict(
                    env,
                    PKCS11_PROXY_ENDPOINT=endpoint,
                    PKCS11_PROXY_CONNECT_TIMEOUT="10",
                ),
            )
        finally:
            server.stop()
        return result, server.exits


def build_regressions(workdir, include):
    """The application and the provider of tests/regressions; returns both paths."""
    source = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "regressions"
    )
    flags = ["cc", "-std=c11", "-Wall", "-Wextra", f"-I{include}"]
    app = os.path.join(workdir, "regression-app")
    provider = os.path.join(workdir, "regression-provider.so")
    for argv in (
        [*flags, os.path.join(source, "app.c"), "-o", app, "-ldl"],
        [*flags, "-shared", "-fPIC", os.path.join(source, "provider.c"), "-o", provider, "-ldl"],
    ):
        if run(argv).returncode != 0:
            raise SystemExit("the regression programs cannot be built")
    return app, provider


def judge_regressions(outputs):
    """``{run: (exit code, output)}`` with the run ``direct``; reasons to fail the gate."""
    code, expected = outputs["direct"]
    if code != 0:
        return [f"regressions: the direct run ended with {code}:\n{expected}"]
    reasons = []
    for name, (code, output) in outputs.items():
        if (code, output) == (0, expected):
            continue
        diff = difflib.unified_diff(
            expected.splitlines(), output.splitlines(), "direct", name, lineterm="", n=0
        )
        reasons.append(f"regressions: {name} (exit {code}) differs:\n" + "\n".join(diff))
    return reasons


def run_regressions(workdir, haskoki_dir, shim, daemon):
    app, provider = build_regressions(
        workdir, os.path.join(haskoki_dir, "smoke", "include")
    )

    def output(run_dir, module, env):
        try:
            result = subprocess.run(
                [app, module],
                env=dict(os.environ, **env),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=120,
            )
            code, text = result.returncode, result.stdout
        except subprocess.TimeoutExpired as e:
            code, text = "timeout", (e.stdout or b"").decode(errors="replace")
        with open(os.path.join(run_dir, "output.txt"), "w", encoding="utf-8") as f:
            f.write(text)
        return code, text

    outputs = {}
    for mode in (None, *provider_modes()):
        name = f"proxied-{mode}" if mode else "direct"
        run_dir = os.path.join(workdir, "regressions", name)
        os.makedirs(run_dir, exist_ok=True)
        env = prepare_haskoki_token(run_dir, haskoki_dir)
        env["REGRESSION_PROVIDER"] = os.path.join(haskoki_dir, "lib", "libhaskoki.so")
        if not mode:
            outputs[name] = output(run_dir, provider, env)
            continue
        port = free_port()
        config = os.path.join(run_dir, "proxy.toml")
        with open(config, "w", encoding="utf-8") as f:
            f.write(proxy_config_text(provider, port, mode))
        server = Daemon(daemon, config, port, os.path.join(run_dir, "daemon.log"), env)
        server.start()
        try:
            outputs[name] = output(
                run_dir, shim, {"PKCS11_PROXY_ENDPOINT": f"http://127.0.0.1:{port}"}
            )
        finally:
            server.stop()
    return judge_regressions(outputs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--release-dir", default=None)
    ap.add_argument("--slot", type=int, default=0)
    ap.add_argument("--workdir", default=None)
    ap.add_argument(
        "--haskoki",
        metavar="DIR",
        default=None,
        help="use the module of this unpacked haskoki release instead of SoftHSM2",
    )
    ap.add_argument(
        "--regressions-only",
        action="store_true",
        help="with --haskoki: only run tests/regressions, which takes seconds",
    )
    args = ap.parse_args()
    if args.regressions_only and not args.haskoki:
        ap.error("--regressions-only needs --haskoki")

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    release_dir = args.release_dir or os.path.join(root, "target", "release")
    exe = ".exe" if sys.platform == "win32" else ""
    daemon = os.path.join(release_dir, "pkcs11-proxy-ng" + exe)
    if sys.platform == "win32":
        shim = os.path.join(release_dir, "pkcs11_proxy_ng_shim.dll")
    elif sys.platform == "darwin":
        shim = os.path.join(release_dir, "libpkcs11_proxy_ng_shim.dylib")
    else:
        shim = os.path.join(release_dir, "libpkcs11_proxy_ng_shim.so")
    for path, what in ((daemon, "daemon binary"), (shim, "shim library")):
        if not os.path.isfile(path):
            raise SystemExit(f"{what} not found at {path}; build --release first")

    base_tmp = os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()
    reasons = []
    workdir = args.workdir or tempfile.mkdtemp(prefix="ci-compare-", dir=base_tmp)
    os.makedirs(workdir, exist_ok=True)
    log(f"workdir: {workdir}")

    if args.haskoki:
        haskoki_dir = os.path.abspath(args.haskoki)
        module = os.path.join(haskoki_dir, "lib", "libhaskoki.so")
        if not os.path.isfile(module):
            raise SystemExit(f"haskoki module not found at {module}")
        new_token = functools.partial(prepare_haskoki_token, haskoki_dir=haskoki_dir)
        reasons = run_regressions(workdir, haskoki_dir, shim, daemon)
        if args.regressions_only:
            finish(workdir, reasons)
            return 0
    else:
        if sys.platform == "win32":
            module, softhsm_util = provision_softhsm_windows(workdir)
        else:
            module, softhsm_util = provision_softhsm_unix()
        new_token = functools.partial(prepare_token, softhsm_util=softhsm_util)
    log(f"provider module: {module}")

    p11_cwd = p11check_cwd()
    if p11_cwd:
        log(f"pkcs11-check cwd (Windows node-id paths): {p11_cwd}")
    suite = Suite(workdir, module, new_token, shim, daemon, args.slot, p11_cwd)
    proxied_names = {f"proxied-{mode}": mode for mode in provider_modes()}
    with concurrent.futures.ThreadPoolExecutor() as pool:
        direct_run = pool.submit(suite.direct)
        proxied_runs = {
            name: pool.submit(suite.proxied, name, mode)
            for name, mode in proxied_names.items()
        }
        concurrent.futures.wait([direct_run, *proxied_runs.values()])

    direct = direct_run.result()
    if direct.returncode not in (0, 1):
        raise SystemExit(f"DIRECT run did not finish (exit {direct.returncode})")
    direct_results = load_results(os.path.join(workdir, "direct", "results.json"))
    direct_outcomes = load_outcomes(os.path.join(workdir, "direct", "report.jsonl"))

    for name, future in proxied_runs.items():
        log(f"{name}: comparing with the direct run")
        proxied, daemon_exits = future.result()
        if proxied.returncode not in (0, 1):
            reasons.append(f"{name}: did not finish (exit {proxied.returncode})")
            continue
        found = judge(
            name,
            direct_results,
            load_results(os.path.join(workdir, name, "results.json")),
            direct_outcomes,
            load_outcomes(os.path.join(workdir, name, "report.jsonl")),
            daemon_exits,
            HASKOKI_LOST_PASSES if args.haskoki else None,
        )
        reasons += [f"{name}: {reason}" for reason in found]

    finish(workdir, reasons)
    return 0


def finish(workdir, reasons):
    print(f"workdir: {workdir}")
    if reasons:
        raise SystemExit("the proxy behaves differently:\n  " + "\n  ".join(reasons))
    log("OK: nothing fails through the proxy that passes directly")


if __name__ == "__main__":
    sys.exit(main())
