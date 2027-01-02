"""Unit tests for scripts/ci-direct-vs-proxy.py (Review-A M-1/M-2/m-6).

Covers the logic that is unit-testable without a provider: EXTRA-args
parsing, ZipSlip guard, download timeout wiring, token-provisioning
helpers, the comparison rule and the daemon restart. Provider-dependent paths -- softhsm2-util init, daemon start,
pkcs11-check runs, PyPI fetch, Windows disig URL/SHA -- are NOT unit
tested here; T2run proves them at runtime on first green dispatch.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import time
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "ci-direct-vs-proxy.py"


def load_script():
    module_name = "ci_direct_vs_proxy_under_test"
    spec = importlib.util.spec_from_file_location(module_name, SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load ci-direct-vs-proxy.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


mod = load_script()


class ExtraArgsTests(unittest.TestCase):
    def test_unset_is_empty(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("EXTRA_P11CHECK_ARGS", None)
            self.assertEqual(mod.extra_p11check_args(), [])

    def test_blank_is_empty(self) -> None:
        with mock.patch.dict(os.environ, {"EXTRA_P11CHECK_ARGS": "   "}):
            self.assertEqual(mod.extra_p11check_args(), [])

    def test_simple_split(self) -> None:
        with mock.patch.dict(os.environ, {"EXTRA_P11CHECK_ARGS": "--skip-slow -k foo"}):
            self.assertEqual(mod.extra_p11check_args(), ["--skip-slow", "-k", "foo"])

    def test_quoted_args_survive(self) -> None:
        # m-6: str.split() mangled this into ['--marker', '"not', 'slow"', ...].
        with mock.patch.dict(os.environ, {"EXTRA_P11CHECK_ARGS": '--marker "not slow" -k foo'}):
            self.assertEqual(
                mod.extra_p11check_args(), ["--marker", "not slow", "-k", "foo"]
            )


class SafeExtractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def make_zip(self, members: dict[str, bytes]) -> Path:
        zpath = self.root / "test.zip"
        with zipfile.ZipFile(zpath, "w") as zf:
            for name, data in members.items():
                zf.writestr(name, data)
        return zpath

    def test_clean_zip_extracts(self) -> None:
        zpath = self.make_zip({"SoftHSM2/lib/x.dll": b"fake"})
        dest = self.root / "out"
        dest.mkdir()
        mod.safe_extractall(str(zpath), str(dest))
        self.assertEqual((dest / "SoftHSM2/lib/x.dll").read_bytes(), b"fake")

    def test_dotdot_member_refused(self) -> None:
        zpath = self.make_zip({"../evil.txt": b"pwn"})
        dest = self.root / "out"
        dest.mkdir()
        with self.assertRaises(SystemExit):
            mod.safe_extractall(str(zpath), str(dest))
        self.assertFalse((self.root / "evil.txt").exists())

    def test_absolute_member_refused(self) -> None:
        zpath = self.make_zip({"/tmp/ci-compare-abs-evil.txt": b"pwn"})
        dest = self.root / "out"
        dest.mkdir()
        with self.assertRaises(SystemExit):
            mod.safe_extractall(str(zpath), str(dest))
        self.assertFalse(Path("/tmp/ci-compare-abs-evil.txt").exists())


class DownloadTests(unittest.TestCase):
    def test_timeout_passed_to_urlopen(self) -> None:
        # m-6: urlretrieve() has no timeout parameter at all; the helper
        # must go through urlopen(url, timeout=...).
        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "f.bin")
            body = mock.MagicMock()
            body.__enter__.return_value = body
            body.read.side_effect = [b"ab", b""]
            with mock.patch.object(mod.urllib.request, "urlopen", return_value=body) as uo:
                mod.download_file("https://example.invalid/x", dest, timeout_s=7)
            uo.assert_called_once_with("https://example.invalid/x", timeout=7)
            with open(dest, "rb") as f:
                self.assertEqual(f.read(), b"ab")

    def test_default_timeout_is_positive(self) -> None:
        self.assertGreater(mod.DOWNLOAD_TIMEOUT_S, 0)


class TokenProvisioningTests(unittest.TestCase):
    def test_init_argv_pins_and_label(self) -> None:
        argv = mod.init_token_argv("/usr/bin/softhsm2-util")
        self.assertEqual(argv[0], "/usr/bin/softhsm2-util")
        self.assertIn("--init-token", argv)
        self.assertIn("--free", argv)
        for flag, value in (
            ("--label", mod.TOKEN_LABEL),
            ("--so-pin", mod.SO_PIN),
            ("--pin", mod.USER_PIN),
        ):
            self.assertIn(flag, argv)
            self.assertEqual(argv[argv.index(flag) + 1], value)

    def test_init_argv_identical_across_phases(self) -> None:
        # M-2: identical provisioning holds by construction -- both phases
        # call this one helper, so the argv cannot drift.
        self.assertEqual(
            mod.init_token_argv("u"), mod.init_token_argv("u")
        )

    def test_init_failure_is_fail_loud(self) -> None:
        with mock.patch.object(mod, "run") as run:
            run.return_value = types.SimpleNamespace(returncode=3)
            with self.assertRaises(SystemExit):
                mod.init_scratch_token("softhsm2-util")
            run.assert_called_once_with(mod.init_token_argv("softhsm2-util"), env=None)

    def test_each_run_gets_a_fresh_token_of_its_own(self) -> None:
        # M-2: token objects of one run must not leak into another one.
        with tempfile.TemporaryDirectory() as tmp:
            envs = []
            for name in ("direct", "proxied"):
                run_dir = os.path.join(tmp, name)
                polluted = os.path.join(run_dir, "tokens", "persistent-object.db")
                os.makedirs(os.path.dirname(polluted))
                Path(polluted).write_text("residue")
                with mock.patch.object(mod, "run") as run:
                    run.return_value = types.SimpleNamespace(returncode=0)
                    env = mod.prepare_token(run_dir, "softhsm2-util")
                run.assert_called_once_with(mod.init_token_argv("softhsm2-util"), env=env)
                self.assertEqual(os.listdir(os.path.dirname(polluted)), [])
                conf = Path(env["SOFTHSM2_CONF"]).read_text()
                self.assertIn(f"directories.tokendir = {os.path.dirname(polluted)}\n", conf)
                envs.append(env)
            self.assertNotEqual(envs[0], envs[1])

    def test_haskoki_token_has_the_same_label_and_pins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            token = os.path.join(tmp, "token")
            os.makedirs(token)
            Path(token, "residue").write_text("")
            with mock.patch.object(mod, "run") as run:
                run.return_value = types.SimpleNamespace(returncode=0)
                env = mod.prepare_haskoki_token(tmp, "/hk")
            argv = run.call_args.args[0]
            self.assertEqual(argv[:3], ["/hk/bin/haskoki-ctl", "token", "new"])
            for flag, value in (
                ("--dir", token),
                ("--label", mod.TOKEN_LABEL),
                ("--so-pin", mod.SO_PIN),
                ("--user-pin", mod.USER_PIN),
            ):
                self.assertEqual(argv[argv.index(flag) + 1], value)
            # haskoki-ctl only takes a new or empty directory.
            self.assertFalse(os.path.exists(token))
            self.assertEqual(env, {"HASKOKI_CONFIG": os.path.join(token, "haskoki.toml")})
            with mock.patch.object(mod, "run") as run:
                run.return_value = types.SimpleNamespace(returncode=1)
                with self.assertRaises(SystemExit):
                    mod.prepare_haskoki_token(tmp, "/hk")


class ProxyConfigTests(unittest.TestCase):
    def test_generated_config_pins_max_contexts(self) -> None:
        import tomllib

        text = mod.proxy_config_text("/tmp/libsofthsm2.so", 4433)
        config = tomllib.loads(text)
        # Harness is multi-process (parent + transient probe children);
        # production default remains 1, so the harness must pin its own
        # bounded value explicitly. Exact key matters (deny_unknown_fields).
        self.assertEqual(config["proxy"]["max_contexts"], 32)
        self.assertEqual(config["backend"]["module"], "/tmp/libsofthsm2.so")
        self.assertEqual(config["listener"]["remote"]["bind"], "127.0.0.1:4433")
        self.assertEqual(config["proxy"]["provider_mode"], "single")
        # A killed test process must not keep the shared login for an hour.
        self.assertLessEqual(config["proxy"]["lease_seconds"], 60)

    def test_provider_mode_is_written(self) -> None:
        import tomllib

        config = tomllib.loads(mod.proxy_config_text("/m.so", 1, "separate"))
        self.assertEqual(config["proxy"]["provider_mode"], "separate")


PLACE = "/v/lib/pkcs11_check/testcases/"


def results(*tests, file="test_a.py", status="failed", incomplete=False):
    """A results.json with one file; a test is (name, outcome[, text])."""
    return {
        "summary": {"passed": 10, "incomplete": incomplete},
        "units": [
            {
                "target": PLACE + file,
                "status": status,
                "tests": [
                    {
                        "nodeid": f"{PLACE}{file}::{test[0]}",
                        "outcome": test[1],
                        "longrepr": test[2] if len(test) > 2 else None,
                    }
                    for test in tests
                ],
            }
        ],
    }


class JudgeTests(unittest.TestCase):
    def judge(self, direct, proxied, before=None, after=None, exits=()):
        return mod.judge("proxied", direct, proxied, before or {}, after or {}, list(exits))

    def test_same_failures_pass(self) -> None:
        red = results(("t1", "failed"), ("t2", "xfailed"))
        self.assertEqual(self.judge(red, red), [])

    def test_failure_only_through_the_proxy_fails(self) -> None:
        for outcome in ("failed", "error", "crashed", "timeout"):
            with self.subTest(outcome):
                reasons = self.judge(results(("t1", "failed")), results(("t2", outcome)))
                self.assertEqual(reasons, [f"red proxied only ({outcome}): test_a.py::t2"])

    def test_failure_only_directly_passes(self) -> None:
        self.assertEqual(
            self.judge(results(("t1", "crashed")), results(status="passed")), []
        )

    def test_red_file_without_a_red_test_fails(self) -> None:
        reasons = self.judge(results(status="passed"), results(status="timeout"))
        self.assertEqual(reasons, ["red proxied only (timeout): test_a.py"])

    def test_place_of_the_framework_does_not_matter(self) -> None:
        self.assertEqual(
            mod.test_name("D:\\x\\testcases\\security\\test_a.py::t[a/b]"),
            mod.test_name("/v/testcases/security/test_a.py::t[a/b]"),
        )

    def test_names_keep_their_parameters(self) -> None:
        self.assertNotEqual(
            mod.test_name("/v/testcases/a.py::t[\\x06]"), mod.test_name("/v/testcases/a.py::t[/x06]")
        )
        self.assertEqual(
            mod.test_name("/v/testcases/a.py::t[testcases/b]"), "a.py::t[testcases/b]"
        )

    def test_incomplete_or_empty_results_fail(self) -> None:
        good = results(status="passed")
        self.assertTrue(self.judge(good, results(status="passed", incomplete=True)))
        self.assertTrue(self.judge(results(status="passed", incomplete=True), good))
        empty = results(status="passed")
        empty["summary"]["passed"] = 0
        self.assertTrue(self.judge(good, empty))

    def test_only_the_direct_run_may_be_incomplete_after_a_hang(self) -> None:
        good = results(status="passed")
        hung = results(("t1", "timeout"), status="timeout", incomplete=True)
        hung["summary"]["timeout"] = 1
        self.assertEqual(self.judge(hung, good), [])
        self.assertEqual(
            self.judge(hung, hung), ["the result of the proxied run is incomplete"]
        )
        # What the direct run has not reached does not excuse the proxied run.
        self.assertTrue(self.judge(hung, results(("t2", "failed"))))

    def test_many_lost_passes_fail(self) -> None:
        good = results(status="passed")
        few = {f"t{i}": "passed" for i in range(mod.MAX_LOST_PASSES)}
        skipped = dict.fromkeys(few, "skipped")
        self.assertEqual(self.judge(good, good, few, few), [])
        self.assertEqual(self.judge(good, good, few, skipped), [])
        self.assertEqual(self.judge(good, good, few, {}), [])
        self.assertTrue(self.judge(good, good, {**few, "one more": "passed"}, skipped))

    def test_with_a_list_only_its_passes_may_be_lost(self) -> None:
        good = results(status="passed")
        known = (("a.py::t[", ("proxied",), "reason"), ("b.py::", ("other run",), "reason"))

        def judge(test, after):
            return mod.judge("proxied", good, good, {test: "passed"}, after, [], known)

        self.assertEqual(judge("a.py::t[1]", {"a.py::t[1]": "skipped"}), [])
        self.assertEqual(
            judge("a.py::u", {"a.py::u": "xfailed"}),
            ["passes directly, xfailed proxied: a.py::u"],
        )
        self.assertEqual(judge("b.py::t", {}), ["passes directly, missing proxied: b.py::t"])

    def test_the_list_for_haskoki_has_reasons_and_existing_runs(self) -> None:
        for start, runs, reason in mod.HASKOKI_LOST_PASSES:
            with self.subTest(start):
                self.assertIn(".py::", start)
                self.assertTrue(runs and set(runs) <= {"proxied-single", "proxied-separate"})
                self.assertTrue(reason)

    def test_regressions_must_print_the_same(self) -> None:
        same = {"direct": (0, "a\nb\n"), "proxied-single": (0, "a\nb\n")}
        self.assertEqual(mod.judge_regressions(same), [])
        for other in ((0, "a\nc\n"), (-11, "a\nb\n"), ("timeout", "a\n")):
            with self.subTest(other):
                reasons = mod.judge_regressions({**same, "proxied-separate": other})
                self.assertEqual(len(reasons), 1)
                self.assertIn(f"proxied-separate (exit {other[0]}) differs", reasons[0])
        # When the program itself fails, equal outputs prove nothing.
        self.assertTrue(
            mod.judge_regressions({"direct": (2, "x"), "proxied-single": (2, "x")})
        )

    def test_known_answers_may_not_change_at_all(self) -> None:
        good = results(status="passed")
        for name in ("wycheproof/a.py::t", "acvp/a.py::t", "test_cctv_a.py::t"):
            with self.subTest(name):
                self.assertEqual(self.judge(good, good, {name: "xfailed"}, {name: "xfailed"}), [])
                self.assertEqual(
                    self.judge(good, good, {name: "xfailed"}, {name: "passed"}),
                    [f"known answer differs (xfailed direct, passed proxied): {name}"],
                )
        other = "test_a.py::t"
        self.assertEqual(self.judge(good, good, {other: "xfailed"}, {other: "passed"}), [])

    def test_outcomes_are_read_from_the_report(self) -> None:
        def record(name, when, outcome, **more):
            return json.dumps(
                {"$report_type": "TestReport", "nodeid": PLACE + name, "when": when, "outcome": outcome, **more}
            )

        lines = [
            record("a.py::ok", "setup", "passed"),
            record("a.py::ok", "call", "passed"),
            record("a.py::ok", "teardown", "passed"),
            record("a.py::skip", "setup", "skipped"),
            record("a.py::x", "call", "skipped", wasxfail="reason"),
            json.dumps({"$report_type": "CollectReport", "nodeid": ""}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "report.jsonl")
            path.write_text("\n".join(lines) + "\n")
            self.assertEqual(
                mod.load_outcomes(path),
                {"a.py::ok": "passed", "a.py::skip": "skipped", "a.py::x": "xfailed"},
            )

    def test_daemon_may_end_only_as_often_as_the_provider_crashes(self) -> None:
        good = results(status="passed")
        self.assertTrue(self.judge(good, good, exits=[-11]))
        helper = results(("t1", "failed", "x: module crashed with signal 11"))
        self.assertEqual(self.judge(helper, helper, exits=[-11]), [])
        self.assertTrue(self.judge(helper, helper, exits=[-11, -11]))
        twice = results(("t1", "crashed"))
        self.assertEqual(self.judge(twice, twice, exits=[-11, -11]), [])

    def test_teardown_is_excused_only_where_the_provider_crashes(self) -> None:
        def with_teardown(data):
            data["units"][0]["tests"].append(
                {"nodeid": "C_Finalize::teardown", "outcome": "error", "lifecycle": "session-teardown"}
            )
            return data

        crash = results(("t1", "crashed"))
        self.assertEqual(self.judge(crash, with_teardown(results())), [])
        failure = results(("t1", "failed"))
        self.assertEqual(
            self.judge(failure, with_teardown(results(("t1", "failed")))),
            ["red proxied only (error): test_a.py::C_Finalize::teardown"],
        )


class DaemonTests(unittest.TestCase):
    def test_it_is_started_again_and_stopped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = mod.Daemon(sys.executable, "-c", 1, os.path.join(tmp, "log"))
            mark = os.path.join(tmp, "mark")
            # The first process ends with 3, the next one stays.
            server.argv = [
                sys.executable,
                "-c",
                "import os, sys, time\n"
                f"m = {mark!r}\n"
                "if not os.path.exists(m):\n    open(m, 'w').close(); sys.exit(3)\n"
                "time.sleep(60)",
            ]
            with mock.patch.object(mod, "wait_for_port", return_value=True):
                server.start()
            deadline = time.time() + 20
            while not server.exits and time.time() < deadline:
                time.sleep(0.05)
            server.stop()
            self.assertEqual(server.exits, [3])
            self.assertFalse(server._thread.is_alive())
            self.assertIsNotNone(server._proc.poll())


if __name__ == "__main__":
    unittest.main()
