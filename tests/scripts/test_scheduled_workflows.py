"""Scheduled CI lanes must report honestly.

The provider matrix piped its container into ``tee`` without ``pipefail``,
so failing runs were green for months. These tests keep that from coming
back and keep every scheduled lane wired to a visible failure signal.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github/workflows").glob("*.yml"))
AGGREGATE = "ci-success"


def load(path):
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def triggers(workflow):
    # YAML 1.1 reads the bare `on:` key as boolean True.
    return workflow.get("on", workflow.get(True)) or {}


def run_steps(workflow):
    for job_id, job in workflow["jobs"].items():
        for step in job.get("steps", []):
            if "run" in step:
                yield job_id, job, step


class HonestExitCodeTests(unittest.TestCase):
    def test_piped_steps_use_pipefail(self):
        # GitHub's implicit shell is `bash -e` without pipefail; naming the
        # shell (`shell: bash`) or setting the option restores it.
        for path in WORKFLOWS:
            for job_id, _, step in run_steps(load(path)):
                script = step["run"]
                if not re.search(r"\|\s*tee\b", script):
                    continue
                with self.subTest(workflow=path.name, job=job_id, step=step.get("name")):
                    self.assertTrue(
                        step.get("shell") == "bash" or "pipefail" in script,
                        "a failure on the left of `| tee` would pass this step",
                    )

    def test_every_job_has_a_timeout(self):
        for path in WORKFLOWS:
            for job_id, job in load(path)["jobs"].items():
                if "uses" in job:  # reusable workflows bound their own jobs
                    continue
                with self.subTest(workflow=path.name, job=job_id):
                    self.assertIn("timeout-minutes", job)


class ProviderMatrixTests(unittest.TestCase):
    def run_matrix(self, failing):
        """Run the real matrix script against stubbed lanes."""
        with tempfile.TemporaryDirectory(prefix="matrix-") as temp:
            root = Path(temp)
            scripts, tools = root / "scripts", root / "bin"
            scripts.mkdir()
            tools.mkdir()
            shutil.copy2(ROOT / "scripts/test-matrix.sh", scripts)
            lanes = {
                tools / "cargo": "concurrency",
                scripts / "test-provider-backends.sh": "providers",
                scripts / "test-nss-fixtures.sh": "nss",
                scripts / "test-consumers.sh": "consumers",
                scripts / "test-shim-parameterized.sh": "shim",
            }
            for path, lane in lanes.items():
                path.write_text(f"#!/bin/sh\necho 'ran {lane}'\n"
                                f"exit {3 if lane in failing else 0}\n")
                path.chmod(0o755)
            result = subprocess.run(
                [str(scripts / "test-matrix.sh"), "--skip-fast", "--no-debug-bundle"],
                cwd=root, env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"},
                text=True, capture_output=True, timeout=60, check=False,
            )
        for lane in lanes.values():
            self.assertIn(f"ran {lane}", result.stdout, "every lane must run")
        return result

    def test_all_lanes_pass(self):
        self.assertEqual(self.run_matrix(failing=()).returncode, 0)

    def test_one_failing_lane_neither_hides_the_others_nor_passes(self):
        result = self.run_matrix(failing=("concurrency", "consumers"))
        self.assertNotEqual(result.returncode, 0)
        summary = result.stderr.splitlines()[-2:]
        self.assertEqual(summary, ["  - concurrency tests", "  - consumer tests"])


class RealProviderTests(unittest.TestCase):
    def test_pull_requests_test_against_a_real_provider(self):
        # Without SoftHSM2 these tests skip and still pass.
        steps = load(ROOT / ".github/workflows/ci.yml")["jobs"]["build-and-test"]["steps"]
        scripts = [step.get("run", "") for step in steps]
        (install,) = [i for i, script in enumerate(scripts) if "softhsm2" in script]
        (suite,) = [i for i, script in enumerate(scripts)
                    if script.strip() == "cargo test --workspace --locked"]
        (ignored,) = [i for i, script in enumerate(scripts) if "integration_test" in script]
        self.assertLess(install, suite)
        self.assertLess(install, ignored)
        self.assertIn("--ignored", scripts[ignored])

    def test_nightly_runs_the_big_endian_suites(self):
        steps = load(ROOT / ".github/workflows/nightly.yml")["jobs"]["big-endian"]["steps"]
        self.assertIn("qemu-user-binfmt", "\n".join(step.get("run", "") for step in steps))
        self.assertEqual(steps[-1]["run"], "scripts/run-be-qemu-test.sh")
        self.assertEqual(steps[-1]["env"], {"BE_QEMU_MODE": "host"})

    def test_nightly_runs_the_tests_that_need_a_special_provider(self):
        steps = load(ROOT / ".github/workflows/nightly.yml")["jobs"]["special-providers"]["steps"]
        self.assertIn("python3-pykcs11", "\n".join(step.get("run", "") for step in steps))
        suite = steps[-1]
        # Without this a missing tool is a skip, and a skip passes.
        self.assertEqual(suite["env"]["PKCS11_PROXY_FAIL_ON_SKIP"], "1")
        for test in ("consumer_python_test", "build-softhsm2-generated-iv.sh",
                     "loaded_shim_writes_back_real_backend_gcm_iv_to_caller_stack"):
            self.assertIn(test, suite["run"])
        # An --exact name that no longer exists would run nothing and pass.
        source = (ROOT / "crates/server/tests/mechanism_out_gcm_iv_test.rs").read_text()
        names = re.findall(r"async fn (aes_gcm_\w+)\(", source)
        self.assertEqual(len(names), 2)
        for name in names:
            self.assertIn(name, suite["run"])
        exact = re.findall(r"^\s+(loaded_shim_\w+)$", suite["run"], re.M)
        self.assertEqual(len(exact), 1)
        sources = "\n".join(path.read_text() for path in ROOT.glob("crates/*/tests/*.rs"))
        self.assertIn(f"fn {exact[0]}(", sources)


class LeastPrivilegeTests(unittest.TestCase):
    def test_workflows_default_to_read_only(self):
        for path in WORKFLOWS:
            with self.subTest(workflow=path.name):
                self.assertIn(load(path).get("permissions"), ({}, {"contents": "read"}))


class AdvisoriesTests(unittest.TestCase):
    def test_advisories_run_daily_for_every_lockfile(self):
        workflow = load(ROOT / ".github/workflows/advisories.yml")
        self.assertIn("schedule", triggers(workflow))
        self.assertIn("workflow_dispatch", triggers(workflow))
        script = "\n".join(step["run"] for _, _, step in run_steps(workflow))
        for command in ("cargo audit", "cargo deny check",
                        "scripts/audit-test-workspaces.sh"):
            with self.subTest(command=command):
                self.assertIn(command, script)

    def test_aggregate_requires_every_job(self):
        jobs = load(ROOT / ".github/workflows/ci.yml")["jobs"]
        self.assertEqual(set(jobs[AGGREGATE]["needs"]), set(jobs) - {AGGREGATE})


class ScheduledFailureTests(unittest.TestCase):
    def test_every_scheduled_workflow_reports_failures(self):
        workflow = load(ROOT / ".github/workflows/scheduled-failure.yml")
        watched = set(triggers(workflow)["workflow_run"]["workflows"])
        scheduled = {load(path)["name"] for path in WORKFLOWS
                     if "schedule" in triggers(load(path))}
        self.assertEqual(watched, scheduled)

    def test_reporter_holds_only_the_permission_it_needs(self):
        workflow = load(ROOT / ".github/workflows/scheduled-failure.yml")
        self.assertEqual(workflow["permissions"], {})
        (job,) = workflow["jobs"].values()
        self.assertEqual(job["permissions"], {"issues": "write"})
        # It never runs repository code, and event text never becomes shell.
        self.assertFalse([step for step in job["steps"] if "uses" in step])
        for step in job["steps"]:
            self.assertNotIn("${{", step["run"])

    def run_reporter(self, conclusion, open_issue=""):
        (job,) = load(ROOT / ".github/workflows/scheduled-failure.yml")["jobs"].values()
        (step,) = job["steps"]
        with tempfile.TemporaryDirectory(prefix="reporter-") as temp:
            fake = Path(temp) / "gh"
            fake.write_text(
                '#!/bin/sh\nprintf "%s " "$1" "$2" "$3" >> "$CALLS"; echo >> "$CALLS"\n'
                'if [ "$1 $2" = "issue list" ]; then printf "%s" "$OPEN_ISSUE"; fi\n')
            fake.chmod(0o755)
            calls = Path(temp) / "calls"
            subprocess.run(
                ["bash", "-e", "-c", step["run"]], check=True, timeout=30,
                env={**os.environ, "PATH": f"{temp}:{os.environ['PATH']}",
                     "CALLS": str(calls), "OPEN_ISSUE": open_issue,
                     "GH_TOKEN": "x", "GH_REPO": "o/r", "WORKFLOW": "Nightly",
                     "CONCLUSION": conclusion, "RUN_URL": "https://example.invalid/1"},
            )
            return [line.split() for line in calls.read_text().splitlines()]

    def test_reporter_opens_updates_and_closes_one_issue(self):
        verbs = lambda calls: [call[1] for call in calls]
        self.assertEqual(verbs(self.run_reporter("failure")), ["list", "create"])
        self.assertEqual(verbs(self.run_reporter("timed_out", "7")), ["list", "comment"])
        self.assertEqual(verbs(self.run_reporter("success", "7")), ["list", "close"])
        self.assertEqual(verbs(self.run_reporter("success")), ["list"])


if __name__ == "__main__":
    unittest.main()
