"""Release orchestrator tests (cut-release.yml + write-receipt helper).

These tests describe the GUI-dispatched release pipeline: verify the
eight receipt gates plus subject/version/CHANGELOG/tag preconditions
on main, cut a receipt-only commit with an annotated tag (no approval
gates: the dispatcher is the sole operator), then dispatch publish.yml
with the inputs passed through once. Environment protections and
provider-qualification evidence were removed in 0.3.1; they can be
restored from history if a strict flow is ever needed again (>=0.9).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover - test env provides PyYAML
    yaml = None

ROOT = Path(__file__).resolve().parents[2]
CUT_YML = ROOT / ".github" / "workflows" / "cut-release.yml"

RELEASE_RUST = "1.101.0"
MSRV = "1.89.0"
MISE_ACTION = "jdx/mise-action@"
AUDIT_VERSION = "0.22.2"
DENY_VERSION = "0.20.2"
GATES = ("fmt", "check", "test", "clippy", "msrv", "audit", "deny",
         "release_dry_run")

sys.path.insert(0, str(ROOT / "scripts"))
import release_checks  # noqa: E402


def load_workflow():
    if yaml is None:
        raise unittest.SkipTest("PyYAML is required to parse workflows")
    return yaml.safe_load(CUT_YML.read_text(encoding="utf-8"))


def workflow_triggers(workflow):
    # YAML 1.1 parses the `on:` key as boolean True; accept either form.
    triggers = workflow.get("on", workflow.get(True, {}))
    return triggers if isinstance(triggers, dict) else {}


def run_text(job):
    return "\n".join(step.get("run", "") for step in job.get("steps", [])
                     if isinstance(step, dict))


class CutTriggerTests(unittest.TestCase):
    def test_dispatch_only_no_push_or_pr_triggers(self):
        triggers = workflow_triggers(load_workflow())
        self.assertEqual(set(triggers), {"workflow_dispatch"})

    def test_version_input_required(self):
        triggers = workflow_triggers(load_workflow())
        version = triggers["workflow_dispatch"]["inputs"]["version"]
        self.assertTrue(version.get("required"))

    def test_mode_defaults_to_dry_run_with_three_options(self):
        triggers = workflow_triggers(load_workflow())
        mode = triggers["workflow_dispatch"]["inputs"]["mode"]
        self.assertEqual(mode.get("default"), "dry-run")
        self.assertEqual(set(mode.get("options", [])),
                         {"dry-run", "bootstrap", "trusted"})

    def test_package_defaults_to_workspace(self):
        triggers = workflow_triggers(load_workflow())
        package = triggers["workflow_dispatch"]["inputs"]["package"]
        self.assertEqual(package.get("default"), "workspace")

    def test_no_qualification_inputs(self):
        triggers = workflow_triggers(load_workflow())
        inputs = triggers["workflow_dispatch"]["inputs"]
        for name in ("qualification-url", "qualification-subject",
                     "qualification-run-id", "qualification-framework",
                     "qualification-record-sha256",
                     "qualification-receipt-sha256"):
            with self.subTest(name=name):
                self.assertNotIn(name, inputs)


class CutVerifyTests(unittest.TestCase):
    def test_verify_runs_all_eight_gates(self):
        workflow = load_workflow()
        run = run_text(workflow["jobs"]["verify"])
        for marker in ("cargo fmt --all -- --check",
                       "cargo check --workspace --locked --all-targets",
                       "cargo test --workspace --locked",
                       "cargo clippy --workspace --locked --all-targets",
                       "-D warnings",
                       "cargo audit",
                       "cargo deny check",
                       "scripts/release-dry-run.sh"):
            with self.subTest(marker=marker):
                self.assertIn(marker, run)

    def test_verify_pins_toolchains(self):
        workflow = load_workflow()
        text = yaml.safe_dump(workflow["jobs"]["verify"],
                              default_flow_style=False)
        for pin in (RELEASE_RUST, MSRV, MISE_ACTION, AUDIT_VERSION,
                    DENY_VERSION):
            with self.subTest(pin=pin):
                self.assertIn(pin, text)

    def test_verify_checks_changelog_version_and_tag_absence(self):
        workflow = load_workflow()
        run = run_text(workflow["jobs"]["verify"])
        self.assertIn("CHANGELOG.md", run)
        self.assertIn("ls-remote", run)
        self.assertIn("refs/tags/", run)

    def test_verify_emits_sha_and_receipt_artifact(self):
        workflow = load_workflow()
        job = workflow["jobs"]["verify"]
        self.assertIn("verified_sha", job.get("outputs", {}))
        run = run_text(job)
        self.assertIn("write-receipt", run)
        self.assertIn("--subject-sha", run)
        uses = " ".join(step.get("uses", "")
                        for step in job.get("steps", [])
                        if isinstance(step, dict))
        self.assertIn("actions/upload-artifact@", uses)


class CutVerifyOrderTests(unittest.TestCase):
    def steps(self):
        return [step for step in load_workflow()["jobs"]["verify"]["steps"]
                if isinstance(step, dict)]

    def index(self, marker):
        found = [i for i, step in enumerate(self.steps())
                 if marker in str(step.get("run", ""))]
        self.assertEqual(len(found), 1, marker)
        return found[0]

    def test_cheap_refusals_run_before_the_gates(self):
        first_gate = self.index("cargo fmt --all -- --check")
        for marker in ("scripts/verify-release-subject.sh", "/check-runs"):
            with self.subTest(marker=marker):
                self.assertLess(self.index(marker), first_gate)

    GREEN = {"conclusion": "success"}

    def run_ci_gate(self, ci, platforms):
        """Run the real step. Each argument is the list of results that the API
        returns, or None for an API error."""
        step = self.steps()[self.index("/check-runs")]
        with tempfile.TemporaryDirectory(prefix="ci-gate-") as temp:
            for name, runs in (("ci", ci), ("platforms", platforms)):
                if runs is not None:
                    (Path(temp) / name).write_text(
                        json.dumps({"check_runs": runs, "workflow_runs": runs}),
                        encoding="utf-8")
            fake = Path(temp) / "gh"
            fake.write_text(
                "#!/usr/bin/env bash\n"
                "case \"$*\" in\n"
                "  */commits/0*0/check-runs*'CI success (fail-closed aggregate)'*)"
                " answer=ci ;;\n"
                "  */workflows/cross-platform.yml/runs*head_sha=0*0*)"
                " answer=platforms ;;\n"
                "  *) exit 9 ;;\n"
                "esac\n"
                f"[[ -f {temp}/$answer ]] || {{ echo 'HTTP 502' >&2; exit 1; }}\n"
                f"while (($#)); do [[ $1 == --jq ]] && exec jq -r \"$2\" {temp}/$answer; "
                "shift; done; exit 9\n", encoding="utf-8")
            fake.chmod(0o755)
            return subprocess.run(
                ["bash", "-e", "-c", step["run"]], capture_output=True,
                text=True, check=False, timeout=30,
                env={**os.environ, "PATH": f"{temp}:{os.environ['PATH']}",
                     "SHA": "0" * 40, "GITHUB_REPOSITORY": "o/r"})

    def test_only_a_subject_that_is_green_everywhere_may_be_tagged(self):
        green = [self.GREEN]
        done = self.run_ci_gate(green, green)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        for bad in ([], None, *([{"conclusion": conclusion}] for conclusion in
                                ("failure", "cancelled", "skipped", None))):
            with self.subTest(bad=bad):
                self.assertNotEqual(self.run_ci_gate(bad, green).returncode, 0)
                self.assertNotEqual(self.run_ci_gate(green, bad).returncode, 0)

    def test_the_newest_cross_platform_run_counts(self):
        # The API lists the newest run first.
        failed = {"conclusion": "failure"}
        for runs, accepted in (([self.GREEN, failed], True),
                               ([failed, self.GREEN], False)):
            with self.subTest(runs=runs):
                done = self.run_ci_gate([self.GREEN], runs)
                self.assertEqual(done.returncode == 0, accepted)

    def test_operator_input_never_becomes_shell_text(self):
        for job_id, job in load_workflow()["jobs"].items():
            with self.subTest(job=job_id):
                self.assertNotIn("${{ inputs.", run_text(job))


class CutJobTests(unittest.TestCase):
    def test_receipt_commit_and_tag_are_pushed_together(self):
        pushes = [line.strip()
                  for line in run_text(load_workflow()["jobs"]["cut"]).splitlines()
                  if line.strip().startswith("git push")]
        self.assertEqual(
            pushes,
            ['git push --atomic origin main "${{ needs.verify.outputs.tag }}"'])

    def test_cut_needs_verify_without_environment_gate(self):
        workflow = load_workflow()
        job = workflow["jobs"]["cut"]
        self.assertEqual(job.get("needs"), ["verify"])
        self.assertIsNone(job.get("environment"))

    def test_verify_has_no_environment_or_qualification_gates(self):
        workflow = load_workflow()
        run = run_text(workflow["jobs"]["verify"])
        for marker in ("environments-preflight",
                       "qualification-preflight",
                       "provider-qualification",
                       "QUALIFICATION_"):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, run)

    def test_cut_rechecks_head_before_push(self):
        workflow = load_workflow()
        run = run_text(workflow["jobs"]["cut"])
        self.assertIn("verified_sha", run)
        self.assertIn("HEAD", run)

    def test_cut_verifies_receipt_before_tag(self):
        workflow = load_workflow()
        steps = workflow["jobs"]["cut"]["steps"]
        names = [str(step.get("name", "")) + "\n" +
                 str(step.get("run", "")) for step in steps
                 if isinstance(step, dict)]
        receipt = [i for i, text in enumerate(names)
                   if "verify-quality-receipt" in text]
        tag = [i for i, text in enumerate(names) if "git tag" in text]
        self.assertEqual(len(receipt), 1)
        self.assertEqual(len(tag), 1)
        self.assertLess(receipt[0], tag[0])

    def test_cut_creates_annotated_tag_without_force(self):
        workflow = load_workflow()
        run = run_text(workflow["jobs"]["cut"])
        self.assertIn("git tag -a", run)
        self.assertIn("pkcs11-proxy-ng", run)
        self.assertNotIn("--force", run)
        self.assertNotIn("-f ", run)

    def test_cut_accepts_new_or_modified_receipt(self):
        # Rule (b) allows the tag commit to add or modify the receipt;
        # anything else in the worktree state still refuses.
        workflow = load_workflow()
        run = run_text(workflow["jobs"]["cut"])
        self.assertIn('"?? $RECEIPT"', run)
        self.assertIn('" M $RECEIPT"', run)

    def test_top_level_permissions_stay_read_only(self):
        workflow = load_workflow()
        permissions = workflow.get("permissions", {})
        self.assertEqual(permissions.get("contents"), "read")
        cut_permissions = workflow["jobs"]["cut"].get("permissions", {})
        self.assertEqual(cut_permissions.get("contents"), "write")

    def test_cut_starts_ci_on_new_tag(self):
        # Token pushes trigger no runs: without this the tag commit
        # would never get the CI aggregate publish requires.
        workflow = load_workflow()
        job = workflow["jobs"]["cut"]
        run = run_text(job)
        self.assertIn("gh workflow run ci.yml", run)
        self.assertIn("--ref", run)
        self.assertIn('-R "${{ github.repository }}"', run)
        permissions = job.get("permissions", {})
        self.assertEqual(permissions.get("actions"), "write")


class DispatchJobTests(unittest.TestCase):
    def test_dispatch_needs_cut_and_passes_inputs_once(self):
        workflow = load_workflow()
        job = workflow["jobs"]["dispatch-publish"]
        self.assertEqual(job.get("needs"), ["cut"])
        run = run_text(job)
        self.assertIn("gh workflow run publish.yml", run)
        self.assertIn("--ref", run)
        # No checkout in this job: gh must resolve the repo explicitly
        # or it dies with "fatal: not a git repository".
        self.assertIn('-R "${{ github.repository }}"', run)
        for flag in ("mode=", "package=", "tag="):
            with self.subTest(flag=flag):
                self.assertIn(flag, run)
        self.assertNotIn("qualification-", run)

    def test_dispatch_has_actions_write(self):
        workflow = load_workflow()
        permissions = workflow["jobs"]["dispatch-publish"].get(
            "permissions", {})
        self.assertEqual(permissions.get("actions"), "write")

    def wait_step(self):
        job = load_workflow()["jobs"]["dispatch-publish"]
        steps = [step for step in job["steps"] if isinstance(step, dict)]
        names = [step.get("name") for step in steps]
        self.assertEqual(names, ["Wait for green CI on the new tag",
                                 "Dispatch publish from the new tag"])
        return job, steps[0]

    def test_dispatch_waits_for_tag_ci_before_publish(self):
        # Publish preflight refuses without the green aggregate, so
        # dispatching before tag CI finishes only produces a spurious
        # failed publish run (v0.2.0/v0.2.1 race).
        job, wait = self.wait_step()
        self.assertEqual(job["permissions"].get("checks"), "read")
        self.assertIn("needs.cut.outputs.tag", wait["env"]["TAG"])
        # The aggregate appears only after all CI jobs finish, and a macOS
        # job can wait an hour for a machine. The job must outlast the loop.
        minutes = int(re.search(r"seq (\d+)", wait["run"]).group(1))
        self.assertGreaterEqual(minutes, 120)
        self.assertGreater(job["timeout-minutes"], minutes)

    def run_wait(self, *answers):
        """Run the real wait step, cut to 6 polls; each poll gets the next
        answer, the last one repeats. An answer is a list of check runs, or
        None for an API error. Returns the finished process and the number
        of polls."""
        _, wait = self.wait_step()
        script = re.sub(r"seq \d+", "seq 6", wait["run"])
        with tempfile.TemporaryDirectory() as temp:
            temp = Path(temp)
            for index, answer in enumerate(answers):
                if answer is not None:
                    (temp / f"{index}.json").write_text(
                        json.dumps({"check_runs": answer}), encoding="utf-8")
            fakes = temp / "bin"
            fakes.mkdir()
            (fakes / "gh").write_text(
                "#!/usr/bin/env bash\n"
                f"cd {temp} || exit 9\n"
                "n=$(cat polls 2>/dev/null || echo 0); echo $((n + 1)) > polls\n"
                f"((n < {len(answers)})) || n={len(answers) - 1}\n"
                "[[ -f $n.json ]] || { echo 'HTTP 502' >&2; exit 1; }\n"
                "[[ \"$*\" == *'CI success (fail-closed aggregate)'* ]] || exit 9\n"
                "while (($#)); do [[ $1 == --jq ]] && exec jq -r \"$2\" $n.json; "
                "shift; done; exit 9\n", encoding="utf-8")
            (fakes / "sleep").write_text("#!/bin/sh\n", encoding="utf-8")
            for fake in fakes.iterdir():
                fake.chmod(0o755)
            done = subprocess.run(
                ["bash", "-c", script], text=True, capture_output=True,
                timeout=120, env={"PATH": f"{fakes}:{os.environ['PATH']}",
                                  "TAG": "v9.9.9", "GH_TOKEN": "none",
                                  "GITHUB_REPOSITORY": "example/repo"})
            polls = int((temp / "polls").read_text(encoding="utf-8"))
        return done, polls

    GREEN = {"status": "completed", "conclusion": "success"}
    QUEUED = {"status": "queued", "conclusion": None}

    def test_wait_accepts_green_only_after_it_appears(self):
        done, polls = self.run_wait([], [self.QUEUED], [self.GREEN])
        self.assertEqual((done.returncode, polls), (0, 3), done.stderr)

    def test_wait_survives_a_restart_of_tag_ci(self):
        # v0.3.2: restarting a job removed the queued aggregate, and the
        # action used before took that as "nothing left to wait for".
        done, polls = self.run_wait([self.QUEUED], [], [], [self.GREEN])
        self.assertEqual((done.returncode, polls), (0, 4), done.stderr)

    def test_wait_survives_api_errors(self):
        done, polls = self.run_wait(None, None, [self.GREEN])
        self.assertEqual((done.returncode, polls), (0, 3), done.stderr)

    def test_wait_refuses_every_other_conclusion(self):
        for conclusion in ("failure", "cancelled", "skipped", "neutral",
                           "timed_out"):
            with self.subTest(conclusion=conclusion):
                done, polls = self.run_wait(
                    [{"status": "completed", "conclusion": conclusion}],
                    [self.GREEN])
                self.assertEqual((done.returncode, polls), (1, 1))
                self.assertIn(conclusion, done.stdout)

    def test_wait_refuses_when_ci_never_finishes(self):
        for answer in ([], [self.QUEUED], None):
            with self.subTest(answer=answer):
                done, polls = self.run_wait(answer)
                self.assertEqual((done.returncode, polls), (1, 6))
                self.assertIn("did not finish", done.stdout)


class WriteReceiptTests(unittest.TestCase):
    def check(self, *args):
        return release_checks.main(["write-receipt", *args])

    def test_writes_exact_shell_compatible_format(self):
        with tempfile.TemporaryDirectory() as temp:
            output = str(Path(temp) / "v0.2.0-quality-receipt.md")
            self.assertEqual(self.check("--version", "0.2.0",
                                        "--subject-sha", "a" * 40,
                                        "--output", output), 0)
            text = Path(output).read_text(encoding="utf-8")
        subjects = re.findall(r"^subject_sha: ([0-9a-fA-F]+)$", text,
                              re.M)
        self.assertEqual(subjects, ["a" * 40])
        for gate in GATES:
            with self.subTest(gate=gate):
                values = re.findall(r"^%s: (.*)$" % gate, text, re.M)
                self.assertEqual(values, ["pass"])

    def test_refuses_bad_subject_sha(self):
        with tempfile.TemporaryDirectory() as temp:
            output = str(Path(temp) / "receipt.md")
            self.assertNotEqual(self.check("--version", "0.2.0",
                                           "--subject-sha", "xyz",
                                           "--output", output), 0)

    def test_refuses_bad_version(self):
        with tempfile.TemporaryDirectory() as temp:
            output = str(Path(temp) / "receipt.md")
            self.assertNotEqual(self.check("--version", "2.0",
                                           "--subject-sha", "b" * 40,
                                           "--output", output), 0)

    def test_overwrites_stale_receipt_with_fresh_attestation(self):
        # The receipt is a living file on main (rule (b) allows the tag
        # commit to modify it); recording a run replaces stale content
        # outright so old evidence lines can never describe a new run.
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "receipt.md"
            output.write_text("# v0.2.0 quality receipt\n\n"
                              "subject_sha: %s\n\ntest: fail\n"
                              "test_evidence: stale run\n" % ("d" * 40),
                              encoding="utf-8")
            self.assertEqual(self.check("--version", "0.2.0",
                                        "--subject-sha", "c" * 40,
                                        "--output", str(output)), 0)
            text = output.read_text(encoding="utf-8")
        subjects = re.findall(r"^subject_sha: ([0-9a-fA-F]+)$", text,
                              re.M)
        self.assertEqual(subjects, ["c" * 40])
        for gate in GATES:
            with self.subTest(gate=gate):
                values = re.findall(r"^%s: (.*)$" % gate, text, re.M)
                self.assertEqual(values, ["pass"])
        self.assertNotIn("stale run", text)


if __name__ == "__main__":
    unittest.main()
