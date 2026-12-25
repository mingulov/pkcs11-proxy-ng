"""Stage C (Task 5b) publication/release/staging workflow tests.

RED-FIRST: these tests describe the required guarded production
publication path (``.github/workflows/publish.yml``), the main-only
staging path (``.github/workflows/publish-staging.yml``), the
registry-source release path (``.github/workflows/release.yml``), and
the candidate-evidence helper (``scripts/release/package_evidence.py``
via new ``release_checks.py`` subcommands). They fail until those
workflows and helpers exist with the exact guarded behavior below.

Conventions follow Stage B's ``test_publish_workflows.py``: YAML
structure assertions plus behavior tests of the shared CLI with
controlled fixtures. No real GitHub writes, uploads, tags, or network.
"""

from __future__ import annotations

import json
import os
import re
import shutil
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
PUBLISH_YML = ROOT / ".github" / "workflows" / "publish.yml"
STAGING_YML = ROOT / ".github" / "workflows" / "publish-staging.yml"
RELEASE_YML = ROOT / ".github" / "workflows" / "release.yml"
CHECKLIST = ROOT / "doc" / "release" / "0.x-beta-release-checklist.md"
GUIDE = ROOT / "doc" / "release" / "crates-io-publishing.md"
SCRIPTS_README = ROOT / "scripts" / "README.md"

RELEASE_RUST = "1.101.0"
MSRV = "1.89.0"
ATTEST_PIN = "1e69f48acb82d1966a394da916b4c1698aa569d6"
ATTEST_PREDICATE = ("https://github.com/mingulov/pkcs11-proxy-ng"
                    "/release-binding/v1")
MISE_ACTION = "jdx/mise-action@"
OIDC_AUTH_PIN = "3268eb413133e2960fa4ae0e963ca76380c54cd9"
BOOTSTRAP_TOKEN = "CARGO_REGISTRY_BOOTSTRAP_TOKEN"
STAGING_TOKEN = "CARGO_REGISTRIES_STAGING_TOKEN"
PUBLISH_WORKFLOW_PATH = ".github/workflows/publish.yml"

sys.path.insert(0, str(ROOT / "scripts"))
import release_checks  # noqa: E402


def load_workflow(path):
    if yaml is None:
        raise unittest.SkipTest("PyYAML is required to parse workflows")
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def workflow_triggers(workflow):
    # YAML 1.1 parses the `on:` key as boolean True; accept either form.
    triggers = workflow.get("on", workflow.get(True, {}))
    return triggers if isinstance(triggers, dict) else {}


def job_text(job_id, workflow):
    return yaml.safe_dump(workflow["jobs"][job_id], default_flow_style=False)


def run_blocks(job):
    return [step.get("run", "") for step in job.get("steps", [])
            if isinstance(step, dict) and "run" in step]


def step_names(job):
    return [step.get("name", "") for step in job.get("steps", [])
            if isinstance(step, dict)]


class PublishTriggerTests(unittest.TestCase):
    def test_publish_workflow_exists_with_manual_dispatch(self):
        workflow = load_workflow(PUBLISH_YML)
        triggers = workflow_triggers(workflow)
        self.assertIn("workflow_dispatch", triggers)

    def test_mode_defaults_to_dry_run_with_three_options(self):
        workflow = load_workflow(PUBLISH_YML)
        inputs = workflow_triggers(workflow)["workflow_dispatch"].get("inputs", {})
        self.assertEqual(inputs["mode"]["default"], "dry-run")
        self.assertEqual(sorted(inputs["mode"]["options"]),
                         ["bootstrap", "dry-run", "trusted"])

    def test_package_defaults_to_workspace(self):
        workflow = load_workflow(PUBLISH_YML)
        inputs = workflow_triggers(workflow)["workflow_dispatch"].get("inputs", {})
        self.assertEqual(inputs["package"]["default"], "workspace")

    def test_no_qualification_inputs(self):
        workflow = load_workflow(PUBLISH_YML)
        inputs = workflow_triggers(workflow)["workflow_dispatch"].get("inputs", {})
        for name in ("qualification-url", "qualification-subject",
                     "qualification-run-id", "qualification-framework",
                     "qualification-record-sha256",
                     "qualification-receipt-sha256"):
            with self.subTest(name=name):
                self.assertNotIn(name, inputs)

    def test_tag_push_validates_only(self):
        """A tag push runs validation, never the upload job."""
        workflow = load_workflow(PUBLISH_YML)
        triggers = workflow_triggers(workflow)
        self.assertIn("push", triggers)
        self.assertIn("tags", triggers["push"])
        upload_if = workflow["jobs"]["upload"].get("if", "")
        self.assertIn("workflow_dispatch", upload_if)
        self.assertIn("dry-run", upload_if)


class PublishJobBoundaryTests(unittest.TestCase):
    def test_required_jobs_exist(self):
        workflow = load_workflow(PUBLISH_YML)
        jobs = workflow["jobs"]
        for job_id in ("preflight", "candidate", "upload",
                       "verify", "dispatch-release"):
            with self.subTest(job=job_id):
                self.assertIn(job_id, jobs)

    def test_no_reusable_workflow_calls(self):
        # Reusable calls never schedule here (repeated startup_failure
        # with zero jobs); the CI gate and the release handoff use the
        # check-runs API and gh dispatch instead.
        workflow = load_workflow(PUBLISH_YML)
        for job_id, job in workflow["jobs"].items():
            with self.subTest(job=job_id):
                self.assertNotIn("./.github/workflows",
                                 str(job.get("uses", "")))

    def test_preflight_requires_green_ci_aggregate(self):
        workflow = load_workflow(PUBLISH_YML)
        job = workflow["jobs"]["preflight"]
        runs = "\n".join(run_blocks(job))
        self.assertIn("check-runs", runs)
        self.assertIn("CI success (fail-closed aggregate)", runs)
        permissions = job.get("permissions", {})
        self.assertEqual(permissions.get("checks"), "read")

    def test_upload_declares_claim_only_environment(self):
        # The upload job declares the `crates-io` environment solely so
        # the OIDC JWT carries the environment claim the crates.io
        # trust records require (run 40638623530 failed with 400
        # without it). The environment must carry no required reviewers
        # (the automatic tag branch policy may stay) — the dispatcher
        # is the sole authorizer and this declaration approves nothing.
        workflow = load_workflow(PUBLISH_YML)
        upload = workflow["jobs"]["upload"]
        self.assertEqual(upload.get("environment"), "crates-io")
        self.assertIn("needs", upload)
        for needed in ("preflight", "candidate"):
            self.assertIn(needed, upload["needs"])

    def test_oidc_write_scoped_to_upload_job_only(self):
        workflow = load_workflow(PUBLISH_YML)
        scoped = [job_id for job_id, job in workflow["jobs"].items()
                  if job.get("permissions", {}).get("id-token") == "write"]
        self.assertEqual(scoped, ["upload"])

    def test_upload_job_compiles_nothing(self):
        """Compilation in the OIDC-capable job is NOT isolation."""
        workflow = load_workflow(PUBLISH_YML)
        runs = "\n".join(run_blocks(workflow["jobs"]["upload"]))
        for command in ("cargo build", "cargo test", "cargo check",
                        "cargo clippy", "cargo doc"):
            with self.subTest(command=command):
                self.assertNotIn(command, runs)
        for line in runs.splitlines():
            if "cargo package" in line or "cargo publish" in line:
                with self.subTest(line=line):
                    self.assertIn("--no-verify", line)

    def test_repackage_copies_from_isolated_target_dir(self):
        """C1: cargo package honors CARGO_TARGET_DIR, so the copy must."""
        workflow = load_workflow(PUBLISH_YML)
        runs = "\n".join(run_blocks(workflow["jobs"]["upload"]))
        self.assertIn("$CARGO_TARGET_DIR/package/", runs)
        self.assertNotIn("cp target/package/", runs)

    def test_repackage_packages_workspace_in_one_invocation(self):
        # Per-package `cargo package -p` rewrites path deps to
        # registry deps and fails on unpublished siblings ("no
        # matching package ... location searched: crates.io index",
        # run 36416792233). Only one --workspace invocation packages
        # the closure exactly like CI.
        workflow = load_workflow(PUBLISH_YML)
        steps = workflow["jobs"]["upload"]["steps"]
        matches = [step for step in steps
                   if step.get("name") == "Repackage and compare fresh archives without compilation"]
        self.assertEqual(len(matches), 1)
        run = str(matches[0].get("run", ""))
        self.assertIn("--workspace", run)
        self.assertEqual(run.count("cargo package"), 1)
        self.assertNotIn("for PKG", run)

    def test_credential_steps_follow_guards(self):
        workflow = load_workflow(PUBLISH_YML)
        names = step_names(workflow["jobs"]["upload"])
        blob = "\n".join(names).lower()
        first_guard = min(blob.index(needle) for needle in
                          ("subject", "receipt", "preflight", "compare"))
        auth_index = blob.index("authenticate")
        publish_index = blob.index("publish bounded")
        self.assertLess(first_guard, auth_index)
        self.assertLess(auth_index, publish_index)

    def test_production_concurrency_is_non_cancelling(self):
        workflow = load_workflow(PUBLISH_YML)
        concurrency = workflow["jobs"]["upload"].get("concurrency", {})
        self.assertFalse(concurrency.get("cancel-in-progress", True))
        self.assertIn("publish", concurrency.get("group", ""))

    def test_user_selections_not_interpolated_into_shell(self):
        workflow = load_workflow(PUBLISH_YML)
        for job_id, job in workflow["jobs"].items():
            for block in run_blocks(job):
                with self.subTest(job=job_id):
                    self.assertNotIn("${{ inputs.", block)
                    self.assertNotIn("github.event.inputs", block)

    def test_real_jobs_have_timeouts(self):
        workflow = load_workflow(PUBLISH_YML)
        for job_id, job in workflow["jobs"].items():
            if "uses" in job:
                continue  # reusable-call schema governs timeouts
            with self.subTest(job=job_id):
                self.assertIn("timeout-minutes", job)


class PublishEvidenceTests(unittest.TestCase):
    def test_pre_auth_artifact_is_immutable_and_retained(self):
        workflow = load_workflow(PUBLISH_YML)
        text = job_text("candidate", workflow)
        self.assertIn("crates-candidate-", text)
        self.assertIn("run_id", text)
        self.assertIn("overwrite: false", text)
        self.assertIn("retention-days: 90", text)

    def test_pre_auth_artifact_carries_archives_inventory_checksums(self):
        workflow = load_workflow(PUBLISH_YML)
        text = job_text("candidate", workflow)
        self.assertIn("SHA256SUMS", text)
        self.assertIn("inventory", text)
        self.assertIn("source_commit", text)
        self.assertNotIn("qualification-binding", text)
        self.assertNotIn("evidence-bind", text)
        self.assertNotIn("qualification", text)

    def test_trusted_auth_uses_pinned_official_action(self):
        workflow = load_workflow(PUBLISH_YML)
        text = job_text("upload", workflow)
        self.assertIn(f"rust-lang/crates-io-auth-action@{OIDC_AUTH_PIN}", text)

    def test_bootstrap_token_name(self):
        workflow = load_workflow(PUBLISH_YML)
        self.assertIn(BOOTSTRAP_TOKEN, job_text("upload", workflow))

    def test_bootstrap_exports_registry_token_cargo_reads(self):
        # Cargo ignores CARGO_REGISTRIES_CRATES_IO_TOKEN for the
        # default registry ("no token found", run 36418273734); only
        # CARGO_REGISTRY_TOKEN authenticates crates.io uploads.
        workflow = load_workflow(PUBLISH_YML)
        text = job_text("upload", workflow)
        self.assertIn("CARGO_REGISTRY_TOKEN=", text)
        self.assertNotIn("CARGO_REGISTRIES_CRATES_IO_TOKEN", text)

    def test_trusted_token_output_wired_to_registry_token(self):
        # The OIDC action only exposes `token` as a step output while
        # cargo reads CARGO_REGISTRY_TOKEN, so the upload job must
        # bridge the two ("no token found", publish run 37308096794).
        # The bridge must be trusted-gated so it cannot clobber the
        # bootstrap export with an empty value in bootstrap mode.
        workflow = load_workflow(PUBLISH_YML)
        job = workflow["jobs"]["upload"]
        steps = [step for step in job.get("steps", [])
                 if isinstance(step, dict)]
        auth = [step for step in steps
                if "crates-io-auth-action@" in str(step.get("uses", ""))]
        self.assertEqual(len(auth), 1)
        step_id = auth[0].get("id")
        self.assertTrue(step_id)
        bridges = [step for step in steps
                   if f"steps.{step_id}.outputs.token"
                   in str(step.get("run", ""))]
        self.assertEqual(len(bridges), 1)
        self.assertIn("CARGO_REGISTRY_TOKEN=", bridges[0]["run"])
        self.assertIn("mode == 'trusted'", str(bridges[0].get("if", "")))
        order = step_names(job)
        self.assertLess(order.index(bridges[0]["name"]),
                        order.index("Publish bounded selection to crates.io"))

    def test_no_credentials_in_logged_artifacts(self):
        workflow = load_workflow(PUBLISH_YML)
        text = job_text("upload", workflow)
        self.assertNotIn("::add-mask", text)
        for block in run_blocks(workflow["jobs"]["upload"]):
            self.assertNotIn("echo $CARGO_REGISTRY", block)
            self.assertNotIn("echo ${CARGO_REGISTRY", block)

    def test_post_upload_verify_is_read_only(self):
        workflow = load_workflow(PUBLISH_YML)
        job = workflow["jobs"]["verify"]
        self.assertNotIn("environment", job)
        text = job_text("verify", workflow)
        self.assertIn("registry-verify", text)
        self.assertIn("registry-consumer", text)

    def test_release_dispatched_only_on_explicit_complete_success(self):
        workflow = load_workflow(PUBLISH_YML)
        job = workflow["jobs"]["dispatch-release"]
        self.assertIn("complete", job.get("if", ""))
        self.assertIn("verify", job.get("needs", []))
        self.assertIn("preflight", job.get("needs", []))
        steps = [step for step in job.get("steps", [])
                 if isinstance(step, dict)]
        dispatch = [step for step in steps
                    if step.get("name") == "Dispatch release from the published tag"]
        self.assertEqual(len(dispatch), 1)
        # Values flow through the environment (literal) into quoted
        # variable use — never interpolated into the command, where
        # $, backticks, or & in a value would expand on the runner.
        env = dispatch[0].get("env", {})
        self.assertIn("needs.preflight.outputs.tag", str(env.get("REC_TAG", "")))
        self.assertIn("github.run_id", str(env.get("REC_RUN_ID", "")))
        self.assertIn("github.repository", str(env.get("REC_REPO", "")))
        run = dispatch[0].get("run", "")
        self.assertIn("gh workflow run release.yml", run)
        self.assertNotIn("${{", run)
        self.assertNotIn("QUAL_", str(env))
        for snippet in ('--ref "$REC_TAG"', '-R "$REC_REPO"',
                        '-f tag="$REC_TAG"',
                        '-f candidate_run_id="$REC_RUN_ID"'):
            with self.subTest(snippet=snippet):
                self.assertIn(snippet, run)
        self.assertNotIn("qualification-", run)
        permissions = job.get("permissions", {})
        self.assertEqual(permissions.get("actions"), "write")
        self.assertNotEqual(permissions.get("id-token"), "write")

    def test_dispatch_inputs_artifact_records_recovery_command(self):
        # A failed release must be recoverable without log-diving
        # for its inputs: the dispatch-release job records the
        # exact fresh-dispatch command as an artifact (see
        # doc/release/recovery.md). It targets main by design (a
        # post-tag workflow fix needs a fresh dispatch), so the
        # recorded command must pin --ref main, not the tag. The
        # record/upload steps run BEFORE the dispatch so a dispatch
        # failure still leaves the artifact behind.
        workflow = load_workflow(PUBLISH_YML)
        job = workflow["jobs"]["dispatch-release"]
        steps = [step for step in job.get("steps", [])
                 if isinstance(step, dict)]
        records = [step for step in steps
                   if step.get("name") == "Record recovery dispatch inputs"]
        self.assertEqual(len(records), 1)
        # Values flow through the environment (literal) and are
        # single-quote-escaped into the generated script — never
        # interpolated, where $, backticks, or quotes in a value
        # would execute at record or replay time.
        env = records[0].get("env", {})
        self.assertIn("needs.preflight.outputs.tag", str(env.get("REC_TAG", "")))
        self.assertIn("github.run_id", str(env.get("REC_RUN_ID", "")))
        self.assertIn("github.repository", str(env.get("REC_REPO", "")))
        script = records[0].get("run", "")
        self.assertNotIn("${{", script)
        self.assertNotIn("QUAL_", script)
        self.assertIn("gh workflow run release.yml", script)
        self.assertIn("--ref main", script)
        self.assertIn("sq()", script)
        for var in ("REC_TAG", "REC_RUN_ID", "REC_REPO"):
            with self.subTest(var=var):
                self.assertIn(f'"$(sq "${var}")"', script)
        uploads = [step for step in steps
                   if "actions/upload-artifact@"
                   in str(step.get("uses", ""))]
        self.assertEqual(len(uploads), 1)
        with_ = uploads[0].get("with", {})
        name = str(with_.get("name", ""))
        self.assertTrue(name.startswith("dispatch-inputs-"))
        # Run- and attempt-scoped: a job retry must not collide
        # with an earlier attempt's artifact (overwrite is false).
        self.assertRegex(name, r"\$\{{\s*github\.run_id\s*\}\}")
        self.assertRegex(name, r"\$\{{\s*github\.run_attempt\s*\}\}")
        self.assertEqual(with_.get("path"),
                         "dispatch-inputs/dispatch-release.sh")
        order = step_names(job)
        dispatch = "Dispatch release from the published tag"
        self.assertLess(order.index(records[0]["name"]),
                        order.index(uploads[0]["name"]))
        self.assertLess(order.index(uploads[0]["name"]),
                        order.index(dispatch))

    def run_step_with_stub_gh(self, block, values):
        # Run a dispatch-job run block with REC_* values supplied via
        # the environment (as GitHub does) and a stub gh on PATH;
        # returns the stub's argv log plus the temp dir (for pwn
        # checks). Values this hostile must survive verbatim.
        tmp = Path(tempfile.mkdtemp(prefix="dispatch-inputs-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        bindir = tmp / "bin"
        bindir.mkdir()
        gh = bindir / "gh"
        gh.write_text("#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" >\"$GH_ARGS_LOG\"\n",
                      encoding="utf-8")
        gh.chmod(0o755)
        script = tmp / "step.sh"
        script.write_text(block, encoding="utf-8")
        env = dict(os.environ)
        env.update(values)
        env.update({
            "PATH": f"{bindir}{os.pathsep}{env.get('PATH', '')}",
            "GH_ARGS_LOG": str(tmp / "gh-args.log"),
        })
        proc = subprocess.run(["bash", str(script)], cwd=tmp, env=env,
                              text=True, capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        log = tmp / "gh-args.log"
        argv = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        return argv, tmp

    def hostile_values(self, tmp_name="pwned"):
        # $(), backticks, quotes, $, & and spaces: every shell
        # metacharacter class that double-quoted interpolation
        # would execute or mangle.
        return {
            "REC_TAG": ("v9.9.9$(touch "
                        f"{tmp_name})&`id`'q"),
            "REC_REPO": "owner/repo",
            "REC_RUN_ID": "123&touch $(id)",
        }

    @unittest.skipUnless(shutil.which("bash"), "bash is required to replay the record step")
    def test_recorded_command_executes_with_exact_arguments(self):
        # Replay the record step with hostile values, then run the
        # generated script against a stub gh: every value must
        # arrive verbatim, and nothing may execute.
        workflow = load_workflow(PUBLISH_YML)
        job = workflow["jobs"]["dispatch-release"]
        records = [step for step in job.get("steps", [])
                   if isinstance(step, dict)
                   and step.get("name") == "Record recovery dispatch inputs"]
        self.assertEqual(len(records), 1)
        block = records[0]["run"]
        self.assertNotIn("${{", block)
        tmp = Path(tempfile.mkdtemp(prefix="dispatch-record-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        values = self.hostile_values(str(tmp / "pwned"))
        bindir = tmp / "bin"
        bindir.mkdir()
        gh = bindir / "gh"
        gh.write_text("#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" >\"$GH_ARGS_LOG\"\n",
                      encoding="utf-8")
        gh.chmod(0o755)
        record = tmp / "record.sh"
        record.write_text(block, encoding="utf-8")
        env = dict(os.environ)
        env.update(values)
        env.update({
            "PATH": f"{bindir}{os.pathsep}{env.get('PATH', '')}",
            "GH_ARGS_LOG": str(tmp / "gh-args.log"),
        })
        replay = subprocess.run(["bash", str(record)], cwd=tmp, env=env,
                                text=True, capture_output=True, timeout=60)
        self.assertEqual(replay.returncode, 0, replay.stderr)
        rendered = tmp / "dispatch-inputs" / "dispatch-release.sh"
        self.assertTrue(rendered.exists())
        run = subprocess.run(["bash", str(rendered)], cwd=tmp, env=env,
                             text=True, capture_output=True, timeout=60)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual((tmp / "gh-args.log").read_text(encoding="utf-8").splitlines(),
                         ["workflow", "run", "release.yml", "--ref", "main",
                          "-R", values["REC_REPO"], "-f", f"tag={values['REC_TAG']}",
                          "-f", f"candidate_run_id={values['REC_RUN_ID']}"])
        self.assertFalse((tmp / "pwned").exists(),
                         "command substitution in a value must not execute")

    @unittest.skipUnless(shutil.which("bash"), "bash is required to replay the dispatch step")
    def test_live_dispatch_passes_values_verbatim(self):
        # The live dispatch runs gh for real; replay it against a
        # stub with hostile values to prove quoted variable use
        # carries them exactly and executes nothing.
        workflow = load_workflow(PUBLISH_YML)
        job = workflow["jobs"]["dispatch-release"]
        dispatch = [step for step in job.get("steps", [])
                    if isinstance(step, dict)
                    and step.get("name") == "Dispatch release from the published tag"]
        self.assertEqual(len(dispatch), 1)
        block = dispatch[0]["run"]
        self.assertNotIn("${{", block)
        tmp = Path(tempfile.mkdtemp(prefix="dispatch-live-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        values = self.hostile_values(str(tmp / "pwned"))
        argv, _ = self.run_step_with_stub_gh(block, values)
        self.assertEqual(argv,
                         ["workflow", "run", "release.yml", "--ref", values["REC_TAG"],
                          "-R", values["REC_REPO"], "-f", f"tag={values['REC_TAG']}",
                          "-f", f"candidate_run_id={values['REC_RUN_ID']}"])
        self.assertFalse((tmp / "pwned").exists(),
                         "command substitution in a value must not execute")

    def test_individual_recovery_prints_full_follow_up_command(self):
        workflow = load_workflow(PUBLISH_YML)
        text = job_text("upload", workflow)
        self.assertIn("gh workflow run", text)
        self.assertIn("publish.yml", text)

    def test_publish_order_matches_dependency_order(self):
        from release.package_model import PACKAGES
        workflow = load_workflow(PUBLISH_YML)
        order = workflow["jobs"]["upload"]["env"]["PUBLISH_ORDER"]
        self.assertEqual(order.split(), [name for name, _ in PACKAGES])


class PublishCandidateResolutionTests(unittest.TestCase):
    """The candidate job must consume the CI-built archives from the
    green CI run on the tag, not from its own run.

    Reusable calls never schedule here, so CI and publish are always
    separate runs: downloading ``ci-candidate-<own sha>-<own run id>``
    fails with "artifact not found". The job resolves the newest
    completed green CI run on the tag commit, downloads that exact
    artifact cross-run, and the existing source_commit binding check
    pins it to the tag commit.
    """

    def download_step(self):
        workflow = load_workflow(PUBLISH_YML)
        steps = workflow["jobs"]["candidate"]["steps"]
        matches = [step for step in steps
                   if step.get("name") == "Download CI candidate archives"]
        self.assertEqual(len(matches), 1)
        return matches[0]

    def test_candidate_resolves_newest_green_ci_run(self):
        workflow = load_workflow(PUBLISH_YML)
        runs = "\n".join(run_blocks(workflow["jobs"]["candidate"]))
        self.assertIn("actions/workflows/ci.yml/runs", runs)
        self.assertIn('conclusion == "success"', runs)
        self.assertIn("head_sha", runs)
        self.assertIn("refusing", runs)

    def test_candidate_download_uses_resolved_run_not_own(self):
        step = self.download_step()
        with_block = step.get("with", {})
        self.assertIn("run-id", with_block)
        self.assertIn("resolve-ci", str(with_block))
        name = str(with_block.get("name", ""))
        self.assertNotIn("github.run_id", name)
        self.assertNotIn("github.sha", name)

    def test_candidate_download_uses_exact_resolved_artifact(self):
        step = self.download_step()
        with_block = step.get("with", {})
        self.assertEqual(with_block.get("name"),
                         "${{ steps.resolve-ci.outputs.artifact }}")
        self.assertEqual(with_block.get("run-id"),
                         "${{ steps.resolve-ci.outputs.run_id }}")

    def test_candidate_resolves_actual_artifact_from_run(self):
        # Partial CI re-runs bump the run attempt without uploading,
        # so the name must come from the run's artifact list (newest
        # non-expired match), never synthesized from an attempt.
        workflow = load_workflow(PUBLISH_YML)
        runs = "\n".join(run_blocks(workflow["jobs"]["candidate"]))
        self.assertIn("/artifacts", runs)
        self.assertIn("expired == false", runs)
        self.assertIn("sort_by", runs)
        self.assertNotIn("run_attempt", runs)

    def test_candidate_download_passes_token_for_cross_run(self):
        step = self.download_step()
        with_block = step.get("with", {})
        self.assertIn("GITHUB_TOKEN", str(with_block.get("github-token", "")))

    def test_artifact_chain_holds_actions_permissions(self):
        # Top-level permissions are contents:read only, so every job
        # touching artifacts needs its own actions scope: candidate
        # downloads cross-run and uploads the immutable artifact,
        # upload downloads the pre-auth set and retains evidence,
        # verify downloads the pre-auth set read-only.
        workflow = load_workflow(PUBLISH_YML)
        candidate = workflow["jobs"]["candidate"].get("permissions", {})
        self.assertEqual(candidate.get("contents"), "read")
        self.assertEqual(candidate.get("actions"), "write")
        upload = workflow["jobs"]["upload"].get("permissions", {})
        self.assertEqual(upload.get("id-token"), "write")
        self.assertEqual(upload.get("actions"), "write")
        verify = workflow["jobs"]["verify"].get("permissions", {})
        self.assertEqual(verify.get("contents"), "read")
        self.assertEqual(verify.get("actions"), "read")


class PublishTagCheckoutTests(unittest.TestCase):
    """Every publish job that inspects the release must see the tag
    tree with a clean worktree.

    ``archives`` compares bytes and VCS provenance against checkout
    HEAD and refuses on any tracked or untracked change; the upload
    preflight recheck demands the same clean tree, and the verify
    consumer pins externals to the checkout's Cargo.lock. Downloading
    artifacts into the checkout, or checking out main, fails these
    gates (run 36412429362).
    """

    def checkout_steps(self, job_id):
        workflow = load_workflow(PUBLISH_YML)
        return [step for step in workflow["jobs"][job_id]["steps"]
                if "actions/checkout@" in str(step.get("uses", ""))]

    def test_candidate_and_verify_check_out_tag_commit(self):
        for job_id in ("candidate", "verify"):
            with self.subTest(job=job_id):
                checkouts = self.checkout_steps(job_id)
                self.assertEqual(len(checkouts), 1)
                ref = str(checkouts[0].get("with", {}).get("ref", ""))
                self.assertIn("preflight.outputs.tag_commit", ref)

    def test_upload_checks_out_tag(self):
        checkouts = self.checkout_steps("upload")
        self.assertEqual(len(checkouts), 1)
        ref = str(checkouts[0].get("with", {}).get("ref", ""))
        self.assertIn("preflight.outputs.tag", ref)

    def test_package_dirs_live_outside_repo(self):
        workflow = load_workflow(PUBLISH_YML)
        for job_id in ("candidate", "upload", "verify"):
            with self.subTest(job=job_id):
                self.assertIn("runner.temp", job_text(job_id, workflow))
        self.assertNotIn("path: ci-candidate/",
                         job_text("candidate", workflow))
        self.assertNotIn("path: preauth/", job_text("upload", workflow))
        self.assertNotIn("mkdir -p fresh", job_text("upload", workflow))

    def test_verify_consumes_candidate_output_name(self):
        workflow = load_workflow(PUBLISH_YML)
        job = workflow["jobs"]["verify"]
        self.assertIn("candidate", job.get("needs", []))
        steps = [step for step in job["steps"]
                 if step.get("name") == "Download immutable pre-auth candidate"]
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0].get("with", {}).get("name"),
                         "${{ needs.candidate.outputs.artifact }}")


class ReleaseTriggerTests(unittest.TestCase):
    def test_release_is_reusable_plus_manual_retry(self):
        workflow = load_workflow(RELEASE_YML)
        triggers = workflow_triggers(workflow)
        self.assertIn("workflow_call", triggers)
        self.assertIn("workflow_dispatch", triggers)
        inputs = triggers["workflow_dispatch"].get("inputs", {})
        self.assertEqual(set(inputs), {"tag", "candidate_run_id"})
        call_inputs = triggers["workflow_call"].get("inputs", {})
        self.assertEqual(set(call_inputs), {"tag", "candidate_run_id"})

    def test_no_tag_push_workspace_builds(self):
        workflow = load_workflow(RELEASE_YML)
        triggers = workflow_triggers(workflow)
        self.assertNotIn("push", triggers)
        text = RELEASE_YML.read_text(encoding="utf-8")
        self.assertNotIn("release-dry-run.sh", text)
        self.assertNotIn("release-windows.sh", text)
        self.assertNotIn("target/release/", text)

    def test_sc2034_unused_version_fixed(self):
        import re
        workflow = load_workflow(RELEASE_YML)
        for job_id, job in workflow["jobs"].items():
            for block in run_blocks(job):
                assigned = re.findall(r"(?m)^\s*VERSION=", block)
                used = re.search(r"\$VERSION|\$\{VERSION", block)
                with self.subTest(job=job_id):
                    if assigned:
                        self.assertIsNotNone(
                            used, f"VERSION assigned but unused in {job_id}")


class ReleaseRecoveryTests(unittest.TestCase):
    def test_recovery_validates_run_identity(self):
        workflow = load_workflow(RELEASE_YML)
        text = job_text("recover", workflow)
        self.assertIn(PUBLISH_WORKFLOW_PATH, text)
        self.assertIn("workflow_dispatch", text)
        self.assertIn("candidate_run_id", text)

    def test_recovery_passes_run_head_as_compat(self):
        # The publish run is dispatched from main (the tag's frozen
        # workflow predates fixes); its head names the workflow
        # version, never the tag commit. Gating on head == tag commit
        # refuses every main-dispatched run (36424073373), but
        # pre-fix tag scripts require the flag — so the workflow
        # passes the run's own head (tautology for old scripts,
        # ignored by new ones). Tag binding comes from the
        # exact-name candidate artifact selection instead.
        workflow = load_workflow(RELEASE_YML)
        runs = "\n".join(run_blocks(workflow["jobs"]["recover"]))
        self.assertIn("--head-sha", runs)
        self.assertIn(".runs[0].head_sha", runs)
        self.assertNotIn('--head-sha "$TAG_COMMIT"', runs)

    def test_registry_recheck_checks_out_tag(self):
        # registry-consumer pins externals to the checkout's
        # Cargo.lock, which must be the release's lock.
        workflow = load_workflow(RELEASE_YML)
        steps = workflow["jobs"]["registry-recheck"]["steps"]
        checkouts = [step for step in steps
                     if "actions/checkout@" in str(step.get("uses", ""))]
        self.assertEqual(len(checkouts), 1)
        self.assertIn("inputs.tag",
                      str(checkouts[0].get("with", {}).get("ref", "")))

    def test_recovery_permissions_are_read_only(self):
        workflow = load_workflow(RELEASE_YML)
        permissions = workflow["jobs"]["recover"].get("permissions", {})
        self.assertEqual(permissions.get("actions"), "read")
        self.assertIn(permissions.get("contents"), (None, "read"))
        for scope, access in permissions.items():
            with self.subTest(scope=scope):
                self.assertNotEqual(access, "write")

    def test_recovery_rechecks_source_and_binding(self):
        workflow = load_workflow(RELEASE_YML)
        text = job_text("recover", workflow)
        for needle in ("verify-release-subject.sh", "verify-quality-receipt.sh",
                       "preflight", "tag-evidence", "evidence-select"):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)
        self.assertNotIn("qualification", text)

    def test_registry_rechecked_before_binaries(self):
        workflow = load_workflow(RELEASE_YML)
        jobs = workflow["jobs"]
        self.assertIn("registry-recheck", jobs)
        text = job_text("registry-recheck", workflow)
        self.assertIn("registry-verify", text)
        self.assertIn("registry-consumer", text)
        for job_id in ("binary-linux", "binary-windows"):
            with self.subTest(job=job_id):
                self.assertIn("registry-recheck", jobs[job_id]["needs"])

    def test_recovery_doc_matches_dispatch_inputs(self):
        # doc/release/recovery.md is the runbook for re-dispatching
        # release.yml by hand; its example commands must name exactly
        # the current workflow_dispatch inputs (derived from the
        # workflow itself) or a copy-pasted retry fails
        # required-input validation. Either side drifting fails
        # the sync.
        workflow = load_workflow(RELEASE_YML)
        triggers = workflow_triggers(workflow)
        inputs = set(triggers["workflow_dispatch"].get("inputs", {}))
        self.assertTrue(inputs)
        text = (ROOT / "doc" / "release" / "recovery.md").read_text(
            encoding="utf-8")
        flags = set(re.findall(r"-f ([A-Za-z0-9_-]+)=", text))
        self.assertEqual(flags, inputs)

    def test_recovery_recap_matches_dispatch_inputs(self):
        # The Pipeline recap names the manual release.yml dispatch
        # inputs in prose; that list must equal exactly the current
        # workflow_dispatch inputs (derived from the workflow
        # itself), or the recap contradicts the "exactly eight"
        # rule two paragraphs down.
        workflow = load_workflow(RELEASE_YML)
        triggers = workflow_triggers(workflow)
        inputs = set(triggers["workflow_dispatch"].get("inputs", {}))
        self.assertTrue(inputs)
        text = (ROOT / "doc" / "release" / "recovery.md").read_text(
            encoding="utf-8")
        recap = text.split("## Pipeline recap", 1)[1].split("## ", 1)[0]
        match = re.search(r"manual `release\.yml` dispatch \(([^)]*)\)", recap)
        self.assertIsNotNone(match, "recap must name the dispatch inputs")
        named = set(re.findall(r"`([A-Za-z0-9_-]+)`", match.group(1)))
        self.assertEqual(named, inputs)

    def test_recovery_fallback_names_failed_run_evidence(self):
        # The pre-artifact fallback must name a real retrieval path.
        # There is no "dispatch record": the recover job persists
        # exactly one artifact (release-evidence-<run id>, holding
        # the downloaded candidate binding) and echoes none of the
        # dispatch values, so the failed run's own release-evidence
        # artifact is the fallback source.
        workflow = load_workflow(RELEASE_YML)
        recover = job_text("recover", workflow)
        self.assertEqual(recover.count("upload-artifact"), 1)
        self.assertIn("release-evidence-", recover)
        self.assertIn("recovered/", recover)
        echoed = [line for block in run_blocks(workflow["jobs"]["recover"])
                  for line in block.splitlines()
                  if "echo" in line
                  and ("CANDIDATE_RUN_ID" in line or "QUALIFICATION_" in line)]
        self.assertEqual(echoed, [])
        doc = (ROOT / "doc" / "release" / "recovery.md").read_text(
            encoding="utf-8")
        self.assertIn("release-evidence-", doc)
        self.assertNotIn("qualification-binding.json", doc)
        self.assertNotIn("dispatch record", doc)

    def test_publishing_guide_links_release_recovery_runbook(self):
        # recovery.md must be reachable from the release docs, not
        # an orphan: the crates.io guide (the normal-pipeline
        # companion recovery.md itself cites) links it.
        self.assertIn("recovery.md", GUIDE.read_text(encoding="utf-8"))

    def test_binary_jobs_use_registry_source_only(self):
        workflow = load_workflow(RELEASE_YML)
        for job_id in ("binary-linux", "binary-windows"):
            # Assert on raw run text: safe_dump re-wraps long scalars.
            runs = "\n".join(run_blocks(workflow["jobs"][job_id]))
            with self.subTest(job=job_id):
                self.assertIn("--source registry", runs)
                self.assertNotIn("--source archive", runs)
                self.assertIn("notices", runs)
                self.assertIn("bundle", runs)

    @unittest.skipUnless(shutil.which("jq"), "jq is required to execute the pin step")
    def test_binary_jobs_pin_only_legacy_inputs(self):
        # Current scripts record archives_dir themselves, but same-tag
        # retries of older tags (e.g. v0.2.0) execute that tag's
        # producer, which records only the candidate dir. The pin
        # stays as a legacy-only compat step: it must rewrite
        # package_dir only when archives_dir is absent. Substring
        # shape first, then real execution of the extracted step
        # against both fixture shapes.
        workflow = load_workflow(RELEASE_YML)
        for job_id in ("binary-linux", "binary-windows"):
            job = workflow["jobs"][job_id]
            names = step_names(job)
            build = [i for i, name in enumerate(names)
                     if "Registry-mode binary build" in name]
            pin = [i for i, name in enumerate(names)
                   if "verified registry archives" in name]
            notices = [i for i, name in enumerate(names)
                       if name == "Notices + bundle"]
            with self.subTest(job=job_id):
                self.assertEqual(len(build), 1)
                self.assertEqual(len(pin), 1)
                self.assertEqual(len(notices), 1)
                self.assertEqual(pin[0], build[0] + 1)
                self.assertEqual(notices[0], pin[0] + 1)
                run = str(job["steps"][pin[0]].get("run", ""))
                self.assertIn("jq -e '.archives_dir'", run)
                self.assertIn("build-inputs.pinned.json", run)
                self.assertIn(".package_dir", run)
                lane = "release-linux" if "release-linux" in run else "release-windows"
                with tempfile.TemporaryDirectory() as temp:
                    out = Path(temp) / lane / "output"
                    (out / "verified-archives").mkdir(parents=True)
                    script = run.replace("${{ runner.temp }}", temp)
                    legacy = {"format_version": 1, "package_dir": "/candidate"}
                    current = {"format_version": 1, "package_dir": "/candidate",
                               "archives_dir": str(out / "verified-archives")}
                    for fixture, payload, pinned in (("legacy", legacy, True),
                                                     ("current", current, False)):
                        with self.subTest(fixture=fixture):
                            target = out / "build-inputs.json"
                            target.write_text(json.dumps(payload))
                            before = target.read_bytes()
                            result = subprocess.run(["bash", "-euc", script],
                                                    capture_output=True, text=True)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            if pinned:
                                after = json.loads(target.read_text())
                                self.assertEqual(after["package_dir"],
                                                 str(out / "verified-archives"))
                            else:
                                self.assertEqual(target.read_bytes(), before)

    def test_binary_jobs_have_no_registry_token_or_oidc(self):
        workflow = load_workflow(RELEASE_YML)
        for job_id in ("binary-linux", "binary-windows", "binary-macos"):
            job = workflow["jobs"][job_id]
            permissions = job.get("permissions", {})
            text = job_text(job_id, workflow)
            with self.subTest(job=job_id):
                self.assertNotEqual(permissions.get("id-token"), "write")
                self.assertNotEqual(permissions.get("attestations"), "write")
                self.assertNotIn("CARGO_REGISTRY", text)
                self.assertNotIn("crates-io-auth-action", text)

    def test_signing_capability_scoped_to_publish_job_only(self):
        # Only the protected publish job may mint Sigstore
        # certificates or persist attestations; every other
        # release.yml job stays OIDC-free.
        workflow = load_workflow(RELEASE_YML)
        for scope in ("id-token", "attestations"):
            with self.subTest(scope=scope):
                scoped = [job_id for job_id, job
                          in workflow["jobs"].items()
                          if job.get("permissions", {}).get(scope)
                          == "write"]
                self.assertEqual(scoped, ["publish"])

    def test_publish_signing_boundary_is_exact(self):
        workflow = load_workflow(RELEASE_YML)
        permissions = workflow["jobs"]["publish"].get("permissions", {})
        self.assertEqual(permissions.get("contents"), "write")
        self.assertEqual(permissions.get("id-token"), "write")
        self.assertEqual(permissions.get("attestations"), "write")
        for scope, access in permissions.items():
            with self.subTest(scope=scope):
                if scope not in ("contents", "id-token", "attestations"):
                    self.assertNotEqual(access, "write")

    def test_bundles_attested_after_compare_before_upload(self):
        # The publish job attests the explicit prepared bundles —
        # including identical retained ones, which stage/ omits on
        # retries — after the compare gate and before the upload.
        # The predicate binds tag, tag commit, and the candidate
        # run; stock build provenance would mislead (binaries come
        # from registry archives, and this workflow may run from
        # main).
        workflow = load_workflow(RELEASE_YML)
        job = workflow["jobs"]["publish"]
        steps = [step for step in job.get("steps", [])
                 if isinstance(step, dict)]
        by_id = {step.get("id", ""): step for step in steps}
        self.assertIn("compare", by_id)
        self.assertIn("predicate", by_id)
        predicate = by_id["predicate"]
        # Ungated: attestation follows successful comparison, not
        # missing uploads — a complete pre-attestation release must
        # still acquire its attestations on a zero-add re-run.
        self.assertNotIn("if", predicate)
        block = predicate.get("run", "")
        self.assertNotIn("qualification", block)
        self.assertIn("TAG_COMMIT", block)
        self.assertIn("CANDIDATE_RUN_ID", block)
        self.assertIn("prepared/*.tar.gz", block)
        self.assertIn("prepared/*.zip", block)
        self.assertIn("attest/release-binding.json", block)
        self.assertIn("subjects", block)
        attests = [step for step in steps
                   if str(step.get("uses", "")).startswith("actions/attest@")]
        self.assertEqual(len(attests), 1)
        attest = attests[0]
        self.assertEqual(attest["uses"], f"actions/attest@{ATTEST_PIN}")
        self.assertNotIn("if", attest)
        with_ = attest.get("with", {})
        self.assertIn("steps.predicate.outputs.subjects",
                      str(with_.get("subject-path", "")))
        self.assertEqual(with_.get("predicate-type"), ATTEST_PREDICATE)
        self.assertEqual(with_.get("predicate-path"),
                         "attest/release-binding.json")
        order = [step.get("name", step.get("id", "")) for step in steps]
        compare_at = order.index("Compare prepared assets with the release")
        uploads = [step for step in steps
                   if "scripts/release-upload.sh" in str(step.get("run", ""))]
        self.assertEqual(len(uploads), 1)
        upload_at = steps.index(uploads[0])
        self.assertLess(compare_at, steps.index(predicate))
        self.assertLess(steps.index(predicate), steps.index(attest))
        self.assertLess(steps.index(attest), upload_at)

    def test_unreadable_release_is_not_treated_as_empty(self):
        # An empty asset list means "nothing published yet", so an API or
        # auth error must not look like one: it would skip the comparison
        # that keeps published bytes from being replaced.
        steps = load_workflow(RELEASE_YML)["jobs"]["publish"]["steps"]
        (block,) = [step["run"] for step in steps
                    if step.get("name") == "Compare prepared assets with the release"]
        listing = block[:block.index("python3 -")]

        def replay(message, code):
            with tempfile.TemporaryDirectory(prefix="release-view-") as temp:
                gh = Path(temp) / "gh"
                gh.write_text(f"#!/bin/sh\necho '{message}' >&2\nexit {code}\n",
                              encoding="utf-8")
                gh.chmod(0o755)
                return subprocess.run(
                    ["bash", "-c", listing], cwd=temp, text=True,
                    capture_output=True, timeout=60,
                    env={**os.environ, "RELEASE_TAG": "v9.9.9",
                         "PATH": f"{temp}{os.pathsep}{os.environ['PATH']}"})

        self.assertEqual(replay("release not found", 1).returncode, 0)
        for message in ("HTTP 502: Bad Gateway", "HTTP 401: Bad credentials"):
            with self.subTest(message=message):
                result = replay(message, 1)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_attestation_verify_command_documented(self):
        text = GUIDE.read_text(encoding="utf-8")
        self.assertIn(ATTEST_PREDICATE, text)
        self.assertIn("gh attestation verify", text)
        self.assertIn("--signer-workflow", text)

    @unittest.skipUnless(shutil.which("bash"), "bash is required to replay the predicate step")
    def test_predicate_step_emits_binding_and_subjects(self):
        # Replay the predicate step against fixture bundles: the
        # emitted predicate must bind tag, tag commit, and the
        # candidate run, and the subjects output must list every
        # prepared bundle.
        workflow = load_workflow(RELEASE_YML)
        job = workflow["jobs"]["publish"]
        predicates = [step for step in job.get("steps", [])
                      if isinstance(step, dict)
                      and step.get("id") == "predicate"]
        self.assertEqual(len(predicates), 1)
        step_env = predicates[0].get("env", {})
        self.assertIn("needs.recover.outputs.tag_commit",
                      str(step_env.get("TAG_COMMIT", "")))
        self.assertIn("inputs.candidate_run_id",
                      str(step_env.get("CANDIDATE_RUN_ID", "")))
        block = predicates[0]["run"]
        self.assertIn("${{ github.repository }}", block)
        block = block.replace("${{ github.repository }}", "owner/repo")
        tmp = Path(tempfile.mkdtemp(prefix="predicate-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "prepared").mkdir()
        (tmp / "prepared" / "b.zip").write_text("zip", encoding="utf-8")
        (tmp / "prepared" / "a.tar.gz").write_text("tar", encoding="utf-8")
        script = tmp / "predicate.sh"
        script.write_text(block, encoding="utf-8")
        env = dict(os.environ)
        env.update({"RELEASE_TAG": "v9.9.9",
                    "TAG_COMMIT": "c" * 40,
                    "CANDIDATE_RUN_ID": "123",
                    "GITHUB_OUTPUT": str(tmp / "outputs.txt")})
        proc = subprocess.run(["bash", str(script)], cwd=tmp, env=env,
                              text=True, capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        predicate = json.loads(
            (tmp / "attest" / "release-binding.json").read_text(encoding="utf-8"))
        self.assertEqual(predicate, {
            "tag": "v9.9.9",
            "repository": "owner/repo",
            "tag_commit": "c" * 40,
            "candidate_run_id": "123",
            "built_from": "registry",
        })
        outputs = (tmp / "outputs.txt").read_text(encoding="utf-8")
        self.assertIn("subjects<<SUBJECTS_EOF\n"
                      "prepared/a.tar.gz\nprepared/b.zip\n"
                      "SUBJECTS_EOF\n", outputs)

    @unittest.skipUnless(shutil.which("bash"), "bash is required to replay the predicate step")
    def test_predicate_step_refuses_empty_prepared(self):
        workflow = load_workflow(RELEASE_YML)
        job = workflow["jobs"]["publish"]
        predicates = [step for step in job.get("steps", [])
                      if isinstance(step, dict)
                      and step.get("id") == "predicate"]
        block = predicates[0]["run"].replace("${{ github.repository }}",
                                             "owner/repo")
        tmp = Path(tempfile.mkdtemp(prefix="predicate-empty-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "prepared").mkdir()
        script = tmp / "predicate.sh"
        script.write_text(block, encoding="utf-8")
        env = dict(os.environ)
        env.update({"RELEASE_TAG": "v9.9.9",
                    "TAG_COMMIT": "c" * 40,
                    "CANDIDATE_RUN_ID": "123",
                    "GITHUB_OUTPUT": str(tmp / "outputs.txt")})
        proc = subprocess.run(["bash", str(script)], cwd=tmp, env=env,
                              text=True, capture_output=True, timeout=60)
        self.assertNotEqual(proc.returncode, 0)

    def test_native_smokes_run_before_publication(self):
        workflow = load_workflow(RELEASE_YML)
        jobs = workflow["jobs"]
        for job_id in ("smoke-linux", "smoke-windows"):
            with self.subTest(job=job_id):
                self.assertIn(job_id, jobs)
        text = job_text("smoke-linux", workflow)
        self.assertIn("ci-package-smoke.py", text)
        self.assertIn("linux-bundle", text)
        self.assertIn("windows-bundle", job_text("smoke-windows", workflow))
        publish_needs = jobs["publish"].get("needs", [])
        self.assertIn("smoke-linux", publish_needs)
        self.assertIn("smoke-windows", publish_needs)

    def test_user_selections_not_interpolated_into_shell(self):
        workflow = load_workflow(RELEASE_YML)
        for job_id, job in workflow["jobs"].items():
            for block in run_blocks(job):
                with self.subTest(job=job_id):
                    self.assertNotIn("${{ inputs.", block)
                    self.assertNotIn("github.event.inputs", block)

    def test_real_jobs_have_timeouts(self):
        workflow = load_workflow(RELEASE_YML)
        for job_id, job in workflow["jobs"].items():
            if "uses" in job:
                continue
            with self.subTest(job=job_id):
                self.assertIn("timeout-minutes", job)


class ReleasePublicationTests(unittest.TestCase):
    def test_final_publication_is_unprotected_write_only(self):
        workflow = load_workflow(RELEASE_YML)
        job = workflow["jobs"]["publish"]
        self.assertIsNone(job.get("environment"))
        self.assertEqual(job.get("permissions", {}).get("contents"), "write")
        writers = [job_id for job_id, other in workflow["jobs"].items()
                   if other.get("permissions", {}).get("contents") == "write"]
        self.assertEqual(writers, ["publish"])

    def test_single_combined_asset_path_with_exact_tag(self):
        workflow = load_workflow(RELEASE_YML)
        text = job_text("publish", workflow)
        self.assertEqual(
            text.count("run: .release-uploader/scripts/release-upload.sh"), 1)
        self.assertIn("RELEASE_TAG", text)

    def test_uploader_comes_from_workflow_ref_not_tag(self):
        # The publish job checks out the release TAG for notes, but the tag
        # predates scripts/release-upload.sh, so the script must be fetched
        # from the workflow ref into a side directory (v0.2.2's dispatch
        # failed with 127 without this).
        workflow = load_workflow(RELEASE_YML)
        text = job_text("publish", workflow)
        self.assertIn("sparse-checkout", text)
        self.assertIn("scripts/release-upload.sh", text)
        self.assertIn("github.sha", text)

    def test_manifest_check_comes_from_workflow_ref_not_tag(self):
        # The manifest-compatibility check must run from the workflow-ref
        # side checkout: a pre-0.3.1 tag's own scripts lack the
        # `manifest-compatible` command, so invoking the tag checkout's
        # copy would fail the retry with `invalid choice`.
        workflow = load_workflow(RELEASE_YML)
        text = job_text("publish", workflow)
        self.assertIn("scripts/release_checks.py", text)
        self.assertIn(
            ".release-uploader/scripts/release_checks.py", text)
        self.assertNotIn("python3 scripts/release_checks.py manifest",
                         text)

    def test_divergent_assets_refuse_before_write(self):
        workflow = load_workflow(RELEASE_YML)
        text = job_text("publish", workflow)
        self.assertIn("assets-compare", text)
        self.assertIn("manifest-compatible", text)
        self.assertLess(
            text.index("assets-compare"),
            text.index("run: .release-uploader/scripts/release-upload.sh"))
        self.assertLess(
            text.index("manifest-compatible"),
            text.index("run: .release-uploader/scripts/release-upload.sh"))

    def test_manifest_build_skips_itself(self):
        # The prepared-manifest glob must exclude its own output file: the
        # redirect creates it before the glob runs, so a self-entry hashes
        # the half-written file and can never match released bytes (this
        # wedged v0.2.2's retry with a divergent refusal). The manifest
        # file itself is compared by bytes instead.
        workflow = load_workflow(RELEASE_YML)
        text = job_text("publish", workflow)
        # NOTE: job_text is JSON-escaped, hence the backslashes.
        self.assertIn('path.name != \\"assets.json\\"', text)
        self.assertIn("existing/files/assets.json", text)

    def test_all_retained_retry_uploads_nothing(self):
        workflow = load_workflow(RELEASE_YML)
        text = job_text("publish", workflow)
        self.assertIn("add_count", text)

    def test_never_moves_tags_or_deletes_assets(self):
        text = RELEASE_YML.read_text(encoding="utf-8")
        self.assertNotIn("git tag -f", text)
        self.assertNotIn("git push --force", text)
        self.assertNotIn("delete-release", text)
        self.assertNotIn("allowUpdates: true", text)


class ReleaseTagCheckoutScriptTests(unittest.TestCase):
    """Jobs that check out the release tag must not run bare repo scripts.

    The tag predates any file added after it was cut: v0.2.2's publish
    step died with 127 on ``scripts/release-upload.sh`` for exactly this
    reason. Repo scripts in tag-checkout jobs must come through the
    ``.release-uploader/`` side checkout (workflow ref), except a pinned
    allowlist of scripts old enough to exist in every tag tree.
    """

    # Scripts predating every release tag; safe to run from a tag tree.
    TAG_TREE_SCRIPTS = ("verify-release-subject.sh", "verify-quality-receipt.sh")

    def tag_checkout_jobs(self, workflow):
        jobs = []
        for job_id, job in workflow["jobs"].items():
            if "uses" in job or "steps" not in job:
                continue
            steps = job["steps"]
            refs = [str(step.get("with", {}).get("ref", "")) for step in steps]
            if any("inputs.tag" in ref for ref in refs):
                jobs.append((job_id, steps))
        return jobs

    def test_uploader_side_checkout_is_bound(self):
        # The bare-script guard below exempts `.release-uploader/`
        # paths; this pins what that exemption resolves to, so a
        # renamed path, a tag-bound ref, or a widened sparse
        # selection fails here instead of silently reintroducing
        # the v0.2.2 exit-127 class.
        workflow = load_workflow(RELEASE_YML)
        job = workflow["jobs"]["publish"]
        steps = [step for step in job.get("steps", [])
                 if isinstance(step, dict)]
        side = [step for step in steps
                if str(step.get("with", {}).get("path", ""))
                == ".release-uploader"]
        self.assertEqual(len(side), 1)
        with_ = side[0]["with"]
        self.assertIn("github.sha", str(with_.get("ref", "")))
        self.assertIn("scripts/release-upload.sh",
                      str(with_.get("sparse-checkout", "")))
        runs = "\n".join(run_blocks(job))
        self.assertIn(".release-uploader/scripts/release-upload.sh",
                      runs)

    def test_no_bare_repo_scripts_in_tag_jobs(self):
        workflow = load_workflow(RELEASE_YML)
        jobs = self.tag_checkout_jobs(workflow)
        self.assertTrue(jobs, "expected tag-checkout jobs in release.yml")
        for job_id, steps in jobs:
            with self.subTest(job=job_id):
                for step in steps:
                    for line in str(step.get("run", "")).splitlines():
                        code = line.split("#", 1)[0]
                        for match in re.finditer(r"scripts/[\w./-]+\.sh", code):
                            prefix = code[max(0, match.start() - 18):match.start()]
                            if prefix.endswith(".release-uploader/"):
                                continue
                            name = match.group(0).rsplit("/", 1)[-1]
                            self.assertIn(
                                name, self.TAG_TREE_SCRIPTS,
                                f"{job_id}: bare {match.group(0)} may postdate "
                                "the tag; fetch it from the workflow ref")


class StagingWorkflowTests(unittest.TestCase):
    def test_staging_is_manual_main_only(self):
        workflow = load_workflow(STAGING_YML)
        triggers = workflow_triggers(workflow)
        self.assertIn("workflow_dispatch", triggers)
        self.assertNotIn("push", triggers)
        text = STAGING_YML.read_text(encoding="utf-8")
        self.assertIn("refs/heads/main", text)

    def test_staging_uses_own_environment_and_token(self):
        load_workflow(STAGING_YML)
        text = STAGING_YML.read_text(encoding="utf-8")
        self.assertIn("crates-io-staging", text)
        self.assertIn(STAGING_TOKEN, text)
        self.assertNotIn(BOOTSTRAP_TOKEN, text)

    def test_staging_token_scoped_to_upload_steps_only(self):
        """M1: the staging secret must not leak into every job step."""
        workflow = load_workflow(STAGING_YML)
        job = workflow["jobs"]["staging-upload"]
        self.assertNotIn(STAGING_TOKEN, job.get("env", {}))
        steps = {step.get("name"): step for step in job.get("steps", [])}
        for name in ("Dry-run staging publish (endpoint validation)",
                     "Publish probe to staging registry"):
            with self.subTest(step=name):
                self.assertIn(STAGING_TOKEN, steps[name].get("env", {}))

    def test_probe_job_needs_no_toolchain(self):
        """M3: probe generation is pure Python; no toolchain/protoc."""
        workflow = load_workflow(STAGING_YML)
        text = job_text("probe", workflow)
        self.assertNotIn("rust-toolchain", text)
        self.assertNotIn("setup-protoc", text)
        self.assertNotIn("mise-action", text)
        self.assertNotIn("CARGO_TARGET_DIR", text)

    def test_dry_run_precedes_real_upload(self):
        workflow = load_workflow(STAGING_YML)
        names = step_names(workflow["jobs"]["staging-upload"])
        dry = names.index("Dry-run staging publish (endpoint validation)")
        real = names.index("Publish probe to staging registry")
        self.assertLess(dry, real)

    def test_endpoint_binding_validated_before_credentials(self):
        workflow = load_workflow(STAGING_YML)
        text = job_text("staging-upload", workflow)
        self.assertIn("STAGING_OIDC_URL", text)
        self.assertIn("https://", text)

    def test_both_staging_jobs_gate_on_main(self):
        workflow = load_workflow(STAGING_YML)
        for job_id in ("probe", "staging-upload"):
            with self.subTest(job=job_id):
                self.assertIn("refs/heads/main",
                              workflow["jobs"][job_id].get("if", ""))

    def test_staging_builds_dependency_free_probe_first(self):
        workflow = load_workflow(STAGING_YML)
        jobs = workflow["jobs"]
        self.assertIn("probe", jobs)
        self.assertIn("staging-probe", job_text("probe", workflow))
        upload_needs = workflow["jobs"]["staging-upload"].get("needs", [])
        self.assertIn("probe", upload_needs)

    def test_staging_never_touches_production_registry(self):
        text = STAGING_YML.read_text(encoding="utf-8")
        self.assertNotIn("--registry crates-io", text)
        self.assertNotIn("crates-io-auth-action", text)

    def test_real_jobs_have_timeouts(self):
        workflow = load_workflow(STAGING_YML)
        for job_id, job in workflow["jobs"].items():
            if "uses" in job:
                continue
            with self.subTest(job=job_id):
                self.assertIn("timeout-minutes", job)


CARGO_RUNNING_JOBS = {
    PUBLISH_YML: ("upload", "verify"),
    STAGING_YML: ("staging-upload",),
    RELEASE_YML: ("registry-recheck", "binary-linux", "binary-windows"),
}


class WorkflowPinTests(unittest.TestCase):
    def test_toolchain_and_protoc_pins(self):
        for path in (PUBLISH_YML, STAGING_YML, RELEASE_YML):
            text = Path(path).read_text(encoding="utf-8")
            with self.subTest(path=str(path)):
                self.assertIn(RELEASE_RUST, text)
                self.assertIn(MISE_ACTION, text)
                self.assertNotIn("toolchain: stable", text)
        for path in (PUBLISH_YML, RELEASE_YML):
            text = Path(path).read_text(encoding="utf-8")
            with self.subTest(path=str(path)):
                self.assertIn(MSRV, text)

    def test_cargo_dirs_isolated_in_every_cargo_running_job(self):
        for path, jobs in CARGO_RUNNING_JOBS.items():
            workflow = load_workflow(path)
            for job_id in jobs:
                with self.subTest(path=str(path), job=job_id):
                    text = job_text(job_id, workflow)
                    self.assertIn("CARGO_TARGET_DIR", text)
                    self.assertIn("CARGO_BUILD_BUILD_DIR", text)


TAG_COMMIT = "6b151b799b59bce4a06f6cb993f8a74a84ae0481"
RUN_ID = "12345678"



class CandidateEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workdir = Path(self.temp.name)

    def test_candidate_name_is_exact(self):
        import io
        from contextlib import redirect_stdout
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = release_checks.main(
                ["candidate-name", "--tag-commit", TAG_COMMIT,
                 "--run-id", RUN_ID], repo=ROOT)
        self.assertEqual(code, 0)
        self.assertEqual(buffer.getvalue().strip(),
                         f"crates-candidate-{TAG_COMMIT}-{RUN_ID}")

    def test_candidate_name_refuses_malformed_inputs(self):
        for args in (["--tag-commit", "short", "--run-id", RUN_ID],
                     ["--tag-commit", TAG_COMMIT, "--run-id", "0"],
                     ["--tag-commit", TAG_COMMIT, "--run-id", "abc"],
                     ["--tag-commit", "X" * 40, "--run-id", RUN_ID]):
            with self.subTest(args=args):
                self.assertEqual(
                    release_checks.main(["candidate-name", *args], repo=ROOT), 1)

    def test_evidence_binding_surface_is_removed(self):
        from release import package_evidence
        self.assertFalse(hasattr(package_evidence, "write_binding"))
        self.assertFalse(hasattr(package_evidence, "read_binding"))
        self.assertFalse(hasattr(package_evidence, "verify_binding"))


def run_record(**overrides):
    record = {"id": int(RUN_ID),
              "repository": "example/pkcs11-proxy-ng",
              "workflow_path": PUBLISH_WORKFLOW_PATH,
              "event": "workflow_dispatch",
              "head_sha": TAG_COMMIT,
              "artifacts": [{"name": f"crates-candidate-{TAG_COMMIT}-{RUN_ID}",
                             "expired": False,
                             "expires_at": "2031-01-01T00:00:00Z"}]}
    record.update(overrides)
    return record


class EvidenceSelectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workdir = Path(self.temp.name)

    def select(self, runs, **overrides):
        path = self.workdir / "runs.json"
        path.write_text(json.dumps({"runs": runs}), encoding="utf-8")
        # --head-sha carries garbage: the flag exists only so one
        # workflow serves pre-fix tag scripts (which require it) and
        # new scripts (which ignore it).
        args = ["evidence-select", "--runs-json", str(path),
                "--run-id", RUN_ID,
                "--repository", "example/pkcs11-proxy-ng",
                "--workflow", PUBLISH_WORKFLOW_PATH,
                "--event", "workflow_dispatch",
                "--head-sha", "f" * 40,
                "--name", f"crates-candidate-{TAG_COMMIT}-{RUN_ID}"]
        for key, value in overrides.items():
            flag = "--" + key.replace("_", "-")
            index = args.index(flag)
            args[index + 1] = value
        return release_checks.main(args, repo=ROOT)

    def test_selects_exact_one_match(self):
        self.assertEqual(self.select([run_record()]), 0)

    def test_refuses_wrong_run_identity(self):
        base = [run_record()]
        for overrides in ({"repository": "example/other"},
                          {"workflow": ".github/workflows/ci.yml"},
                          {"event": "push"},
                          {"run_id": "999"},
                          {"name": "other-artifact"}):
            with self.subTest(overrides=overrides):
                self.assertEqual(self.select(base, **overrides), 1)

    def test_ignores_dispatch_head_sha(self):
        # Run 36424073373: the publish run's head_sha is main (the
        # workflow version), never the tag commit. Selection must
        # accept any head_sha; tag binding is enforced downstream.
        record = run_record()
        record["head_sha"] = "f" * 40
        self.assertEqual(self.select([record]), 0)

    def test_head_sha_flag_is_optional(self):
        # New scripts must also serve flagless callers: the flag is
        # a compat shim for pre-fix tag scripts, not a criterion.
        path = self.workdir / "runs.json"
        path.write_text(json.dumps({"runs": [run_record()]}),
                        encoding="utf-8")
        code = release_checks.main(
            ["evidence-select", "--runs-json", str(path),
             "--run-id", RUN_ID, "--repository", "example/pkcs11-proxy-ng",
             "--workflow", PUBLISH_WORKFLOW_PATH, "--event",
             "workflow_dispatch",
             "--name", f"crates-candidate-{TAG_COMMIT}-{RUN_ID}"],
            repo=ROOT)
        self.assertEqual(code, 0)

    def test_refuses_expired_evidence(self):
        record = run_record()
        record["artifacts"][0]["expired"] = True
        self.assertEqual(self.select([record]), 1)
        record = run_record()
        record["artifacts"][0]["expires_at"] = "2020-01-01T00:00:00Z"
        self.assertEqual(self.select([record]), 1)

    def test_refuses_ambiguous_evidence(self):
        record = run_record()
        record["artifacts"].append(dict(record["artifacts"][0]))
        self.assertEqual(self.select([record]), 1)

    def test_refuses_missing_runs_file(self):
        path = self.workdir / "absent.json"
        code = release_checks.main(
            ["evidence-select", "--runs-json", str(path),
             "--run-id", RUN_ID, "--repository", "example/pkcs11-proxy-ng",
             "--workflow", PUBLISH_WORKFLOW_PATH, "--event",
             "workflow_dispatch",
             "--name", "x"], repo=ROOT)
        self.assertEqual(code, 1)


class AssetCompareTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workdir = Path(self.temp.name)

    def compare(self, existing, prepared):
        existing_path = self.workdir / "existing.json"
        prepared_path = self.workdir / "prepared.json"
        existing_path.write_text(json.dumps(existing), encoding="utf-8")
        prepared_path.write_text(json.dumps(prepared), encoding="utf-8")
        return release_checks.main(
            ["assets-compare", "--existing-json", str(existing_path),
             "--prepared-json", str(prepared_path)], repo=ROOT)

    def test_identical_assets_retained_and_missing_added(self):
        existing = [{"name": "a.tar.gz", "sha256": "1" * 64}]
        prepared = [{"name": "a.tar.gz", "sha256": "1" * 64,
                     "path": "dist/a.tar.gz"},
                    {"name": "b.zip", "sha256": "2" * 64,
                     "path": "dist/b.zip"}]
        self.assertEqual(self.compare(existing, prepared), 0)

    def test_empty_release_accepts_all_prepared(self):
        prepared = [{"name": "a.tar.gz", "sha256": "1" * 64,
                     "path": "dist/a.tar.gz"}]
        self.assertEqual(self.compare([], prepared), 0)

    def test_divergent_bytes_refuse(self):
        existing = [{"name": "a.tar.gz", "sha256": "1" * 64}]
        prepared = [{"name": "a.tar.gz", "sha256": "2" * 64,
                     "path": "dist/a.tar.gz"}]
        self.assertEqual(self.compare(existing, prepared), 1)

    def test_duplicate_names_refuse(self):
        one = {"name": "a.tar.gz", "sha256": "1" * 64, "path": "dist/a.tar.gz"}
        self.assertEqual(self.compare([], [one, dict(one)]), 1)


class ManifestCompatibleTests(unittest.TestCase):
    # Retrying a pre-0.3.1 release must not wedge on its retired
    # qualification assets: the released manifest may list them while
    # the prepared manifest omits them. Any other difference refuses.
    LEGACY = ("qualification-binding.json", "qualification-record.json",
              "qualification-receipt.json",
              "qualification-evidence.tar.gz")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workdir = Path(self.temp.name)

    def check(self, existing, prepared):
        existing_path = self.workdir / "existing.json"
        prepared_path = self.workdir / "prepared.json"
        existing_path.write_text(json.dumps(existing), encoding="utf-8")
        prepared_path.write_text(json.dumps(prepared), encoding="utf-8")
        return release_checks.main(
            ["manifest-compatible", "--existing", str(existing_path),
             "--prepared", str(prepared_path)], repo=ROOT)

    def entry(self, name, digest="1" * 64, path=None):
        record = {"name": name, "sha256": digest}
        if path is not None:
            record["path"] = path
        return record

    def test_identical_manifests_match(self):
        manifest = [self.entry("a.tar.gz", path="prepared/a.tar.gz"),
                    self.entry("inventory.json",
                               digest="2" * 64, path="prepared/inventory.json")]
        self.assertEqual(self.check(manifest, manifest), 0)

    def test_legacy_only_difference_matches(self):
        existing = ([self.entry(name, digest="f" * 64,
                                path=f"prepared/{name}")
                     for name in self.LEGACY]
                    + [self.entry("a.tar.gz", path="prepared/a.tar.gz"),
                       self.entry("inventory.json", digest="2" * 64,
                                  path="prepared/inventory.json")])
        prepared = [self.entry("a.tar.gz", path="prepared/a.tar.gz"),
                    self.entry("inventory.json", digest="2" * 64,
                               path="prepared/inventory.json")]
        self.assertEqual(self.check(existing, prepared), 0)

    def test_divergent_digest_refuses(self):
        existing = [self.entry("a.tar.gz", digest="9" * 64)]
        prepared = [self.entry("a.tar.gz", path="prepared/a.tar.gz")]
        self.assertEqual(self.check(existing, prepared), 1)

    def test_missing_non_legacy_entry_refuses(self):
        existing = [self.entry("a.tar.gz", path="prepared/a.tar.gz"),
                    self.entry("inventory.json", digest="2" * 64,
                               path="prepared/inventory.json")]
        prepared = [self.entry("a.tar.gz", path="prepared/a.tar.gz")]
        self.assertEqual(self.check(existing, prepared), 1)

    def test_prepared_only_entry_refuses(self):
        existing = [self.entry("a.tar.gz", path="prepared/a.tar.gz")]
        prepared = [self.entry("a.tar.gz", path="prepared/a.tar.gz"),
                    self.entry("inventory.json", digest="2" * 64,
                               path="prepared/inventory.json")]
        self.assertEqual(self.check(existing, prepared), 1)

    def test_prepared_only_legacy_entry_refuses(self):
        existing = [self.entry("a.tar.gz", path="prepared/a.tar.gz")]
        prepared = [self.entry("a.tar.gz", path="prepared/a.tar.gz"),
                    self.entry("qualification-record.json", digest="f" * 64,
                               path="prepared/qualification-record.json")]
        self.assertEqual(self.check(existing, prepared), 1)

    def test_shared_legacy_digest_change_refuses(self):
        existing = [self.entry("a.tar.gz", path="prepared/a.tar.gz"),
                    self.entry("qualification-record.json", digest="f" * 64,
                               path="prepared/qualification-record.json")]
        prepared = [self.entry("a.tar.gz", path="prepared/a.tar.gz"),
                    self.entry("qualification-record.json", digest="9" * 64,
                               path="prepared/qualification-record.json")]
        self.assertEqual(self.check(existing, prepared), 1)

    def test_shared_legacy_same_digest_matches(self):
        manifest = [self.entry("a.tar.gz", path="prepared/a.tar.gz"),
                    self.entry("qualification-record.json", digest="f" * 64,
                               path="prepared/qualification-record.json")]
        self.assertEqual(self.check(manifest, manifest), 0)


class TagEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        (self.repo / "file.txt").write_text("x", encoding="utf-8")
        self.git("add", "file.txt")
        self.git("commit", "-qm", "one")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, check=True,
                       capture_output=True, text=True)

    def check(self, *args):
        return release_checks.main(["tag-evidence", *args], repo=ROOT)

    def test_annotated_tag_reports_object_and_peeled_commit(self):
        self.git("tag", "-a", "v0.2.0", "-m", "release")
        self.assertEqual(self.check("--tag", "v0.2.0",
                                    "--repo", str(self.repo)), 0)

    def test_lightweight_tag_refuses(self):
        self.git("tag", "v0.2.0")
        self.assertEqual(self.check("--tag", "v0.2.0",
                                    "--repo", str(self.repo)), 1)

    def test_missing_tag_refuses(self):
        self.assertEqual(self.check("--tag", "v9.9.9",
                                    "--repo", str(self.repo)), 1)

    def test_wrong_expected_peeled_commit_refuses(self):
        self.git("tag", "-a", "v0.2.0", "-m", "release")
        self.assertEqual(self.check("--tag", "v0.2.0", "--repo",
                                    str(self.repo), "--expect-peeled",
                                    "0" * 40), 1)


class ReleaseDocsAccuracyTests(unittest.TestCase):
    """Stage D guidance must describe the Stage C machinery exactly.

    The release workflow stages only the two bundles plus the JSON
    evidence files (no SHA256SUMS assets); a dry-run dispatch skips
    ``upload`` and therefore ``verify``; and the CI archive jobs are
    named per platform. Each test below fails on the stale wording.
    """

    def test_checklist_names_actual_release_assets(self):
        text = CHECKLIST.read_text(encoding="utf-8")
        start = text.index("The published release contains")
        item = text[start:text.index("\n\n", start)]
        self.assertIn("`inventory.json`", item)
        self.assertIn("`assets.json`", item)
        self.assertNotIn("qualification", item)
        self.assertNotIn("SHA256SUMS", text)

    def test_guide_scopes_dry_run_to_guards_ci_candidate(self):
        text = GUIDE.read_text(encoding="utf-8")
        start = text.index("Full registry-only check without uploading")
        item = text[start:text.index("\n\n", start)]
        self.assertIn("`registry-verify`", item)
        self.assertIn("`registry-consumer`", item)
        self.assertNotIn("dispatch `dry-run`", item)
        self.assertIn("candidate only", item)

    def test_scripts_readme_names_both_archive_jobs(self):
        text = SCRIPTS_README.read_text(encoding="utf-8")
        self.assertIn("`archive-binary-linux`", text)
        self.assertIn("`archive-binary-windows`", text)


if __name__ == "__main__":
    unittest.main()
