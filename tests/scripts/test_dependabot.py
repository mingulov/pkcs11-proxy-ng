"""Dependabot keeps watching what a release is built from.

Also keeps CONTRIBUTING.md honest about which action bumps cannot pass CI on
their own, because a script test repeats the pinned SHA.
"""

from __future__ import annotations

from pathlib import Path
import re
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
EXACT_PIN = re.compile(r"""["']([\w.-]+/[\w.-]+)(?:@[0-9a-f]{40})["']""")
SHA_CONSTANT = re.compile(r"""^(ATTEST|OIDC_AUTH)_PIN = ["'][0-9a-f]{40}["']""", re.M)
CONSTANT_ACTIONS = {"ATTEST": "actions/attest", "OIDC_AUTH": "rust-lang/crates-io-auth-action"}


class DependabotTests(unittest.TestCase):
    def updates(self):
        config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text(encoding="utf-8"))
        self.assertEqual(config["version"], 2)
        return {update["package-ecosystem"]: update for update in config["updates"]}

    def test_covers_cargo_with_the_fuzz_workspace_and_the_actions(self):
        updates = self.updates()
        self.assertEqual(set(updates), {"cargo", "github-actions"})
        self.assertEqual(updates["cargo"]["directories"], ["/", "/fuzz"])
        self.assertEqual(updates["github-actions"]["directory"], "/")

    def test_weekly_grouped_and_few_open_pull_requests(self):
        for ecosystem, update in self.updates().items():
            with self.subTest(ecosystem=ecosystem):
                self.assertEqual(update["schedule"]["interval"], "weekly")
                self.assertLessEqual(update["open-pull-requests-limit"], 3)
                grouped = [group["update-types"] for group in update["groups"].values()]
                self.assertEqual(grouped, [["minor", "patch"]])

    def test_contributing_names_every_action_whose_sha_a_test_repeats(self):
        pinned = set()
        for path in (ROOT / "tests/scripts").glob("test_*.py"):
            text = path.read_text(encoding="utf-8")
            pinned.update(EXACT_PIN.findall(text))
            pinned.update(CONSTANT_ACTIONS[name] for name in SHA_CONSTANT.findall(text))
        self.assertEqual(len(pinned), 3, sorted(pinned))
        contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        for action in sorted(pinned):
            self.assertIn(f"`{action}`", contributing)


if __name__ == "__main__":
    unittest.main()
