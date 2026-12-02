# SPDX-FileCopyrightText: 2026 Afcoo
# SPDX-License-Identifier: GPL-2.0-or-later

from __future__ import annotations

import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


class ReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        # Execute the actual first step, without adding a YAML dependency to CI.
        first_step = workflow.split("    steps:\n", 1)[1].split("\n      - name:", 1)[0]
        cls.script = textwrap.dedent(first_step.split("        run: |\n", 1)[1])

    def run_guard(self, ref, default_branch="main"):
        # No checkout exists when this guard runs.
        ref_name = ref.removeprefix("refs/heads/").removeprefix("refs/tags/")
        with tempfile.TemporaryDirectory() as directory:
            return subprocess.run(
                ["bash", "-c", self.script], cwd=directory,
                env={**os.environ, "GITHUB_REF": ref, "GITHUB_REF_NAME": ref_name,
                     "DEFAULT_BRANCH": default_branch},
                capture_output=True, text=True,
            )

    def test_only_the_configured_default_branch_is_allowed(self):
        for branch in ("main", "stable/release"):
            with self.subTest(branch=branch):
                result = self.run_guard(f"refs/heads/{branch}", branch)
                self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.run_guard("refs/heads/main", "stable/release").returncode, 0)

    def test_rejects_other_branch_and_tag_with_default_branch_name(self):
        for ref in ("refs/heads/main-other", "refs/tags/main"):
            with self.subTest(ref=ref):
                result = self.run_guard(ref)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("::error::", result.stderr)
                self.assertIn(ref, result.stderr)


if __name__ == "__main__":
    unittest.main()
