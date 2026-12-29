"""Exercise the generated-artifact gate against real commits and staged files."""

from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import unittest
from unittest.mock import patch

from tests.tools.git_fixture import GitRepoTestCase
from tools.workflow import check_generated_integrity as gate


class GeneratedIntegrityTest(GitRepoTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._git("config", "user.email", "test@example.invalid")
        self._git("config", "user.name", "Test")
        self._track("README.md")
        self._git("commit", "-q", "-m", "base commit")
        self.base = self._git("rev-parse", "HEAD")

    def _run_gate(self, *args: str) -> tuple[int, str]:
        output = StringIO()
        with (
            patch.object(gate, "repo_root_from_file", return_value=self.repo),
            patch("sys.argv", ["check_generated_integrity", "--base", self.base, *args]),
            redirect_stdout(output),
        ):
            status = gate.main()
        return status, output.getvalue()

    def test_committed_generated_artifacts_are_all_reported(self) -> None:
        # Use independent examples so dropping a prefix from the gate fails this test.
        paths = (
            "build-msvc500/generated/symbols.csv",
            "src/autogen/stubs/test.cpp",
            "src/ghidra_autogen/test.cpp",
            "include/ghidra_autogen/test.h",
            "resources/generated/test.rc",
        )
        for path in paths:
            self._track(path)
        self._track("src/game/city/TCity.cpp")
        self._git("commit", "-q", "-m", "mix generated artifacts and manual source")

        status, output = self._run_gate()
        self.assertEqual(status, 1)
        for path in paths:
            self.assertIn(path, output)
        self.assertNotIn("src/game/city/TCity.cpp", output)

    def test_manual_source_is_not_flagged(self) -> None:
        self._track("src/game/city/TCity.cpp")
        self._git("commit", "-q", "-m", "manual source")
        self.assertEqual(self._run_gate()[0], 0)

    def test_an_uncommitted_generated_artifact_is_caught_by_default(self) -> None:
        self._track("build-msvc500/stray.o")
        status, output = self._run_gate()
        self.assertEqual(status, 1)
        self.assertIn("build-msvc500/stray.o", output)

    def test_no_worktree_ignores_staged_files(self) -> None:
        self._track("build-msvc500/stray.o")
        self.assertEqual(self._run_gate("--no-worktree")[0], 0)

    def test_no_worktree_still_detects_committed_artifacts(self) -> None:
        self._track("build-msvc500/generated/symbols.csv")
        self._git("commit", "-q", "-m", "commit a build input")
        self._track("build-msvc500/stray.o")
        status, output = self._run_gate("--no-worktree")
        self.assertEqual(status, 1)
        self.assertIn("build-msvc500/generated/symbols.csv", output)
        self.assertNotIn("build-msvc500/stray.o", output)

    def test_an_unknown_base_is_a_clean_error_not_a_silent_pass(self) -> None:
        self.base = "definitely-not-a-ref"
        with self.assertRaises(SystemExit):
            self._run_gate()


if __name__ == "__main__":
    unittest.main()
