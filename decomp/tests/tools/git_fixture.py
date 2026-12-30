"""Throwaway repositories for tests of Git-backed gates."""

import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


class GitRepoTestCase(unittest.TestCase):
    def setUp(self) -> None:
        # Hooks export GIT_DIR and GIT_INDEX_FILE. Without isolation, even a
        # git add in the temporary directory can modify the caller's index.
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.enterContext(patch.dict(os.environ, env, clear=True))
        self.repo = Path(self.enterContext(TemporaryDirectory()))
        self._git("init", "-q")

    def _git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.repo, check=True, capture_output=True, text=True
        ).stdout.strip()

    def _track(self, relative: str, content: bytes = b"x") -> None:
        path = self.repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        self._git("add", "-f", relative)
