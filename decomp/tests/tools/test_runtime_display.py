#!/usr/bin/env python3
"""Contracts for runtime display isolation."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools.runtime.display import (
    _live_worktree_display,
    _record_worktree_display,
    stop_worktree_display,
    virtual_display,
)


class RuntimeDisplayTests(unittest.TestCase):
    def test_worktree_display_outlives_the_launching_process_group(self) -> None:
        with (
            tempfile.TemporaryDirectory() as root,
            patch("tools.runtime.wine.BUILD_DIR", Path(root)),
            patch.dict(os.environ, {"IMPERIALISM_RUNTIME_DISPLAY": "virtual"}),
            patch("tools.runtime.display._xvfb_binary", return_value="/usr/bin/Xvfb"),
            patch("tools.runtime.display.subprocess.Popen") as launch,
        ):
            def announce_display(command, **_kwargs):
                os.write(int(command[command.index("-displayfd") + 1]), b"42\n")
                return launch.return_value

            launch.side_effect = announce_display
            launch.return_value.pid = 1234
            launch.return_value.poll.return_value = None
            with virtual_display({}) as display:
                self.assertEqual(display, ":42")
            self.assertTrue(launch.call_args.kwargs["start_new_session"])
            self.assertIn("-noreset", launch.call_args.args[0])
            launch.return_value.terminate.assert_not_called()
            launch.return_value.kill.assert_not_called()

    def test_failed_display_handshake_reaps_the_detached_server(self) -> None:
        with (
            tempfile.TemporaryDirectory() as root,
            patch("tools.runtime.wine.BUILD_DIR", Path(root)),
            patch.dict(os.environ, {"IMPERIALISM_RUNTIME_DISPLAY": "virtual"}),
            patch("tools.runtime.display._xvfb_binary", return_value="/usr/bin/Xvfb"),
            patch("tools.runtime.display.subprocess.Popen") as launch,
            patch("tools.runtime.display._STARTUP_TIMEOUT_SECONDS", 0.1),
        ):
            launch.return_value.poll.return_value = None
            environment = {"DISPLAY": ":77"}
            with self.assertRaisesRegex(RuntimeError, "Xvfb failed to start"):
                with virtual_display(environment):
                    self.fail("Wine would have been launched without a display")
            launch.return_value.kill.assert_called_once()
            launch.return_value.wait.assert_called_once()
            self.assertFalse((Path(root) / "xvfb-display.json").exists())
            self.assertEqual(environment, {"DISPLAY": ":77"})

    @unittest.skipUnless(sys.platform == "linux", "Linux process identity")
    def test_unreaped_server_is_not_reused(self) -> None:
        with (
            tempfile.TemporaryDirectory() as root,
            patch("tools.runtime.wine.BUILD_DIR", Path(root)),
            patch("tools.runtime.display._xvfb_binary", return_value=sys.executable),
            subprocess.Popen(
                [sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE
            ) as server,
        ):
            _record_worktree_display(":42", server.pid)
            self.assertEqual(_live_worktree_display(), (":42", server.pid))
            server.stdin.close()
            os.waitid(os.P_PID, server.pid, os.WEXITED | os.WNOWAIT)
            self.assertIsNone(_live_worktree_display())

    @unittest.skipUnless(sys.platform == "linux", "Linux process identity")
    def test_cleanup_leaves_an_unrelated_process_at_the_recorded_pid_alone(self) -> None:
        with (
            tempfile.TemporaryDirectory() as root,
            patch("tools.runtime.wine.BUILD_DIR", Path(root)),
            patch("tools.runtime.display._xvfb_binary", return_value="/bin/sh"),
            patch("tools.runtime.display.os.kill") as kill,
        ):
            _record_worktree_display(":42", os.getpid())
            stop_worktree_display()
            kill.assert_not_called()
            self.assertFalse((Path(root) / "xvfb-display.json").exists())

    def test_virtual_mode_requires_xvfb_instead_of_inheriting_display(self) -> None:
        environment = {"DISPLAY": ":77"}
        with (
            tempfile.TemporaryDirectory() as root,
            patch("tools.runtime.wine.BUILD_DIR", Path(root)),
            patch.dict(os.environ, {"IMPERIALISM_RUNTIME_DISPLAY": "virtual"}, clear=False),
            patch("tools.runtime.display._live_worktree_display", return_value=None),
            patch("tools.runtime.display._xvfb_binary", return_value=None),
            self.assertRaisesRegex(RuntimeError, "requires Xvfb"),
        ):
            with virtual_display(environment):
                pass
        self.assertEqual(environment["DISPLAY"], ":77")

    def test_host_mode_is_the_only_implicit_desktop_path(self) -> None:
        environment = {"DISPLAY": ":77"}
        with patch.dict(
            os.environ, {"IMPERIALISM_RUNTIME_DISPLAY": "host"}, clear=False
        ):
            with virtual_display(environment) as selected:
                self.assertIsNone(selected)
        self.assertEqual(environment["DISPLAY"], ":77")


if __name__ == "__main__":
    unittest.main()
