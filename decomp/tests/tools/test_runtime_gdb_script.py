"""Batch GDB failures must reach callers and release their private prefix."""

from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.runtime import gdb_script


class GdbScriptTests(unittest.TestCase):
    def test_debugger_opens_a_private_copy_without_the_vc5_pdb(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / "build"
            build.mkdir()
            (build / "Imperialism.exe").write_bytes(b"recomp")
            (build / "Imperialism.pdb").write_bytes(b"VC5")
            assets = root / "assets"
            assets.mkdir()
            environment = {"WINEPREFIX": str(root / "prefix")}
            with (
                patch.object(gdb_script, "BUILD_DIR", build),
                patch.object(gdb_script.wine, "ensure_game_asset_template", return_value=(assets, "hash")),
                patch.object(gdb_script, "WineGdbProxy") as proxy,
            ):
                gdb_script.launch_proxy(None, environment)
            executable, cwd, _ = proxy.call_args.args
            self.assertEqual(executable.parent, cwd)
            self.assertEqual(executable.read_bytes(), b"recomp")
            self.assertFalse(executable.with_suffix(".pdb").exists())
            self.assertTrue((cwd / "Save").is_dir())
            self.assertEqual((build / "Imperialism.pdb").read_bytes(), b"VC5")

    def test_batch_failure_reports_output_and_removes_script(self) -> None:
        for code in (1, 124):
            result = subprocess.CompletedProcess([], code, "breakpoint\n", "lost connection")
            with (
                self.subTest(code=code),
                patch.object(gdb_script.subprocess, "run", return_value=result) as run,
            ):
                with self.assertRaises(SystemExit) as failure:
                    gdb_script.run_gdb(12345, "continue", 30)
                self.assertIn(f"exit {code}", str(failure.exception))
                self.assertIn("breakpoint\nlost connection", str(failure.exception))
                self.assertFalse(Path(run.call_args.args[0][-1]).exists())

    def test_proxy_startup_failure_releases_the_private_prefix(self) -> None:
        args = SimpleNamespace(script=None, ex=["continue"], port=None)
        prefix = Path("temporary"), {"WINEPREFIX": "temporary/prefix"}
        with (
            patch.object(gdb_script, "create_wine_prefix", return_value=prefix),
            patch.object(gdb_script, "launch_proxy", side_effect=OSError("proxy failed")),
            patch.object(gdb_script, "shut_down_wine_prefix") as stop,
        ):
            with self.assertRaisesRegex(OSError, "proxy failed"):
                gdb_script.cmd_gdb(args)
            stop.assert_called_once_with(*prefix)
