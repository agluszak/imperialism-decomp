#!/usr/bin/env python3
"""Native transition launch bypasses RuntimeRunner."""

from __future__ import annotations

from contextlib import redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.runtime import native_oracle
from tools.runtime.models import HostResult, RunConfig
from tools.runtime.runner import RuntimeRunner


def host_result(run_dir: Path, classification: str | None = None, exit_code: int = 0) -> HostResult:
    return HostResult(
        classification=classification,
        display=":test",
        artifact_dir=run_dir,
        duration_seconds=1.0,
        phase_seconds={"run": 1.0},
        phase="finished",
        action="native_transition",
        wine_exit=0,
        proxy_pid=None,
        proxy_exit_code=None,
        gdb_pid=None,
        gdb_exit_code=None,
        inferior_pid=123,
        inferior_exit_code=exit_code,
        inferior_terminal_reason="process-exited",
        inferior_signal=None,
        debugger="none",
        debugger_stop_count=0,
        debugger_transport_error=None,
        debugger_invariant=None,
        debugger_signal=None,
        game_dir=run_dir / "game",
        provenance={},
    )


class NativeOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "beginning_of_game.imp").write_bytes(b"fixture")
        self.run_dir = self.root / "run"
        self.stderr = self.enterContext(redirect_stderr(StringIO()))

    def run_case(self, execute: native_oracle.ExecuteFn, *, seed: int = 1) -> int:
        return native_oracle.run_native_transition(
            "city_item_order_increase",
            result_dir=self.run_dir,
            execute=execute,
            fixture_dir=self.root,
            seed=seed,
        )

    def write_native_bundle(
        self,
        run_dir: Path,
        *,
        status: str = "passed",
        native_case: str | None = "city_item_order_increase",
    ) -> None:
        save_dir = run_dir / "game" / "Save"
        save_dir.mkdir(parents=True)
        (save_dir / "rt_native_before.imp").write_bytes(b"before-bytes")
        (save_dir / "rt_native_after.imp").write_bytes(b"after-bytes")
        captures = {
            "before": {"save": "before.imp", "ephemeral": {"turn": 1}},
            "case": {"nation": 6},
            "after": {"save": "after.imp", "ephemeral": {"turn": 1}},
            "result": True,
        }
        if native_case is not None:
            captures["native_case"] = native_case
        (run_dir / "captures.json").write_text(
            json.dumps(captures) + "\n", encoding="utf-8"
        )
        (run_dir / "result.json").write_text(
            json.dumps(
                {
                    "name": "native_transition_oracle",
                    "seed": 1,
                    "status": status,
                    "captures_path": "captures.json",
                }
            )
            + "\n",
            encoding="utf-8",
        )

    def test_passes_case_per_attempt_and_leaves_result_unenriched(self) -> None:
        def execute(config: RunConfig) -> HostResult:
            self.assertEqual(config.name, "native_transition_oracle")
            self.assertFalse(config.use_gdb)
            self.assertEqual(config.fixture, self.root / "beginning_of_game.imp")
            self.assertEqual(config.native_case, "city_item_order_increase")
            self.assertEqual(os.environ["IMPERIALISM_NATIVE_CASE"], "unrelated")
            self.write_native_bundle(config.run_dir)
            return host_result(config.run_dir)

        with (
            patch.dict(os.environ, IMPERIALISM_NATIVE_CASE="unrelated"),
            patch.object(RuntimeRunner, "run") as runner,
        ):
            self.assertEqual(self.run_case(execute), 0)
            runner.assert_not_called()
            self.assertEqual(os.environ["IMPERIALISM_NATIVE_CASE"], "unrelated")
        result = json.loads((self.run_dir / "result.json").read_text(encoding="utf-8"))
        self.assertEqual(set(result), {"name", "seed", "status", "captures_path"})
        self.assertEqual((self.run_dir / "before.imp").read_bytes(), b"before-bytes")
        self.assertEqual((self.run_dir / "after.imp").read_bytes(), b"after-bytes")

    def test_missing_result_reports_wine_diagnostics_before_cleanup(self) -> None:
        def execute(config: RunConfig) -> HostResult:
            (config.run_dir / "wine.log").write_bytes(b"x" * 8000 + b"wine: failed to start")
            return host_result(config.run_dir, classification="exited_without_result")

        self.assertEqual(self.run_case(execute), 1)
        self.assertIn("exited_without_result", self.stderr.getvalue())
        self.assertIn("wine: failed to start", self.stderr.getvalue())
        self.assertLess(len(self.stderr.getvalue()), 4400)

    def test_failed_process_or_result_cannot_publish_saves(self) -> None:
        for status, classification, exit_code, diagnostic in (
            ("passed", "crash", 1, "crash"),
            ("passed", None, 2, "process exited 2"),
            ("failed", None, 0, "failed"),
            ("passed", "action_timeout", 1, "action_timeout"),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.run_dir = self.root / diagnostic

                def execute(config: RunConfig) -> HostResult:
                    self.write_native_bundle(config.run_dir, status=status)
                    return host_result(config.run_dir, classification, exit_code)

                self.assertEqual(self.run_case(execute), 1)
                self.assertIn(diagnostic, self.stderr.getvalue())
                self.assertFalse((self.run_dir / "before.imp").exists())
                self.assertFalse((self.run_dir / "after.imp").exists())

    def test_complete_passed_result_wins_over_late_heartbeat_failure(self) -> None:
        def execute(config: RunConfig) -> HostResult:
            self.write_native_bundle(config.run_dir)
            return host_result(config.run_dir, "heartbeat_stopped", 1)

        self.assertEqual(self.run_case(execute), 0)
        self.assertEqual((self.run_dir / "before.imp").read_bytes(), b"before-bytes")
        self.assertEqual((self.run_dir / "after.imp").read_bytes(), b"after-bytes")

    def test_incomplete_bundle_after_late_heartbeat_publishes_neither_save(self) -> None:
        def execute(config: RunConfig) -> HostResult:
            self.write_native_bundle(config.run_dir)
            (config.run_dir / "game/Save/rt_native_after.imp").unlink()
            return host_result(config.run_dir, "heartbeat_stopped", 1)

        self.assertEqual(self.run_case(execute), 1)
        self.assertIn("after save", self.stderr.getvalue())
        self.assertFalse((self.run_dir / "before.imp").exists())
        self.assertFalse((self.run_dir / "after.imp").exists())

    def test_result_must_match_requested_seed(self) -> None:
        def execute(config: RunConfig) -> HostResult:
            self.write_native_bundle(config.run_dir)
            return host_result(config.run_dir)

        self.assertEqual(self.run_case(execute, seed=2), 1)
        self.assertIn("seed 1, requested 2", self.stderr.getvalue())
        self.assertFalse((self.run_dir / "before.imp").exists())

    def test_missing_case_identity_requests_a_rebuild(self) -> None:
        def execute(config: RunConfig) -> HostResult:
            self.write_native_bundle(config.run_dir, native_case=None)
            return host_result(config.run_dir)

        self.assertEqual(self.run_case(execute), 1)
        self.assertIn("missing native_case", self.stderr.getvalue())
        self.assertIn("just runtime-test-build", self.stderr.getvalue())
        self.assertFalse((self.run_dir / "before.imp").exists())
        self.assertFalse((self.run_dir / "after.imp").exists())

    def test_result_must_match_requested_case_even_after_a_late_heartbeat(self) -> None:
        def execute(config: RunConfig) -> HostResult:
            self.write_native_bundle(config.run_dir, native_case="city_item_order_decrease")
            return host_result(config.run_dir, "heartbeat_stopped", 1)

        self.assertEqual(self.run_case(execute), 1)
        self.assertIn("ran case 'city_item_order_decrease'", self.stderr.getvalue())
        self.assertIn("requested 'city_item_order_increase'", self.stderr.getvalue())
        self.assertFalse((self.run_dir / "before.imp").exists())
        self.assertFalse((self.run_dir / "after.imp").exists())

    def test_capture_cannot_redirect_save_publication(self) -> None:
        def execute(config: RunConfig) -> HostResult:
            self.write_native_bundle(config.run_dir)
            sidecar = config.run_dir / "captures.json"
            captures = json.loads(sidecar.read_text())
            captures["after"]["save"] = "../wrong.imp"
            sidecar.write_text(json.dumps(captures))
            return host_result(config.run_dir)

        self.assertEqual(self.run_case(execute), 1)
        self.assertIn("invalid save-backed after", self.stderr.getvalue())
        self.assertFalse((self.root / "wrong.imp").exists())
        self.assertFalse((self.run_dir / "before.imp").exists())

    def test_publication_conflict_leaves_no_partial_save_pair(self) -> None:
        def execute(config: RunConfig) -> HostResult:
            self.write_native_bundle(config.run_dir)
            (config.run_dir / "after.imp").write_bytes(b"unexpected output")
            return host_result(config.run_dir)

        self.assertEqual(self.run_case(execute), 1)
        self.assertFalse((self.run_dir / "before.imp").exists())
        self.assertEqual((self.run_dir / "after.imp").read_bytes(), b"unexpected output")

    def test_rejects_stale_bundle_in_explicit_output_directory(self) -> None:
        self.write_native_bundle(self.run_dir)
        self.assertEqual(self.run_case(lambda _: self.fail("unexpected launch")), 1)
        self.assertIn("previous run artifacts", self.stderr.getvalue())

    def test_default_cli_runs_get_distinct_sandboxes(self) -> None:
        runs = []

        def execute(config: RunConfig) -> HostResult:
            runs.append(config.run_dir)
            self.write_native_bundle(config.run_dir, native_case=config.native_case)
            return host_result(config.run_dir)

        with (
            patch.object(native_oracle, "BUILD_DIR", self.root),
            patch.dict(os.environ, IMPERIALISM_RUNTIME_RESULT_DIR=""),
        ):
            for _ in range(2):
                code = native_oracle.run_native_transition(
                    "sample", execute=execute, fixture_dir=self.root
                )
                self.assertEqual(code, 0)
        self.assertNotEqual(*runs)


if __name__ == "__main__":
    unittest.main()
