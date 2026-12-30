#!/usr/bin/env python3
"""Contracts for supervising one instrumented runtime-test session."""

from __future__ import annotations

from contextlib import nullcontext
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.runtime.debug.session import (
    DebuggerLifecycle,
    DebuggerTransportError,
    StopEvent,
)
from tools.runtime.models import HostResult, RunConfig
from tools.runtime.session import SessionDependencies, execute_run
from tools.runtime.transports import GdbTransport


class FakeProcess:
    pid = 1234

    def __init__(self) -> None:
        self.returncode = None
        self.poll_calls = 0

    def poll(self) -> int | None:
        self.poll_calls += 1
        return self.returncode

    def kill(self) -> None:
        self.returncode = -9

    def wait(self, timeout: float) -> int:
        del timeout
        return self.returncode


class FailingPollGdbSession:
    instance: "FailingPollGdbSession | None" = None

    def __init__(self, *_args: object) -> None:
        self.process = FakeProcess()
        self.run_dir = Path(_args[3])
        self.stop_count = 0
        self.closed = False
        type(self).instance = self

    def start(self) -> FakeProcess:
        (self.run_dir / "heartbeat.json").write_text(
            '{"elapsed_ms": 1000, "last_progress_ms": 1000}\n',
            encoding="utf-8",
        )
        return self.process

    def poll_stop(self) -> None:
        raise DebuggerTransportError("GDB transport disappeared")

    def close(self) -> None:
        self.closed = True

    def interrupt_and_capture(self, _classification: str) -> None:
        raise DebuggerTransportError("GDB transport disappeared")

    def lifecycle(self) -> DebuggerLifecycle:
        return DebuggerLifecycle(
            proxy_pid=self.process.pid,
            proxy_exit_code=self.process.returncode,
            gdb_pid=5678,
            gdb_exit_code=None,
            inferior_pid=9012,
            inferior_exit_code=None,
            inferior_terminal_reason=None,
            inferior_signal=None,
            inferior_active=True,
        )

    def terminate_inferior(self) -> None:
        self.process.kill()


class InvariantGdbSession(FailingPollGdbSession):
    def __init__(self, *_args: object) -> None:
        super().__init__(*_args)
        self.stop = StopEvent(
            reason="breakpoint-hit",
            signal_name="SIGTRAP",
            breakpoint_number="1",
            raw='*stopped,reason="breakpoint-hit",bkptno="1"',
        )
        self.captured_labels = []

    def poll_stop(self) -> StopEvent | None:
        stop = self.stop
        self.stop = None
        return stop

    def consume_runtime_invariant(self) -> str:
        return "stationed_military_unit_destructor"

    def capture_stop(self, label: str, _stop: StopEvent) -> None:
        self.stop_count += 1
        self.captured_labels.append(label)


class InferiorExitGdbSession(FailingPollGdbSession):
    def __init__(self, *_args: object) -> None:
        super().__init__(*_args)
        self.terminal = False

    def poll_stop(self) -> StopEvent | None:
        if self.terminal:
            return None
        self.terminal = True
        return StopEvent("exited-normally", None, None, '*stopped,reason="exited-normally"')

    def lifecycle(self) -> DebuggerLifecycle:
        return DebuggerLifecycle(
            proxy_pid=self.process.pid,
            proxy_exit_code=None,
            gdb_pid=5678,
            gdb_exit_code=None,
            inferior_pid=9012,
            inferior_exit_code=0,
            inferior_terminal_reason="exited-normally" if self.terminal else None,
            inferior_signal=None,
            inferior_active=not self.terminal,
        )


class ProxyExitGdbSession(FailingPollGdbSession):
    def poll_stop(self) -> None:
        return None

    def lifecycle(self) -> DebuggerLifecycle:
        return DebuggerLifecycle(
            proxy_pid=self.process.pid,
            proxy_exit_code=3,
            gdb_pid=5678,
            gdb_exit_code=None,
            inferior_pid=9012,
            inferior_exit_code=None,
            inferior_terminal_reason=None,
            inferior_signal=None,
            inferior_active=True,
        )


class RuntimeSessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.run_dir = self.root / "run"
        (self.root / "Imperialism.exe").touch()
        # Exercise locking without queuing synthetic GDB sessions behind a real game.
        self.enterContext(patch("tools.runtime.wine.BUILD_DIR", self.root))

    def test_only_isolated_virtual_sessions_can_run_in_parallel(self) -> None:
        for opt_in, output, display, gdb, parallel in (
            ("1", str(self.run_dir), "virtual", False, True),
            ("", str(self.run_dir), "virtual", False, False),
            ("1", "", "virtual", False, False),
            ("1", str(self.run_dir), "host", False, False),
            ("1", str(self.run_dir), "virtual", True, False),
        ):
            with (
                self.subTest(opt_in=opt_in, output=output, display=display, gdb=gdb),
                patch.dict(os.environ, IMPERIALISM_RUNTIME_PARALLEL=opt_in,
                           IMPERIALISM_RUNTIME_RESULT_DIR=output, IMPERIALISM_RUNTIME_DISPLAY=display),
                patch("tools.runtime.session.wine_run_lock") as lock,
                patch("tools.runtime.session._execute_run"),
            ):
                execute_run(RunConfig("boot_managers", self.run_dir, 1, 30, use_gdb=gdb))
                lock.assert_called_once_with(parallel=parallel)

    def _run(
        self, session_factory: type, timeout: float = 30.0, native_case: str | None = None
    ) -> HostResult:
        config = RunConfig(
            name="native_transition_oracle" if native_case else "boot_managers",
            run_dir=self.run_dir,
            seed=1,
            timeout_seconds=timeout,
            use_gdb=True,
            native_case=native_case,
        )

        def transport_factory(
            _use_gdb: bool,
            executable: Path,
            cwd: Path,
            environment: dict[str, str],
            artifact_dir: Path,
            wine_log_name: str,
        ) -> GdbTransport:
            self.game_environment = environment
            return GdbTransport(
                executable,
                cwd,
                environment,
                artifact_dir,
                wine_log_name,
                session_factory=session_factory,
            )

        dependencies = SessionDependencies(
            executable_provider=lambda: self.root / "Imperialism.exe",
            environment_builder=lambda _prefix: {},
            display_factory=lambda _environment, _log: nullcontext(),
            sandbox_factory=lambda _run_dir, _executable, _fixture: (
                self.root,
                None,
                "asset-hash",
            ),
            prefix_initializer=lambda _prefix, _environment: None,
            path_translator=lambda paths, _environment: [str(path) for path in paths],
            provenance_builder=lambda *_args: {},
            transport_factory=transport_factory,
            screenshot_capture=lambda *_args, **_kwargs: None,
            sleep=lambda _seconds: None,
        )
        return execute_run(config, dependencies)

    def test_native_case_reaches_the_game_process_environment(self) -> None:
        self._run(InferiorExitGdbSession, native_case="city_item_order_increase")
        self.assertEqual(
            self.game_environment["IMPERIALISM_NATIVE_CASE"], "city_item_order_increase"
        )

    def test_transport_failure_cannot_be_overwritten_by_healthy_heartbeat(self) -> None:
        self.run_dir.mkdir()
        stale = self.run_dir / "debug-record.json"
        stale.write_text("stale", encoding="utf-8")
        result = self._run(FailingPollGdbSession, timeout=0.0)

        self.assertEqual(result.classification, "debugger_transport_failure")
        self.assertEqual(result.debugger_transport_error, "GDB transport disappeared")
        session = FailingPollGdbSession.instance
        self.assertIsNotNone(session)
        self.assertTrue(session.closed)
        self.assertEqual(session.process.poll_calls, 0)
        self.assertTrue((self.run_dir / "heartbeat.json").is_file())
        self.assertFalse(stale.exists())

    def test_invariant_stop_is_captured_and_fails_the_run(self) -> None:
        result = self._run(InvariantGdbSession)

        self.assertEqual(result.classification, "runtime_invariant_violation")
        self.assertEqual(
            result.debugger_invariant, "stationed_military_unit_destructor"
        )
        session = InvariantGdbSession.instance
        self.assertIsNotNone(session)
        self.assertEqual(
            session.captured_labels,
            ["invariant-stationed-military-unit-destructor"],
        )
        self.assertEqual(session.process.returncode, -9)

    def test_clean_inferior_exit_is_authoritative_over_live_proxy(self) -> None:
        result = self._run(InferiorExitGdbSession)

        self.assertEqual(result.classification, "exited_without_result")
        self.assertEqual(result.inferior_exit_code, 0)
        self.assertEqual(result.inferior_terminal_reason, "exited-normally")
        self.assertIsNone(result.proxy_exit_code)

    def test_proxy_exit_while_inferior_active_is_transport_failure(self) -> None:
        result = self._run(ProxyExitGdbSession)

        self.assertEqual(result.classification, "debugger_transport_failure")
        self.assertEqual(result.proxy_exit_code, 3)
        self.assertIsNone(result.inferior_exit_code)


if __name__ == "__main__":
    unittest.main()
