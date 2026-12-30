#!/usr/bin/env python3
"""Contracts for runtime-test suite aggregation and fixture handling."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from tools.runtime import runner, wine
from tools.runtime.catalog import RuntimeTestSpec
from tools.runtime.cli import clean_worktree_runtime, run_determinism, run_one, run_suite
from tools.runtime.harness_selftest import run_harness_selftest
from tools.runtime.models import HostResult, RunConfig
from tools.runtime.runner import RunnerDependencies
from tools.runtime.runtime_tests import run_test


def suite_args(junit: Path, require_fixtures: bool = False) -> argparse.Namespace:
    return argparse.Namespace(
        suite="full",
        jobs=1,
        timeout=300.0,
        seed=1,
        rerun_seh=False,
        no_gdb=False,
        require_fixtures=require_fixtures,
        junit=junit,
    )


class RuntimeSuiteTests(unittest.TestCase):
    def test_clean_stops_both_wineservers_before_the_shared_display(self) -> None:
        with (
            tempfile.TemporaryDirectory() as root,
            patch.object(wine, "BUILD_DIR", Path(root)),
            patch.object(wine, "shut_down_wine_prefix") as stop,
            patch("tools.runtime.display.stop_worktree_display") as display,
        ):
            prefixes = wine.worktree_prefixes()
            for prefix in prefixes:
                prefix.mkdir()
            display.side_effect = lambda: self.assertEqual(stop.call_count, 2)
            self.assertEqual(clean_worktree_runtime(argparse.Namespace()), 0)
            display.assert_called_once_with()
            self.assertEqual(
                [Path(call.args[0]["WINEPREFIX"]) for call in stop.call_args_list],
                list(prefixes),
            )
            self.assertFalse(any(prefix.exists() for prefix in prefixes))

    @staticmethod
    def _host(run_dir: Path, classification: str | None = None) -> HostResult:
        return HostResult(
            classification=classification,
            display=":test",
            artifact_dir=run_dir,
            duration_seconds=1.25,
            phase_seconds={"run": 1.0},
            phase="finished",
            action="synthetic_action",
            wine_exit=0,
            proxy_pid=None,
            proxy_exit_code=None,
            gdb_pid=None,
            gdb_exit_code=None,
            inferior_pid=123,
            inferior_exit_code=0,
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

    def test_single_run_uses_catalog_timeout_when_not_overridden(self) -> None:
        args = argparse.Namespace(name="custom", seed=1, timeout=None)
        spec = RuntimeTestSpec(
            "custom", "CustomTest", ("full",), "internal_invariant", default_timeout=42.5
        )
        with (
            patch("tools.runtime.cli.find_test", return_value=spec),
            patch("tools.runtime.runtime_tests.run_test", return_value=0) as run_test_mock,
        ):
            self.assertEqual(run_one(args), 0)
        self.assertEqual(run_test_mock.call_args.args[0].timeout, 42.5)

    def test_harness_only_catalog_entry_does_not_use_game_runner(self) -> None:
        args = argparse.Namespace(name="harness", seed=1, timeout=None)
        spec = RuntimeTestSpec(
            "harness",
            "RuntimeHarnessSelfTest",
            ("pr",),
            "internal_invariant",
            execution="harness",
            default_timeout=1.0,
        )
        with (
            patch("tools.runtime.cli.find_test", return_value=spec),
            patch(
                "tools.runtime.harness_selftest.run_harness_selftest", return_value=0
            ) as harness,
            patch("tools.runtime.runtime_tests.run_test") as game,
        ):
            self.assertEqual(run_one(args), 0)
        harness.assert_called_once()
        self.assertEqual(harness.call_args.args[2], spec.default_timeout)
        game.assert_not_called()

    def test_harness_preserves_the_raw_native_envelope(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            build_dir = root / "build"
            build_dir.mkdir()
            (build_dir / "ImperialismRuntimeSelfTest.exe").write_text(
                "placeholder", encoding="utf-8"
            )
            result_dir = root / "results"
            spec = RuntimeTestSpec(
                "harness_contract",
                "RuntimeHarnessSelfTest",
                ("pr",),
                "internal_invariant",
                execution="harness",
            )

            def fake_run(command, **kwargs) -> SimpleNamespace:
                self.assertEqual(kwargs["env"]["WINEPREFIX"], str(build_dir / "wineprefix"))
                self.assertEqual(kwargs["env"]["DISPLAY"], ":42")
                self.assertEqual(kwargs["timeout"], 3.5)
                self.assertEqual(command[2], r"Z:\result.json")
                captures_path = result_dir / f"{spec.name}.captures.json"
                captures_path.write_text("{}\n", encoding="utf-8")
                native = {
                    "name": spec.name,
                    "seed": 7,
                    "status": "passed",
                    "captures_path": captures_path.name,
                }
                (result_dir / f"{spec.name}.native-result.json").write_text(
                    json.dumps(native), encoding="utf-8"
                )
                return SimpleNamespace(returncode=0, stderr="")

            with (
                patch.object(wine, "BUILD_DIR", build_dir),
                patch.object(wine, "initialize_wine_prefix") as initialize,
                patch.object(wine, "windows_path", return_value=r"Z:\result.json"),
                patch.dict(os.environ, {"IMPERIALISM_RUNTIME_DISPLAY": ":42"}),
                patch("tools.runtime.harness_selftest.subprocess.run", side_effect=fake_run),
            ):
                self.assertEqual(run_harness_selftest(spec, 7, 3.5, result_dir), 0)
                initialize.assert_called_once()

            native = json.loads(
                (result_dir / f"{spec.name}.native-result.json").read_text(
                    encoding="utf-8"
                )
            )
            canonical = json.loads(
                (result_dir / f"{spec.name}.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                set(native),
                {"name", "seed", "status", "captures_path"},
            )
            self.assertEqual(
                json.loads(Path(canonical["captures_path"]).read_text(encoding="utf-8")),
                {},
            )
            self.assertIn("host", canonical)
            self.assertIn("summary", canonical)

    def test_harness_timeout_rejects_an_early_success_report(self) -> None:
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(wine, "BUILD_DIR", Path(temporary)),
            patch.object(wine, "initialize_wine_prefix"),
            patch.object(wine, "windows_path", return_value=r"Z:\result.json"),
            patch.dict(os.environ, {"IMPERIALISM_RUNTIME_DISPLAY": ":42"}),
            patch("tools.runtime.harness_selftest.subprocess.run") as run,
        ):
            root = Path(temporary)
            (root / "ImperialismRuntimeSelfTest.exe").touch()
            spec = RuntimeTestSpec(
                "harness", "Harness", ("pr",), "internal_invariant", execution="harness"
            )

            def hang(command, **kwargs):
                (root / "captures.json").write_text("{}", encoding="utf-8")
                report = {
                    "name": spec.name,
                    "seed": 1,
                    "status": "passed",
                    "captures_path": "captures.json",
                }
                (root / "harness.native-result.json").write_text(
                    json.dumps(report), encoding="utf-8"
                )
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])

            run.side_effect = hang
            self.assertEqual(run_harness_selftest(spec, 1, 4.0, root), 1)
            result = json.loads((root / "harness.json").read_text(encoding="utf-8"))
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["summary"]["classification"], "action_timeout")
            self.assertIn("timed out after 4.0s", result["failure"])

    def test_parallel_cases_have_independent_options_and_one_lazy_ui_model_per_suite(self) -> None:
        tests = (
            RuntimeTestSpec(
                "first", "First", ("full",), "internal_invariant", default_timeout=42.5
            ),
            RuntimeTestSpec(
                "second", "Second", ("full",), "internal_invariant", default_timeout=8.0
            ),
        )
        specs = {spec.name: spec for spec in tests}
        cases = {"0x0001": {"nodes": {}, "source": "test"}}
        model = {"functions": {"factory": {"cases": cases}}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = suite_args(root / "runtime.xml", require_fixtures=True)
            args.jobs = 2
            args.no_gdb = True
            barrier = Barrier(args.jobs, timeout=5)
            options = {}
            snapshots = []

            def fake_run(case, dependencies):
                options[case.name] = case
                barrier.wait()
                report = dependencies.ui_oracle({"captures": {"ui_tree": {"snapshots": snapshots}}})
                if snapshots:
                    self.assertEqual(report["status"], "passed")
                else:
                    self.assertIsNone(report)
                (root / f"{case.name}.json").write_text('{"status":"passed"}', encoding="utf-8")
                return 0

            with (
                patch("tools.runtime.cli.RESULT_DIR", root),
                patch("tools.runtime.cli.tests_in_suite", return_value=tests),
                patch("tools.runtime.cli.find_test", side_effect=specs.get),
                patch("tools.runtime.runtime_tests.run_test", side_effect=fake_run),
                patch("tools.runtime.oracles.ui.build_report", return_value=(model, [])) as build,
            ):
                args.timeout = 17.0
                self.assertEqual(run_suite(args), 0)
                self.assertEqual([case.timeout for case in options.values()], [17.0, 17.0])
                build.assert_not_called()
                args.timeout = None
                snapshots.append({"event": 1, "nodes": []})
                for invocation in (1, 2):
                    self.assertEqual(run_suite(args), 0)
                    self.assertEqual(build.call_count, invocation)
                    self.assertEqual(options["first"].timeout, 42.5)
                    self.assertEqual(options["second"].timeout, 8.0)
                    self.assertIsNone(args.timeout)
                    for case in options.values():
                        self.assertTrue(case.no_gdb)
                        self.assertTrue(case.require_fixtures)

    def test_launch_failures_do_not_cancel_the_rest_of_the_suite_or_junit(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            args = suite_args(root / "suite.xml")
            names = ("exit", "error", "missing", "last")
            tests = tuple(
                RuntimeTestSpec(name, name, ("full",), "internal_invariant") for name in names
            )
            (root / "missing.json").write_text('{"status":"passed"}', encoding="utf-8")

            def fake_run(case, dependencies):
                if case.name == "exit":
                    raise SystemExit("fixture not configured")
                if case.name == "error":
                    raise OSError("Wine unavailable")
                if case.name == "last":
                    (root / "last.json").write_text('{"status":"passed"}', encoding="utf-8")
                return 0

            with (
                patch("tools.runtime.cli.RESULT_DIR", root),
                patch("tools.runtime.cli.tests_in_suite", return_value=tests),
                patch("tools.runtime.cli.run_one", side_effect=fake_run),
            ):
                self.assertEqual(run_suite(args), 1)

            suite = ET.parse(args.junit).getroot()
            self.assertEqual(suite.get("tests"), "4")
            self.assertEqual(suite.get("failures"), "3")
            failures = {
                case.get("name"): case.find("failure").get("message")
                for case in suite.findall("./testcase[failure]")
            }
            self.assertIn("fixture not configured", failures["exit"])
            self.assertIn("Wine unavailable", failures["error"])
            self.assertIn("missing.json", failures["missing"])

    def test_determinism_reports_identical_launch_failures_in_every_order(self) -> None:
        spec = RuntimeTestSpec("sample", "Sample", ("full",), "internal_invariant")
        with tempfile.TemporaryDirectory() as temporary:
            results = Path(temporary) / "results"
            args = argparse.Namespace(suite="full", seed=1, gdb=False)
            with (
                patch("tools.runtime.cli.RESULT_DIR", results),
                patch("tools.runtime.cli.tests_in_suite", return_value=(spec,)),
                patch("tools.runtime.cli.run_one", side_effect=OSError("Wine unavailable")),
            ):
                self.assertEqual(run_determinism(args), 1)

            report = json.loads((results / "determinism-full.json").read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "failed")
            self.assertEqual(
                [item["order"] for item in report["findings"]],
                ["same_order_1", "same_order_2", "reverse_order"],
            )
            for item in report["findings"]:
                self.assertEqual(item["kind"], "case_failure")
                self.assertEqual(item["test"], spec.name)
                self.assertIn("Wine unavailable", item["failure"])

    def test_skipped_canonical_result_is_not_counted_as_passed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result_dir = root / "results"
            result_dir.mkdir()
            junit = root / "runtime.xml"

            def fake_run(case, dependencies) -> int:
                name = case.name
                status = "skipped" if name == "load_saved_game" else "passed"
                result = {"name": name, "status": status}
                if status == "skipped":
                    result["failure"] = "missing local retail-derived fixture"
                (result_dir / f"{name}.json").write_text(
                    json.dumps(result), encoding="utf-8"
                )
                return 0

            with (
                patch("tools.runtime.cli.RESULT_DIR", result_dir),
                patch("tools.runtime.cli.run_one", side_effect=fake_run),
            ):
                returncode = run_suite(suite_args(junit))

            suite = ET.parse(junit).getroot()
            self.assertEqual(returncode, 0)
            self.assertEqual(suite.get("skipped"), "1")
            skipped = suite.find("./testcase[@name='load_saved_game']/skipped")
            self.assertIsNotNone(skipped)
            self.assertIn("missing local", skipped.get("message", ""))

    def test_junit_failure_exposes_actionable_attempt_summary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result_dir = root / "results"
            result_dir.mkdir()
            junit = root / "runtime.xml"

            def fake_run(case, dependencies) -> int:
                name = case.name
                failed = name == "boot_managers"
                result = {
                    "name": name,
                    "status": "failed" if failed else "passed",
                }
                if failed:
                    result["failure"] = "primary crashed"
                    result["summary"] = {
                        "duration_seconds": 2.5,
                        "phase": "waiting_for_managers",
                        "classification": "crash",
                        "action": "wait_for_managers",
                        "artifact_path": "/tmp/runtime-bundle",
                        "primary_failure": "primary crashed",
                        "diagnostic_outcomes": [
                            {
                                "kind": "diagnostic_gdb",
                                "status": "passed",
                                "classification": None,
                            }
                        ],
                    }
                (result_dir / f"{name}.json").write_text(
                    json.dumps(result), encoding="utf-8"
                )
                return 1 if failed else 0

            with (
                patch("tools.runtime.cli.RESULT_DIR", result_dir),
                patch("tools.runtime.cli.run_one", side_effect=fake_run),
            ):
                self.assertEqual(run_suite(suite_args(junit)), 1)

            suite = ET.parse(junit).getroot()
            case = suite.find("./testcase[@name='boot_managers']")
            self.assertIsNotNone(case)
            self.assertEqual(case.get("time"), "2.5")
            failure = case.find("failure")
            self.assertIn("phase=waiting_for_managers", failure.get("message", ""))
            self.assertIn("classification=crash", failure.get("message", ""))
            self.assertIn("action=wait_for_managers", failure.get("message", ""))
            self.assertIn("artifacts=/tmp/runtime-bundle", failure.get("message", ""))
            self.assertIn("diagnostic_gdb=passed/none", failure.get("message", ""))

    def test_require_fixtures_turns_missing_fixture_into_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture_dir = root / "fixtures"
            args = argparse.Namespace(
                name="load_saved_game",
                require_fixtures=True,
            )
            with (
                patch("tools.runtime.runtime_tests.BUILD_DIR", root),
                patch("tools.runtime.runtime_tests.fixture_directory", return_value=fixture_dir),
            ):
                returncode = run_test(args)

            result = json.loads(
                (root / "runtime-results/load_saved_game.json").read_text(encoding="utf-8")
            )
            self.assertEqual(returncode, 1)
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["seed"], 1)
            self.assertEqual(
                json.loads(Path(result["captures_path"]).read_text(encoding="utf-8")),
                {},
            )

    def test_seh_rerun_uses_an_isolated_artifact_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = []

            def fake_execute(config: RunConfig) -> HostResult:
                run_dir = config.run_dir
                calls.append(run_dir)
                run_dir.mkdir(parents=True, exist_ok=True)
                label = "primary" if len(calls) == 1 else run_dir.name
                (run_dir / "gdb.log").write_text(label, encoding="utf-8")
                result = {
                    "name": "boot_managers",
                    "seed": 1,
                    "status": "failed",
                    "captures": {},
                }
                (run_dir / "result.json").write_text(
                    json.dumps(result), encoding="utf-8"
                )
                return HostResult(
                    **{
                        **self._host(run_dir, "crash").__dict__,
                        "wine_exit": -1,
                        "inferior_exit_code": -1,
                    }
                )

            args = argparse.Namespace(
                name="boot_managers",
                seed=1,
                timeout=30.0,
                rerun_seh=True,
                no_gdb=False,
                require_fixtures=False,
            )
            with (
                patch("tools.runtime.runtime_tests.BUILD_DIR", root),
            ):
                self.assertEqual(
                    run_test(args, RunnerDependencies(execute=fake_execute)), 1
                )

            self.assertEqual(len(calls), 3)
            self.assertEqual(calls[1], calls[0] / "gdb-rerun")
            self.assertEqual(calls[2], calls[0] / "seh-rerun")
            self.assertEqual((calls[0] / "gdb.log").read_text(encoding="utf-8"), "primary")
            self.assertEqual(
                (calls[1] / "gdb.log").read_text(encoding="utf-8"), "gdb-rerun"
            )
            self.assertEqual(
                (calls[2] / "gdb.log").read_text(encoding="utf-8"), "seh-rerun"
            )

    def test_diagnostic_pass_cannot_replace_failed_primary_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = []

            def fake_execute(config: RunConfig) -> HostResult:
                run_dir = config.run_dir
                calls.append(run_dir)
                status = "failed" if len(calls) == 1 else "passed"
                (run_dir / "captures.json").write_text("{}\n", encoding="utf-8")
                native = {
                    "name": "boot_managers",
                    "seed": 1,
                    "status": status,
                    "captures_path": "captures.json",
                }
                (run_dir / "result.json").write_text(json.dumps(native), encoding="utf-8")
                return self._host(run_dir)

            args = argparse.Namespace(
                name="boot_managers",
                seed=1,
                timeout=30.0,
                rerun_seh=False,
                no_gdb=False,
                require_fixtures=False,
            )
            with (
                patch("tools.runtime.runtime_tests.BUILD_DIR", root),
            ):
                self.assertEqual(
                    run_test(args, RunnerDependencies(execute=fake_execute)), 1
                )

            result = json.loads(
                (root / "runtime-results/boot_managers.json").read_text(encoding="utf-8")
            )
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["failure"], "native runtime reported failure")
            self.assertEqual(result["classification"], "debugger_sensitive_non_reproduction")
            self.assertEqual([attempt["authoritative"] for attempt in result["attempts"]], [True, False])
            self.assertEqual(result["attempts"][1]["status"], "passed")
            self.assertTrue((calls[0] / "native-result.json").is_file())
            self.assertTrue((calls[1] / "native-result.json").is_file())
            primary_native = json.loads(
                (calls[0] / "native-result.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                set(primary_native),
                {"name", "seed", "status", "captures_path"},
            )

    def test_oracle_errors_and_mismatches_coexist_with_native_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def fake_execute(config: RunConfig) -> HostResult:
                run_dir = config.run_dir
                native = {
                    "name": "random_game_easy_skips_capital",
                    "seed": 1,
                    "status": "passed",
                    "captures": {
                        "ui_tree": {
                            "snapshots": [{"event": 1}],
                            "current": None,
                            "capital_confirmation": None,
                        },
                        "map_state": {"wrap": 0},
                    },
                }
                (run_dir / "result.json").write_text(json.dumps(native), encoding="utf-8")
                return self._host(run_dir)

            args = argparse.Namespace(
                name="random_game_easy_skips_capital",
                seed=1,
                timeout=30.0,
                rerun_seh=False,
                no_gdb=True,
                require_fixtures=False,
            )
            with (
                patch("tools.runtime.runtime_tests.BUILD_DIR", root),
            ):
                dependencies = RunnerDependencies(
                    execute=fake_execute,
                    ui_oracle=lambda _result: (_ for _ in ()).throw(
                        ValueError("broken UI model")
                    ),
                    map_oracle=lambda _result, _name, _seed: {
                        "status": "failed",
                        "differences": {"wrap": {}},
                    },
                )
                self.assertEqual(run_test(args, dependencies), 1)

            result = json.loads(
                (
                    root
                    / "runtime-results/random_game_easy_skips_capital.json"
                ).read_text(encoding="utf-8")
            )
            self.assertEqual(result["ui_oracle"]["status"], "error")
            self.assertEqual(result["map_oracle"]["status"], "failed")
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["attempts"][0]["native"]["status"], "passed")
            self.assertIn("map oracle mismatch", result["secondary_failures"])


if __name__ == "__main__":
    unittest.main()


class OutcomeExitCodeTests(unittest.TestCase):
    """A matched ExpectedFailureSpec must not still fail the run.

    ExpectedFailureSpec.classifications lets a spec name the classification a crash
    produces; before this, the classification forced exit 1 regardless, so declaring one
    was pointless -- the repro suite went red while reporting the failure as expected.
    """

    def test_matched_expectation_exits_zero_even_for_a_crashed_inferior(self):
        self.assertEqual(runner.outcome_exit_code("expected_failure", "heartbeat_stopped", 5), 0)
        self.assertEqual(runner.outcome_exit_code("expected_failure", None, None), 0)

    def test_unexpected_classification_or_inferior_exit_still_fails(self):
        self.assertEqual(runner.outcome_exit_code("passed", "crash", 0), 1)
        self.assertEqual(runner.outcome_exit_code("passed", None, 3), 1)

    def test_plain_pass_and_plain_failure(self):
        self.assertEqual(runner.outcome_exit_code("passed", None, 0), 0)
        self.assertEqual(runner.outcome_exit_code("failed", None, 0), 1)
        self.assertEqual(runner.outcome_exit_code(None, None, 0), 1)
