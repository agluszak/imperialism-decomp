"""Run the fast native harness contract executable without launching the game."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from tools.runtime.catalog import RuntimeTestSpec, apply_expected_failure
from tools.runtime.protocol import (
    attach_captures_checksum,
    read_json_file,
    validate_result,
    write_empty_captures_sidecar,
)


def _windows_path(path: Path) -> str:
    return "Z:" + str(path.resolve()).replace("/", "\\")


def run_harness_selftest(
    spec: RuntimeTestSpec, seed: int, build_dir: Path, result_dir: Path
) -> int:
    executable = build_dir / "ImperialismRuntimeSelfTest.exe"
    if not executable.is_file():
        raise SystemExit(f"missing {executable}; run `just runtime-test-build` first")
    result_dir.mkdir(parents=True, exist_ok=True)
    result_path = result_dir / f"{spec.name}.json"
    native_result_path = result_dir / f"{spec.name}.native-result.json"
    result_path.unlink(missing_ok=True)
    native_result_path.unlink(missing_ok=True)
    environment = os.environ.copy()
    environment.setdefault("WINEDEBUG", "-all")
    started = time.monotonic()
    # Wine services may outlive the console test and inherit its pipes. Wait
    # for the executable itself and keep its diagnostic output in a file.
    with tempfile.TemporaryFile() as log:
        completed = subprocess.run(
            [
                "wine",
                str(executable.resolve()),
                _windows_path(native_result_path),
                spec.name,
                str(seed),
            ],
            cwd=build_dir,
            env=environment,
            check=False,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        log.seek(0)
        diagnostic = log.read().decode(errors="replace").strip()
    duration = time.monotonic() - started
    raw = read_json_file(native_result_path)
    if raw is None:
        captures_path = write_empty_captures_sidecar(
            result_dir, f"{spec.name}.captures.json"
        )
        result = {
            "name": spec.name,
            "seed": seed,
            "status": "failed",
            "captures_path": str((result_dir / captures_path).resolve()),
            "failure": (
                "native harness self-test produced no result; "
                f"exit={completed.returncode} output={diagnostic}"
            ),
        }
    else:
        try:
            validate_result(raw, spec.name, seed)
            attach_captures_checksum(raw, native_result_path)
        except (ValueError, OSError) as error:
            captures_path = write_empty_captures_sidecar(
                result_dir, f"{spec.name}.captures.json"
            )
            result = {
                "name": spec.name,
                "seed": seed,
                "status": "failed",
                "captures_path": str((result_dir / captures_path).resolve()),
                "failure": f"invalid native harness self-test result: {error}",
            }
        else:
            result = dict(raw)
            if not Path(str(result.get("captures_path", ""))).is_absolute():
                result["captures_path"] = str(
                    (native_result_path.parent / str(result["captures_path"])).resolve()
                )
    if result.get("status") == "failed" and not result.get("failure"):
        result["failure"] = "native harness self-test failed"
    if completed.returncode != 0 and result.get("status") == "passed":
        result["status"] = "failed"
        result["failure"] = f"native harness self-test exited {completed.returncode}"
    apply_expected_failure(spec, result)
    result["host"] = {
        "execution": "native_harness",
        "duration_seconds": round(duration, 3),
        "exit_code": completed.returncode,
    }
    result["summary"] = {
        "duration_seconds": round(duration, 3),
        "phase": "finished",
        "classification": None,
        "action": "native_harness_self_test",
        "artifact_path": str(result_path),
        "primary_failure": result.get("failure"),
        "expectation_outcome": result.get("expectation_outcome"),
        "diagnostic_outcomes": [],
    }
    result_path.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result.get("status") in {"passed", "expected_failure"} else 1
