"""Run the fast native harness contract executable without launching the game."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import time

from tools.runtime import wine
from tools.runtime.catalog import RuntimeTestSpec, apply_expected_failure
from tools.runtime.display import virtual_display
from tools.runtime.protocol import (
    attach_captures_checksum,
    read_json_file,
    resolve_captures_path,
    validate_result,
    write_empty_captures_sidecar,
)


@wine.wine_run_lock()
def run_harness_selftest(
    spec: RuntimeTestSpec, seed: int, timeout_seconds: float, result_dir: Path
) -> int:
    executable = wine.BUILD_DIR / "ImperialismRuntimeSelfTest.exe"
    if not executable.is_file():
        raise SystemExit(f"missing {executable}; run `just runtime-test-build` first")
    result_dir.mkdir(parents=True, exist_ok=True)
    result_path = result_dir / f"{spec.name}.json"
    native_result_path = result_dir / f"{spec.name}.native-result.json"
    result_path.unlink(missing_ok=True)
    native_result_path.unlink(missing_ok=True)
    prefix = wine.worktree_prefixes()[0]
    environment = wine.prefix_environment(prefix)
    # This is a console executable but still starts Wine services. Use the same
    # isolated server as the game, including for the first run in a cold suite.
    with virtual_display(environment), tempfile.TemporaryFile() as log:
        started = time.monotonic()
        wine.initialize_wine_prefix(prefix, environment)
        command = [
            "wine",
            str(executable.resolve()),
            wine.windows_path(native_result_path, environment),
            spec.name,
            str(seed),
        ]
        # Services can outlive the executable and inherit its output pipes.
        try:
            exit_code = subprocess.run(
                command,
                cwd=wine.BUILD_DIR,
                env=environment,
                check=False,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=timeout_seconds,
            ).returncode
        except subprocess.TimeoutExpired:
            exit_code = None
        log.seek(0)
        diagnostic = log.read().decode(errors="replace").strip()
    duration = time.monotonic() - started
    raw = read_json_file(native_result_path)
    failure = None
    if exit_code is None:
        failure = f"native harness self-test timed out after {timeout_seconds}s; output={diagnostic}"
    elif raw is None:
        failure = f"native harness self-test produced no result; exit={exit_code} output={diagnostic}"
    else:
        try:
            validate_result(raw, spec.name, seed)
            attach_captures_checksum(raw, native_result_path)
        except (ValueError, OSError) as error:
            failure = f"invalid native harness self-test result: {error}"
        else:
            result = dict(raw)
            result["captures_path"] = str(resolve_captures_path(raw, native_result_path).resolve())
    if failure:
        captures_path = write_empty_captures_sidecar(result_dir, f"{spec.name}.captures.json")
        result = {
            "name": spec.name,
            "seed": seed,
            "status": "failed",
            "captures_path": str((result_dir / captures_path).resolve()),
            "failure": failure,
        }
    if result.get("status") == "failed" and not result.get("failure"):
        result["failure"] = "native harness self-test failed"
    if exit_code != 0 and result.get("status") == "passed":
        result["status"] = "failed"
        result["failure"] = f"native harness self-test exited {exit_code}"
    apply_expected_failure(spec, result)
    result["host"] = {
        "execution": "native_harness",
        "duration_seconds": round(duration, 3),
        "exit_code": exit_code,
    }
    result["summary"] = {
        "duration_seconds": round(duration, 3),
        "phase": "finished",
        "classification": "action_timeout" if exit_code is None else None,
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
