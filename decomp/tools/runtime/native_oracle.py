"""Direct Wine launch for C++ native transition cases.

Keep session.execute_run() for sandbox, Xvfb, and process control. Rust and
retail checkpoint comparisons consume the native result bundle directly.
"""

from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import sys
import tempfile
import time

from tools.runtime.catalog import find_test
from tools.runtime.models import HostResult, JsonObject, RunConfig
from tools.runtime.protocol import load_captures, read_json_file, validate_result
from tools.runtime.session import execute_run


REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_DIR = REPO_ROOT / "build-runtime-tests"
NATIVE_ORACLE = "native_transition_oracle"
REQUIRED_CAPTURES = ("before", "case", "after", "result")

ExecuteFn = Callable[[RunConfig], HostResult]


def fixture_directory() -> Path:
    override = os.environ.get("IMPERIALISM_SAVE_FIXTURES")
    return Path(override) if override else REPO_ROOT.parent / "fixtures" / "retail"


def runtime_result_dir() -> Path:
    override = os.environ.get("IMPERIALISM_RUNTIME_RESULT_DIR")
    if override:
        return Path(override)
    # Standalone invocations need independent sandboxes just like the Rust tests.
    parent = BUILD_DIR / "runtime-results"
    parent.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    return Path(tempfile.mkdtemp(prefix=f"{NATIVE_ORACLE}-{stamp}-", dir=parent))


def _save_path(game_dir: Path, captures: JsonObject, name: str) -> Path:
    capture = captures[name]
    if (
        not isinstance(capture, dict)
        or capture.get("save") != f"{name}.imp"
        or not isinstance(capture.get("ephemeral"), dict)
    ):
        raise ValueError(f"invalid save-backed {name} capture")
    for directory in ("Save", "save"):
        source = game_dir / directory / f"rt_native_{name}.imp"
        if source.is_file() and source.stat().st_size:
            return source
    raise ValueError(f"missing or empty native {name} save under {game_dir}")


def _publish_transition(config: RunConfig, host: HostResult) -> None:
    result_path = config.run_dir / "result.json"
    result = read_json_file(result_path)
    # A heartbeat can expire during shutdown after both files were committed.
    # Only a complete, validated bundle may win over that host-initiated stop.
    if host.classification != "heartbeat_stopped" or result is None:
        if host.classification is not None:
            raise ValueError(host.classification)
        if host.inferior_exit_code not in {None, 0}:
            raise ValueError(f"process exited {host.inferior_exit_code}")
    if result is None:
        raise ValueError("missing or invalid result.json")
    validate_result(result, config.name, config.seed)
    if result["status"] != "passed":
        raise ValueError(result.get("failure") or result["status"])
    if result["captures_path"] != "captures.json":
        raise ValueError(f"unexpected native captures_path {result['captures_path']!r}")
    captures = load_captures(result, result_path)
    if "native_case" not in captures:
        raise ValueError("missing native_case capture. Rebuild with `just runtime-test-build`")
    if captures["native_case"] != config.native_case:
        raise ValueError(
            f"driver ran case {captures['native_case']!r}, requested {config.native_case!r}"
        )
    missing = [name for name in REQUIRED_CAPTURES if name not in captures]
    if missing:
        raise ValueError(f"missing capture(s) {', '.join(missing)}")

    # Check both saves before publishing either. They live in this same
    # per-run directory, so no additional read/copy of either save is needed.
    before = _save_path(host.game_dir, captures, "before")
    after = _save_path(host.game_dir, captures, "after")
    published_before = config.run_dir / "before.imp"
    published_before.hardlink_to(before)
    try:
        (config.run_dir / "after.imp").hardlink_to(after)
    except OSError:
        published_before.unlink()
        raise


def _diagnostics(host: HostResult) -> str:
    # Rust drops the per-case temporary directory on failure. Include the
    # last game action and Wine output while the artifacts still exist.
    detail = ""
    if host.phase or host.action:
        detail += f" (phase={host.phase}, action={host.action})"
    try:
        with (host.artifact_dir / "wine.log").open("rb") as log:
            size = log.seek(0, os.SEEK_END)
            log.seek(max(0, size - 4096))
            tail = log.read().decode(errors="replace").strip()
    except OSError:
        return detail
    return detail + (f"\n{tail}" if tail else "")


def _fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def run_native_transition(
    case: str,
    *,
    seed: int = 1,
    timeout_seconds: float | None = None,
    result_dir: Path | None = None,
    execute: ExecuteFn = execute_run,
    fixture_dir: Path | None = None,
) -> int:
    spec = find_test(NATIVE_ORACLE)
    if spec is None or spec.fixture is None:
        return _fail(f"catalog is missing {NATIVE_ORACLE}")
    if seed < 1:
        return _fail("--seed must be a positive integer")
    fixture = (fixture_dir or fixture_directory()) / spec.fixture.filename
    if not fixture.is_file():
        return _fail(f"missing save fixture {fixture}")

    run_dir = result_dir if result_dir is not None else runtime_result_dir()
    run_dir.mkdir(parents=True, exist_ok=True)
    artifacts = ("result.json", "captures.json", "before.imp", "after.imp", "game", "fixtures")
    if any((run_dir / name).exists() for name in artifacts):
        return _fail(f"native transition {case}: previous run artifacts in {run_dir}")

    config = RunConfig(
        name=NATIVE_ORACLE,
        run_dir=run_dir,
        seed=seed,
        timeout_seconds=spec.default_timeout if timeout_seconds is None else timeout_seconds,
        use_gdb=False,
        fixture=fixture,
        native_case=case,
    )
    host = execute(config)
    try:
        _publish_transition(config, host)
    except (ValueError, OSError) as error:
        return _fail(f"native transition {case}: {error}{_diagnostics(host)}")

    print(f"native-oracle {case}: passed ({run_dir})", file=sys.stderr)
    return 0
