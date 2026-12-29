#!/usr/bin/env python3
"""Scripted gdb against the recomp via the winedbg gdb proxy."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
from pathlib import Path
import shutil
import subprocess
import tempfile

from tools.runtime.debug.session import WineGdbProxy
from tools.runtime.display import virtual_display
from tools.runtime import wine

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_DIR = REPO_ROOT / "build-msvc500"


def create_wine_prefix() -> tuple[Path, dict[str, str]]:
    """Clone a private debugger prefix, leaving the shared game server untouched."""
    with ExitStack() as cleanup:
        parent = Path(tempfile.mkdtemp(prefix="imperialism-runtime-wine-"))
        cleanup.callback(shutil.rmtree, parent)
        prefix = parent / "prefix"
        environment = wine.prefix_environment(prefix)
        # Xvfb belongs to the worktree. Retain the selected display in the
        # debugger's own environment after the temporary override ends.
        with virtual_display(environment):
            wine.initialize_wine_prefix(prefix, environment)
            debugger_environment = environment.copy()
        cleanup.pop_all()
        return parent, debugger_environment


def shut_down_wine_prefix(parent: Path, environment: dict[str, str]) -> None:
    try:
        wine.shut_down_wine_prefix(environment)
    finally:
        shutil.rmtree(parent)


def launch_proxy(
    port: int | None, environment: dict[str, str], executable: Path | None = None
) -> WineGdbProxy:
    if executable is None:
        build = BUILD_DIR / "Imperialism.exe"
        if not build.is_file():
            raise SystemExit(f"Missing {build}; run `just build` first")
        # WineDbg crashes when it finds the VC5 PDB beside the executable.
        # The runtime sandbox stages just the PE, assets and a writable save folder.
        cwd, _, _ = wine.prepare_game_sandbox(Path(environment["WINEPREFIX"]), build)
        executable = cwd / build.name
    else:
        cwd = wine.retail_game_dir()
    proxy = WineGdbProxy(executable, cwd, environment, port=port)
    proxy.start()
    return proxy


def run_gdb(port: int, script: str, seconds: float) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".gdb", delete=False) as script_file:
        script_file.write(script)
        script_path = Path(script_file.name)
    try:
        completed = subprocess.run(
            [
                "timeout",
                "--kill-after=2s",
                f"{seconds}s",
                "gdb",
                "-batch",
                "-nx",
                "-ex",
                "set pagination off",
                "-ex",
                "set confirm off",
                "-ex",
                f"target remote localhost:{port}",
                "-x",
                str(script_path),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        log = completed.stdout + completed.stderr
        if completed.returncode:
            raise SystemExit(f"GDB failed (exit {completed.returncode})\n{log}")
        return log
    finally:
        script_path.unlink()


def cmd_gdb(args: argparse.Namespace) -> int:
    if args.script:
        script = Path(args.script).read_text(encoding="utf-8")
    elif args.ex:
        script = "\n".join(args.ex) + "\n"
    else:
        raise SystemExit("pass --script FILE or one or more --ex commands")
    with ExitStack() as cleanup:
        parent, environment = create_wine_prefix()
        cleanup.callback(shut_down_wine_prefix, parent, environment)
        proxy = launch_proxy(args.port, environment)
        cleanup.callback(proxy.close)
        print(run_gdb(proxy.port, script, args.seconds))
        if args.keep_running:
            cleanup.pop_all()
            proxy_pid = proxy.process.pid if proxy.process is not None else "unknown"
            print(
                "leaving reconnectable Wine debug target running:\n"
                f"  proxy PID: {proxy_pid}\n"
                f"  reconnect: gdb -ex 'target remote localhost:{proxy.port}'\n"
                f"  WINEPREFIX={environment['WINEPREFIX']}\n"
                f"  cleanup: WINEPREFIX={environment['WINEPREFIX']} wineserver -k; "
                f"kill {proxy_pid}"
            )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--script")
    parser.add_argument("--ex", action="append")
    parser.add_argument("--seconds", type=float, default=30)
    parser.add_argument("--port", type=int, help="override the automatically selected proxy port")
    parser.add_argument("--keep-running", action="store_true")
    args = parser.parse_args()
    return cmd_gdb(args)


if __name__ == "__main__":
    raise SystemExit(main())
