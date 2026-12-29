"""Off-screen X display for runtime-test sessions.

Wine maps a real window for every run. On a developer's desktop that steals focus for
the second or two the game lives, which makes the suite unusable while working -- and on
a headless host (CI, a cloud session) there is no display to map into at all. Both are
solved the same way. Give the worktree one private Xvfb server and point Wine
at it across launches.

IMPERIALISM_RUNTIME_DISPLAY selects the display. The default, virtual, keeps
tests off the desktop. Use host to inherit DISPLAY, or specify an existing
display such as :5. Virtual runs set Managed=N because Xvfb has no window
manager to map the game's windows.

Screenshots keep working: `tools.runtime.screenshot` captures by window id against
whatever `DISPLAY` names, so it reads the virtual server without changes.
"""

from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import json
import os
import selectors
import shutil
import signal
import subprocess
import sys
import time

from tools.runtime import wine

# Xvfb writes the display number it chose to a pipe, which avoids racing another
# session for a hard-coded number -- several runtime tests can run concurrently.
# `pass_fds` keeps the descriptor at its original number in the child, so that number
# is what -displayfd receives; there is no need to renumber it.
_STARTUP_TIMEOUT_SECONDS = 10.0
_SCREEN_GEOMETRY = "1920x1080x24"


def _xvfb_binary() -> str | None:
    return shutil.which("Xvfb")


@contextmanager
def virtual_display(environment: dict[str, str], log_path: Path | None = None):
    """Point `environment["DISPLAY"]` at a private Xvfb for the duration.

    Yields the display string in use, or None when running on the explicitly selected
    host display. Virtual mode is isolation policy, not a best-effort convenience: a
    missing or failed Xvfb aborts before Wine can touch an inherited desktop.
    """
    requested = os.environ.get("IMPERIALISM_RUNTIME_DISPLAY", "virtual").strip() or "virtual"
    if requested == "host":
        yield None
        return
    if requested.startswith(":"):
        environment["DISPLAY"] = requested
        yield requested
        return
    if requested != "virtual":
        raise SystemExit(
            "IMPERIALISM_RUNTIME_DISPLAY must be 'virtual', 'host' or a display like ':5'; "
            f"got {requested!r}"
        )

    # A live worktree-scoped Xvfb is reused rather than restarted. wineserver is kept
    # warm across runs and stays bound to whatever display it started on, so a per-run
    # display would leave it pointing at a dead server on the next test.
    # Debugger runs have independent prefixes and bypass the Wine run lock.
    # Serialize lookup and publication only, so they can share the server.
    with wine.worktree_lock("xvfb-display.lock"):
        live = _live_worktree_display()
        display = live[0] if live is not None else _start_worktree_display(log_path)
    environment["DISPLAY"] = display
    environment["IMPERIALISM_WINE_VIRTUAL_DESKTOP"] = "1"
    try:
        yield display
    finally:
        environment.pop("DISPLAY", None)
        environment.pop("IMPERIALISM_WINE_VIRTUAL_DESKTOP", None)


def _start_worktree_display(log_path: Path | None) -> str:
    binary = _xvfb_binary()
    if binary is None:
        raise RuntimeError(
            "IMPERIALISM_RUNTIME_DISPLAY=virtual requires Xvfb on PATH; "
            "use IMPERIALISM_RUNTIME_DISPLAY=host explicitly for the desktop"
        )

    log_handle = log_path.open("wb") if log_path is not None else None
    read_fd, write_fd = os.pipe()
    process: subprocess.Popen[bytes] | None = None
    try:
        process = subprocess.Popen(
            [
                binary,
                "-displayfd",
                str(write_fd),
                "-screen",
                "0",
                _SCREEN_GEOMETRY,
                # There can be no clients between Wine launches. A server reset
                # at that point can disconnect the next client during startup.
                "-noreset",
                "-nolisten",
                "tcp",
            ],
            # A later launch can already be using this worktree display when
            # the previous command's process group is cleaned up.
            start_new_session=True,
            stdin=subprocess.DEVNULL,
            pass_fds=(write_fd,),
            stdout=log_handle if log_handle is not None else subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        os.close(write_fd)
        write_fd = -1

        display_number = _read_display_number(read_fd, process)
        if display_number is None:
            raise RuntimeError(
                f"Xvfb failed to start for virtual runtime display; see {log_path}"
            )

        display = f":{display_number}"
        _record_worktree_display(display, process.pid)
        return display
    except BaseException:
        # Without a published PID no later run can find the detached server.
        if process is not None:
            process.kill()
            process.wait()
        raise
    finally:
        if write_fd != -1:
            os.close(write_fd)
        os.close(read_fd)
        if log_handle is not None:
            log_handle.close()


def _read_display_number(read_fd: int, process: subprocess.Popen[bytes]) -> str | None:
    """Wait for Xvfb to announce its display number; None if it never does."""
    deadline = time.monotonic() + _STARTUP_TIMEOUT_SECONDS
    collected = b""
    with selectors.DefaultSelector() as selector:
        selector.register(read_fd, selectors.EVENT_READ)
        while len(collected) < 32 and selector.select(deadline - time.monotonic()):
            chunk = os.read(read_fd, 32)
            if not chunk or process.poll() is not None:
                return None
            collected += chunk
            if b"\n" in collected:
                number = collected.partition(b"\n")[0]
                return number.decode("ascii") if number.isdigit() else None
    return None


def _display_state_path() -> Path:
    return wine.BUILD_DIR / "xvfb-display.json"


def _live_worktree_display() -> tuple[str, int] | None:
    """Return this worktree's Xvfb display if its server is still running."""
    try:
        state = json.loads(_display_state_path().read_text(encoding="utf-8"))
        pid = int(state["pid"])
        display = str(state["display"])
        if pid <= 0:
            return None
        # A PID can still exist after Xvfb has exited. Linux keeps it for
        # unreaped children and can later give it to a different process.
        if sys.platform == "linux":
            binary = _xvfb_binary()
            if binary is None or not Path(f"/proc/{pid}/exe").samefile(binary):
                return None
        else:
            os.kill(pid, 0)
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return None
    return display, pid


def stop_worktree_display() -> None:
    with wine.worktree_lock("xvfb-display.lock"):
        live = _live_worktree_display()
        if live is not None:
            display, pid = live
            try:
                os.kill(pid, signal.SIGTERM)
                print(f"stopped Xvfb {display} (pid {pid})")
            except ProcessLookupError:
                pass
        _display_state_path().unlink(missing_ok=True)


def _record_worktree_display(display: str, pid: int) -> None:
    path = _display_state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"display": display, "pid": pid}), encoding="utf-8")
