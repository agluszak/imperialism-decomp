"""Verify WineDbg's 32-bit target support using the project's real GDB proxy."""
import os
from pathlib import Path
import re

from tools.runtime.gdb_script import (
    create_wine_prefix,
    launch_proxy,
    run_gdb,
    shut_down_wine_prefix,
)

root, env = create_wine_prefix()
try:
    target = Path(env["WINEPREFIX"]) / "drive_c/windows/syswow64/cmd.exe"
    os.environ["ORIGINAL_BINARY"] = str(target)
    proxy = launch_proxy(None, env, target)
    try:
        output = run_gdb(proxy.port, "info registers eip\nx/i $eip\n", 30)
        if not re.search(r"^eip\s+0x[0-9a-f]+", output, re.MULTILINE):
            raise SystemExit("Failed to read the 32-bit instruction pointer\n" + output)
        print("WineDbg and GDB read the PE32 instruction pointer")
    finally:
        proxy.close()
finally:
    shut_down_wine_prefix(root, env)
