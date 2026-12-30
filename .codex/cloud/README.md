# Win32 tools for Codex Cloud

Use this setup in the Imperialism Codex Cloud environment for Visual C++ 5.0 builds,
Wine debugging and live C++/Rust comparisons. From the repository root, run

```bash
bash .codex/cloud/setup.sh
source /workspace/.imperialism/activate
```

The first command can also run at the end of the environment's install script after
checkout and base setup. Repeat it if the Docker daemon or tool cache is reset.
The second command activates the tools in the current shell. Set `IMPERIALISM_TOOLS`
to change the cache directory and source the `activate` file in that directory.

## Prerequisites

- Linux x86-64 with 32-bit compatibility mode and native `modify_ldt` available.
- The project's cloud base tools, including Bash, GCC, Make, patch, curl, dpkg-deb,
  tar, gzip, xz, unzip, file, Git LFS, Python, uv, just, Xvfb, GDB and Docker with
  BuildKit. The first install downloads toolchains and Debian packages and needs
  several GB of temporary space. The Rust suite also requires the usual
  [Rust dependencies](../../rust/README.md).
- For live tests, supply a legally installed game with its assets using `ORIGINAL_BINARY`.
  If the private installer is present at `/workspace/.imperialism/retail/download.part`,
  the script checks its digest and uses innoextract to unpack it locally. Keep game
  files and compiler binaries out of Git.

## Verification

Setup runs a real i386 executable in a temporary prefix, reads its 32-bit instruction
pointer through the WineDbg GDB proxy and builds `imperialism-msvc500:latest`.
The image runs MSVC and the project's LLVM plugin tests during the build. With
the game installed, smoke-test the complete path from the repository root with

```bash
(cd decomp && just runtime-test-build 4 && just runtime-run turn_event_queue_bounds)
(cd rust && cargo test --locked -p imperialism-testkit --test native -- --ignored --exact city::city_item_order_increase)
```

## Why this setup differs in the cloud

Wine 11 normally uses the i386 system call ABI for `set_thread_area`. This kernel
can execute 32-bit code with that ABI disabled. The [Wine patch](wine11-ldt.patch)
uses per-thread LDT entries via the native x86-64 system call and restores the
thread selector after signals. Only Wine's Unix `ntdll.so` is rebuilt.
A 64-bit `system32/cmd.exe` check alone misses failures in this path.

The cloud image builds in one layer because Docker's VFS driver copies each
parent layer. It reuses the [standard image's](../../decomp/docker/msvc500/Dockerfile)
entry point and plugin checks. Running `just docker-build` would replace it with an
image that needs the i386 kernel ABI. The two MSVC library archives are restored
from the compiler only when they match the checkout's Git LFS pointers.

The patch modifies Wine 11.0 `dlls/ntdll/unix/signal_x86_64.c`, copyright 1999,
2005 Alexandre Julliard, distributed under
[LGPL-2.1-or-later](https://github.com/wine-mirror/wine/blob/wine-11.0/COPYING.LIB).
