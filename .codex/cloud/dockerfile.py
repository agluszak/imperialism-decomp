"""Keep the compiler and the project's LLVM plugin checks in one layer on VFS."""

from pathlib import Path
import sys

# Reuse the canonical plugin build, install and tests. A second RUN would make
# Docker's VFS driver duplicate the full Wine, compiler and LLVM installation.
source = Path(sys.argv[1]).read_text()
start = source.index("RUN cmake ")
end = source.index("COPY entrypoint.py", start)
plugin = source[start:end].strip().removeprefix("RUN ")
plugin = plugin.replace(
    "cmake --build /tmp/imperialism-clang-tidy-plugin/build ",
    "cmake --build /tmp/imperialism-clang-tidy-plugin/build -j2 ",
)

print(r"""FROM debian:trixie-slim
ENV PATH="/opt/wine/bin:${PATH}" WINEDLLOVERRIDES="mscoree,mshtml,winemenubuilder.exe=" WINEDEBUG="-all"
RUN --mount=type=bind,from=wine,target=/stage/wine \
    --mount=type=bind,from=tools,target=/stage/tools \
    --mount=type=bind,target=/src \
    set -eu; \
    echo 'deb http://deb.debian.org/debian trixie-backports main' > /etc/apt/sources.list.d/backports.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends python3 libfreetype6 libfontconfig1 libx11-6 libxext6 libunwind8 libgnutls30t64 cmake ninja-build g++ ca-certificates git unzip wget 7zip; \
    apt-get install -y --no-install-recommends -t trixie-backports clang-21 clang-tidy-21 lld-21 llvm-21-dev libclang-21-dev libclang-cpp21-dev; \
    apt-get clean; rm -rf /var/lib/apt/lists/*; \
    for cmd in clang clang++ llvm-ar llvm-rc llvm-objdump llvm-readobj lld-link; do ln -sf "/usr/lib/llvm-21/bin/$cmd" "/usr/bin/$cmd"; done; \
    ln -sf clang-21 /usr/bin/clang-cl; ln -sf llvm-ar /usr/bin/llvm-lib; \
    cp /src/entrypoint.py /entrypoint.py; cp -a /src/clang-tidy-plugin /tmp/imperialism-clang-tidy-plugin; \
    cp -a /stage/wine /opt/wine; wineboot --init; wineserver --wait; \
    mkdir -p /root/.wine/drive_c/msvc; \
    cp -a /stage/tools/msvc/* /root/.wine/drive_c/msvc/; \
    cp -a /stage/tools/cmake /stage/tools/jom /stage/tools/dxsdk /root/.wine/drive_c/; \
    wine 'C:\windows\syswow64\cmd.exe' /c echo Win32; wine 'C:\msvc\bin\cl.exe'; wineserver --wait; \
""".rstrip())
print("    " + plugin)
print('ENTRYPOINT ["python3", "/entrypoint.py"]')
