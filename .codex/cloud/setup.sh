#!/usr/bin/env bash
# Install and check the Win32 toolchain in the Imperialism Codex Cloud environment.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
base=${IMPERIALISM_TOOLS:-/workspace/.imperialism}
mkdir -p "$base"
base=$(realpath "$base")

# The cloud base image provides the native tools and Rust activation. Also
# accept an already provisioned PATH when setting up a separate tools cache.
if [[ -f "$base/activate" ]]; then
    source "$base/activate"
fi
for tool in docker just uv gdb Xvfb git-lfs; do
    command -v "$tool" >/dev/null || {
        echo "Missing $tool. Install the Codex Cloud base tools first (see .codex/cloud/README.md)." >&2
        exit 1
    }
done
docker info >/dev/null

bash "$here/restore-wine.sh" "$base"
bash "$here/restore-msvc.sh" "$base/msvc"
bash "$here/restore-libraries.sh" "$repo" "$base/msvc/msvc"

retail="$base/retail"
if [[ -z "${ORIGINAL_BINARY:-}" && ! -e "$retail/app" && -f "$retail/download.part" ]]; then
    bash "$repo/decomp/scripts/extract-retail.sh" "$retail/download.part" "$retail"
fi

# Persist settings across shell invocations without changing the user profile.
{
    printf 'export PATH=%q:"$PATH"\n' "$base/wine-11.0-ldt/bin"
    echo 'export IMPERIALISM_RUNTIME_DISPLAY=${IMPERIALISM_RUNTIME_DISPLAY:-virtual}'
    echo 'export PRECOMMIT_JOBS=${PRECOMMIT_JOBS:-1}'
    if [[ -f "$retail/app/Imperialism.exe" ]]; then
        printf 'export ORIGINAL_BINARY=${ORIGINAL_BINARY:-%q}\n' "$retail/app/Imperialism.exe"
    fi
    echo 'if [[ -n "${ORIGINAL_BINARY:-}" ]]; then'
    echo '    export IMPERIALISM_RETAIL_DIR=${IMPERIALISM_RETAIL_DIR:-"${ORIGINAL_BINARY%/*}"}'
    echo 'fi'
} >"$base/activate-win32"
hook=$(printf '. %q' "$base/activate-win32")
if [[ ! -f "$base/activate" ]] || ! grep -Fxq "$hook" "$base/activate"; then
    printf '\n%s\n' "$hook" >>"$base/activate"
fi
source "$base/activate-win32"

cd "$repo/decomp"
# A 64-bit-only prefix can carry the same Wine version stamp as WoW64.
# Leave regeneration to the harness on its next use.
for prefix in build-runtime-tests/wineprefix{,-2,-template-*}; do
    if [[ -f "$prefix/.imperialism-template" && ! -f "$prefix/drive_c/windows/syswow64/cmd.exe" ]]; then
        mv "$prefix/.imperialism-template" "$prefix/.imperialism-template.before-win32"
    fi
done
uv run --frozen --system-certs python - < "$here/check_gdb.py"
python3 "$here/dockerfile.py" docker/msvc500/Dockerfile |
    docker build --network host --build-context "wine=$base/wine-11.0-ldt" \
        --build-context "tools=$base/msvc" -t imperialism-msvc500:latest -f - docker/msvc500

if [[ -f "${ORIGINAL_BINARY:-}" ]]; then
    if [[ ! -e .env ]]; then
        printf 'ORIGINAL_BINARY="%s"\nIMPERIALISM_RUNTIME_DISPLAY=virtual\n' "$ORIGINAL_BINARY" >.env
    fi
    just bootstrap-reccmp
else
    echo 'Set ORIGINAL_BINARY in decomp/.env to enable the retail game and live comparisons.' >&2
fi
printf 'Win32 tools ready. Activate with source %q\n' "$base/activate"
