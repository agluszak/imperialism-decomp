#!/usr/bin/env bash
# Linux x86-64 hosts without the i386 syscall ABI can still execute PE32 code.
# Rebuild only Wine's host ntdll to allocate WoW64 thread selectors via the LDT.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
base=$1
mkdir -p "$base"
base=$(realpath "$base")
dest=$base/wine-11.0-ldt
work=$(mktemp -d "$base/.wine-build.XXXXXX")
trap 'rm -r -- "$work"' EXIT
cd "$work"

# Cache only verified archives. Never extract a partial or mismatched download.
fetch() {
    local path=$base/$1 url=$2 sha=$3
    if ! echo "$sha  $path" | sha256sum --check --status 2>/dev/null; then
        curl -fsSL --retry 3 "$url" -o "$work/download"
        echo "$sha  $work/download" | sha256sum --check
        mv "$work/download" "$path"
    fi
}

smoke_test() (
    local bin=$1/bin
    unset WINEARCH WINELOADER WINESERVER WINEDLLPATH DISPLAY
    export PATH="$bin:$PATH" WINEPREFIX="$work/prefix" WINEDEBUG=-all
    export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe='
    trap 'timeout 10 "$bin/wineserver" -k >/dev/null 2>&1 || true' EXIT
    timeout 120 "$bin/wine" 'C:\windows\syswow64\cmd.exe' /d /c 'echo WIN32_OK' >"$work/output"
    file -b "$WINEPREFIX/drive_c/windows/syswow64/cmd.exe" | grep -q '^PE32 .*Intel i386'
    tr -d '\r' <"$work/output" | grep -qx WIN32_OK
    echo "$("$bin/wine" --version) SysWOW64 cmd.exe passed"
)

ntdll=lib/wine/x86_64-unix/ntdll.so
if [[ -x "$dest/bin/wine" && -f "$dest/$ntdll" ]]; then
    smoke_test "$dest"
    exit 0
fi

package=wine-11.0-amd64-wow64.tar.xz
fetch "$package" "https://github.com/Kron4ek/Wine-Builds/releases/download/11.0/$package" \
    39574efa1132c3ca0d5c77dd2eddbe4a49cca0d6cc2c290ff4924493a1c40314
fetch wine-11.0.tar.gz https://codeload.github.com/wine-mirror/wine/tar.gz/refs/tags/wine-11.0 \
    f09e8153aa46a581d2b56a5b1363b04832070b9409d9244a68cf482b243ff14a

# Keep the generator toolchain private to this build, even on a minimal image.
deb() {
    local name=${1##*/}
    fetch "$name" "https://deb.debian.org/debian/pool/main/$1" "$2"
    dpkg-deb -x "$base/$name" deps
}
deb f/flex/flex_2.6.4-8.2+b4_amd64.deb \
    75f963765232c356d0a2fb70e780dfa9de2425aca036ec60eefb7fc98a2c905b
deb b/bison/bison_3.8.2+dfsg-1+b2_amd64.deb \
    ce6eb1f7aad18850e32d223a68f54bcbe756d74f138c8ec5460ad9d220f4d335
deb m/m4/m4_1.4.19-8_amd64.deb \
    221b3e224708c1da2a1a88b6824380593579b2254ae7d914afa14cbd5d343334

tar -xzf "$base/wine-11.0.tar.gz"
patch -d wine-wine-11.0 -p1 --batch <"$here/wine11-ldt.patch"
mkdir build
(
    export PATH="$work/deps/usr/bin:$PATH"
    export M4="$work/deps/usr/bin/m4" BISON_PKGDATADIR="$work/deps/usr/share/bison"
    cd build
    ../wine-wine-11.0/configure --enable-win64 --without-x --without-freetype \
        --disable-tests 'CFLAGS=-O2 -g0 -fno-stack-protector'
    make -j"${BUILD_JOBS:-4}" dlls/ntdll/ntdll.so
) >build.log || { tail -n 40 build.log >&2; exit 1; }

mkdir staged
tar -xJf "$base/$package" --strip-components=1 -C staged
install -m 755 build/dlls/ntdll/ntdll.so "staged/$ntdll"
smoke_test "$work/staged"
mv -T staged "$dest"
echo "Installed $dest"
