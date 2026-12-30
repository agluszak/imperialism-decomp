#!/usr/bin/env bash
# Restage the compiler and Windows build tools from decomp/docker/msvc500/Dockerfile
# without using the cloud Docker daemon's disk-intensive VFS layer copies.
set -euo pipefail

dest=$1
mkdir -p "$dest"
dest=$(realpath "$dest")
work=$(mktemp -d "$dest/.tools.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
fetch() {
    curl -fsSL --retry 3 "$2" -o "$1"
    echo "$3  $1" | sha256sum --check
}

if ! test -d "$dest/msvc"; then
    fetch msvc.tar.gz https://codeload.github.com/archaic-msvc/msvc500/tar.gz/8abf95ce980161ad87b0b02402269cce76988953 \
        4f3f44520c8fa53014200eb678beddd52ab2745de8365c92bd3cb16c677809a1
    mkdir msvc
    tar -xzf msvc.tar.gz --strip-components=1 -C msvc
    mv msvc "$dest/"
fi

if ! test -d "$dest/dxsdk"; then
    fetch 7zip.deb 'https://deb.debian.org/debian/pool/main/7/7zip/7zip_25.01+dfsg-1~deb13u2_amd64.deb' \
        b2cb210bee3be6a10230b38b8645d71846d19364b157f44fd08e1a54cae1652f
    dpkg-deb -x 7zip.deb 7zip
    fetch idx5sdk.exe https://archive.org/download/idx5sdk/idx5sdk.exe \
        6cde9ba718866e21e8b197b599fc9193a9044b8159af8baddbefec16ae531b51
    7zip/usr/lib/7zip/7z x -bd -y idx5sdk.exe DX5SDK.EXE >/dev/null
    7zip/usr/lib/7zip/7z x -bd -y DX5SDK.EXE >/dev/null
    mkdir dxsdk
    mv cdrom/sdk/inc dxsdk/include
    mv cdrom/sdk/lib dxsdk/lib
    mv dxsdk "$dest/"
fi

if ! test -d "$dest/jom"; then
    fetch jom.zip https://download.qt.io/official_releases/jom/jom_1_1_3.zip \
        128fdd846fe24f8594eed37d1d8929a0ea78df563537c0c1b1861a635013fff8
    unzip -q jom.zip -d jom
    mv jom "$dest/"
fi

if ! test -d "$dest/cmake"; then
    fetch cmake.zip https://github.com/Kitware/CMake/releases/download/v3.26.6/cmake-3.26.6-windows-i386.zip \
        dc3f535d880d1ffa7cfa86a0eefdc1fc9bf8b9ede59d1deb7a2bb41f0a58d2d4
    unzip -q cmake.zip
    mv cmake-3.26.6-windows-i386 "$dest/cmake"
fi

cd "$dest"
sha256sum --check <<'SUMS'
bf9f9c74f756fed96e13f7f9a4273495c7dde0a1fb968e3ef6d760ad6d73dfeb  msvc/bin/cl.exe
279544809e6353c8e622eb88aea94e86b0258f3c4b8a976373bf4d68a41b63e1  msvc/bin/link.exe
14a84379d318c76760bd550afaece03b5e8b39b49cbf6de7e0f7f0eac8216242  msvc/bin/rc.exe
546bef5a76cf6c394b455096f86fc9525fd588f00811cbf21706f56f2a0ca516  dxsdk/include/dplay.h
fbd8f636bfea34649b850bf89139bf715862f1b3cdb2a3c9ab8a7bbe6cb2e67c  dxsdk/lib/dplayx.lib
eeef4c8c1ec315c4df7314e62a8ad1e44d0d4ebe0979213cba46d0f8975a0ea1  cmake/bin/cmake.exe
700943516856c15675212bbcecc4e3d7580514456f8b6f09d634e98e25296ad4  jom/jom.exe
SUMS
