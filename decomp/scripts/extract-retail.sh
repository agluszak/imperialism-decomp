#!/usr/bin/env bash
# Verify the English GOG installer and publish the game directory only on success.
set -euo pipefail
umask 077
installer=$1
retail=$2
echo "7f8901424ede02f72a43b67a592fd5fb0cfd9a527109f452a74258686dd61ce5  $installer" | sha256sum --check
stage=$(mktemp -d "$retail/.extract.XXXXXX")
trap 'rm -r -- "$stage"' EXIT
innoextract --silent -d "$stage" "$installer"
test -f "$stage/app/Imperialism.exe"
mv -T "$stage/app" "$retail/app"
