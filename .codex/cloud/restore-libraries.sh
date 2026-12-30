#!/usr/bin/env bash
# Materialize the two Git LFS archives from the pinned compiler. Preserve local edits.
set -euo pipefail
cd "$1"
if ! git config --get filter.lfs.clean >/dev/null; then
    git lfs install --local --skip-repo --skip-smudge
fi
restore_library() {
    local path="decomp/vendor/msvc500/lib/$1" source="$2"
    local expected
    expected=$(git show ":$path" | sed -n 's/^oid sha256://p')
    [[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo "Missing LFS pointer for $path" >&2; return 1; }
    if [[ -f "$path" ]] && echo "$expected  $path" | sha256sum --check --status; then
        return
    fi
    if [[ -e "$path" ]] && ! git show ":$path" | cmp -s - "$path"; then
        echo "Preserving unexpected local contents of $path" >&2
        return 1
    fi
    echo "$expected  $source" | sha256sum --check
    git lfs clean < "$source" | cmp - <(git show ":$path")
    git lfs checkout "$path"
    echo "$expected  $path" | sha256sum --check
}
restore_library libcmt.lib "$2/lib/libcmt.lib"
restore_library nafxcw.lib "$2/mfc/lib/nafxcw.lib"
