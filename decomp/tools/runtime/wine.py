"""Isolated Wine-prefix lifecycle shared by semantic runtime tests."""

from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import fcntl
import hashlib
import json
import shutil
import subprocess
import tempfile


REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_DIR = REPO_ROOT / "build-runtime-tests"
GAME_ASSET_STAMP_NAME = ".imperialism-assets.json"
SETTINGS_KEY = "HKCU\\Software\\SSI\\Imperialism\\Settings"
SEEDED_REGISTRY_VALUES = (
    ("AutoRes", "REG_DWORD", "0"),
    ("Language", None, "ENGLISH"),
)

# Registry seeded only for off-screen (Xvfb) runs. There is no window manager there, so
# Wine's managed-window path has nobody to hand mapping and placement to; Managed=N makes
# Wine own its windows outright instead of waiting on a WM that will never answer.
VIRTUAL_DISPLAY_REGISTRY = (
    ("HKCU\\Software\\Wine\\X11 Driver", "Managed", "N"),
)


def retail_game_dir() -> Path:
    original = os.environ.get("ORIGINAL_BINARY")
    if not original:
        raise SystemExit("Set ORIGINAL_BINARY in .env")
    return Path(original).resolve().parent


def original_executable() -> Path:
    original = os.environ.get("ORIGINAL_BINARY")
    if not original:
        raise SystemExit("Set ORIGINAL_BINARY in .env")
    return Path(original).resolve()


def file_identity(path: Path) -> dict[str, object]:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return {
        "path": str(path),
        "size": path.stat().st_size,
        "sha256": digest.hexdigest(),
    }


def _drive_mappings(prefix: Path) -> list[tuple[Path, str]]:
    """Wine's drive letters as (host target, drive) pairs, longest target first.

    dosdevices/<letter>: is a symlink to the host directory the drive maps to, so the
    translation winepath performs is available by reading the prefix. Longest first so a
    nested mapping wins over the root drive.
    """
    mappings: list[tuple[Path, str]] = []
    for entry in sorted((prefix / "dosdevices").glob("?:")):
        try:
            target = entry.resolve(strict=True)
        except OSError:
            continue
        if target.is_dir():
            mappings.append((target, entry.name.upper()))
    mappings.sort(key=lambda item: len(str(item[0])), reverse=True)
    return mappings


def _translate_locally(path: Path, mappings: list[tuple[Path, str]]) -> str | None:
    resolved = path.resolve()
    for target, drive in mappings:
        if resolved == target:
            return f"{drive}\\"
        if target in resolved.parents:
            tail = str(resolved.relative_to(target)).replace("/", "\\")
            return f"{drive}\\{tail}"
    return None


def windows_paths(paths: list[Path], environment: dict[str, str]) -> list[str]:
    """Translate several host paths to Windows form in one winepath invocation.

    Each winepath call starts its own Wine process, which costs about a second even
    against a warm wineserver -- four separate calls were 4 s of every test's ~5.5 s.
    winepath accepts multiple operands and answers one line each, so the whole set costs
    what a single call did.
    """
    if not paths:
        return []
    prefix = Path(environment.get("WINEPREFIX", ""))
    if prefix.is_dir():
        # Pure-Python translation from the prefix's own drive map. Spawning winepath
        # costs about a second per invocation because it starts a Wine process, and it
        # was the single largest phase in a run once the server was kept warm.
        mappings = _drive_mappings(prefix)
        translated = [_translate_locally(path, mappings) for path in paths]
        if all(item is not None for item in translated):
            return [item for item in translated if item is not None]
    completed = subprocess.run(
        ["winepath", "-w", *[str(path.resolve()) for path in paths]],
        env=environment,
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )
    translated = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if len(translated) != len(paths):
        raise RuntimeError(
            f"winepath returned {len(translated)} paths for {len(paths)} inputs"
        )
    return translated


def windows_path(path: Path, environment: dict[str, str]) -> str:
    return windows_paths([path], environment)[0]


def prefix_environment(prefix: Path) -> dict[str, str]:
    environment = dict(os.environ)
    environment["WINEPREFIX"] = str(prefix)
    environment["WINEDEBUG"] = environment.get("WINEDEBUG", "-all")
    environment.setdefault("WINEDLLOVERRIDES", "mscoree,mshtml=")
    return environment


def populate_wine_prefix(prefix: Path, environment: dict[str, str]) -> None:
    prefix.mkdir(parents=True, exist_ok=True)
    # wineboot can open windows too. Keep the selected display and retarget
    # only the prefix while constructing the template.
    environment = {**environment, "WINEPREFIX": str(prefix)}
    subprocess.run(["wineboot", "--init"], env=environment, check=True, capture_output=True, timeout=180)
    seed_runtime_registry(environment)
    subprocess.run(["wineserver", "--wait"], env=environment, check=False, capture_output=True, timeout=180)


def seed_runtime_registry(environment: dict[str, str]) -> None:
    """Reset runtime-owned registry policy before every attempt.

    A warm wineserver owns the live registry. Import the deletion and all seed
    values together so each attempt needs only one Wine process for the reset.
    """
    settings = SETTINGS_KEY.replace("HKCU", "HKEY_CURRENT_USER", 1)
    lines = [
        "Windows Registry Editor Version 5.00",
        "",
        f"[-{settings}]",
        "",
        f"[{settings}]",
    ]
    for name, value_type, value in SEEDED_REGISTRY_VALUES:
        data = f"dword:{int(value):08x}" if value_type == "REG_DWORD" else f'"{value}"'
        lines.append(f'"{name}"={data}')
    if environment.get("IMPERIALISM_WINE_VIRTUAL_DESKTOP"):
        for key, name, value in VIRTUAL_DISPLAY_REGISTRY:
            driver = key.replace("HKCU", "HKEY_CURRENT_USER", 1)
            lines.extend(["", f"[{driver}]", f'"{name}"="{value}"'])

    # Calling reg.exe directly avoids Wine's start.exe shell. A cold Wine
    # service can inherit output pipes and keep them open after reg.exe exits.
    with (
        tempfile.NamedTemporaryFile(
            mode="w", suffix=".reg", encoding="utf-16", newline="\r\n"
        ) as seed,
        tempfile.TemporaryFile() as log,
    ):
        seed.write("\n".join(lines) + "\n")
        seed.flush()
        path = windows_path(Path(seed.name), environment)
        try:
            subprocess.run(
                ["wine", r"C:\windows\system32\reg.exe", "import", path],
                env=environment,
                check=True,
                stdout=log,
                stderr=subprocess.STDOUT,
                timeout=60,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            log.seek(0)
            if detail := log.read().decode(errors="replace").strip():
                error.add_note(detail)
            raise


def template_identity(wine_version: str, virtual_desktop: bool = False) -> str:
    payload = {
        "seeded_registry_values": SEEDED_REGISTRY_VALUES,
        "virtual_desktop": VIRTUAL_DISPLAY_REGISTRY if virtual_desktop else None,
        "wine_version": wine_version,
    }
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode()).hexdigest()[:16]


def ensure_template_prefix(environment: dict[str, str]) -> Path:
    virtual_desktop = bool(environment.get("IMPERIALISM_WINE_VIRTUAL_DESKTOP"))
    wine_version = subprocess.run(
        ["wine", "--version"], env=environment, capture_output=True, text=True, check=True
    ).stdout.strip()
    identity = template_identity(wine_version, virtual_desktop)
    template = BUILD_DIR / f"wineprefix-template-{identity}"
    stamp = template / ".imperialism-template"
    expected_stamp = json.dumps(
        {"identity": identity, "wine": wine_version},
        sort_keys=True,
    )
    with worktree_lock("wineprefix-template.lock"):
        try:
            if (
                (template / "system.reg").is_file()
                and stamp.read_bytes().strip() == expected_stamp.encode()
            ):
                return template
        except FileNotFoundError:
            pass
        # The lock covers publication. A stale nonempty destination cannot
        # be replaced by rename, so move it aside only once the new copy is ready.
        with tempfile.TemporaryDirectory(dir=BUILD_DIR) as temporary:
            staging = Path(temporary) / "prefix"
            populate_wine_prefix(staging, environment)
            if not (staging / "system.reg").is_file():
                raise RuntimeError(f"Wine failed to initialize its registry in {staging}")
            (staging / stamp.name).write_text(expected_stamp + "\n", encoding="utf-8")
            if template.exists():
                template.rename(Path(temporary) / "stale")
            staging.rename(template)
        return template


# State a run mutates and the next run must not inherit. Everything else in the prefix
# (notably the ~1.2 GB drive_c/windows builtin DLL tree) is effectively read-only, which
# allows each worker to reuse its reserved prefix.
MUTABLE_PREFIX_TREES = (Path("drive_c/users"),)


def worktree_prefixes() -> tuple[Path, Path]:
    """Keep at most two warm servers. Each prefix costs up to 1.3 GB on ext4."""
    return BUILD_DIR / "wineprefix", BUILD_DIR / "wineprefix-2"


@contextmanager
def worktree_lock(name: str):
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    with (BUILD_DIR / name).open("a+b") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield


@contextmanager
def wine_run_lock(*, parallel: bool = False):
    """Reserve one prefix through registry reset, game exit and teardown."""
    primary, secondary = worktree_prefixes()
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    with (BUILD_DIR / "wine-run.lock").open("a+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if parallel else 0))
        except BlockingIOError:
            with worktree_lock("wine-run-2.lock"):
                yield secondary
        else:
            yield primary


def _clone_tree(source: Path, destination: Path) -> None:
    subprocess.run(
        ["cp", "-a", "--reflink=auto", str(source), str(destination)],
        check=True,
        capture_output=True,
        timeout=180,
    )


def _restore_mutable_state(prefix: Path, template: Path) -> None:
    """Reset the parts of the prefix a previous run may have changed.

    Only the user profile is restored from disk. A warm wineserver holds registry hives
    in memory, so `initialize_wine_prefix` resets runtime-owned keys through Wine after
    restoring the profile instead of replacing hive files behind the server's back.
    """
    for relative in MUTABLE_PREFIX_TREES:
        source = template / relative
        if not source.is_dir():
            continue
        target = prefix / relative
        shutil.rmtree(target, ignore_errors=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        _clone_tree(source, target)


def initialize_wine_prefix(prefix: Path, environment: dict[str, str]) -> None:
    """Make `prefix` ready for a run, materializing it from the template on first use.

    Copy the full DLL tree only once per worker. The caller holds its prefix lock
    until teardown, so concurrent runs never share a wineserver.
    """
    template = ensure_template_prefix(environment)
    # The copied stamp identifies both the Wine build and the desktop policy.
    # A virtual prefix has Managed=N and must not be reused on the desktop.
    stamp = prefix / ".imperialism-template"
    if (
        (prefix / "system.reg").is_file()
        and stamp.is_file()
        and stamp.read_bytes().strip() == (template / stamp.name).read_bytes().strip()
    ):
        _restore_mutable_state(prefix, template)
    else:
        if prefix.is_dir():
            shut_down_wine_prefix(environment)
            shutil.rmtree(prefix)
        prefix.parent.mkdir(parents=True, exist_ok=True)
        # An interrupted full copy must never pass the stamp check on retry.
        with tempfile.TemporaryDirectory(dir=prefix.parent) as staging:
            clone = Path(staging) / "prefix"
            _clone_tree(template, clone)
            clone.rename(prefix)
    # Rust reads and compares two saves between launches. Wine's default idle
    # period can expire during that work, forcing the next test to boot again.
    # Disposable debugger prefixes have no next test.
    if prefix in worktree_prefixes():
        subprocess.run(
            ["wineserver", "-p60"],
            env=environment,
            check=False,  # Already running is normal.
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=60,
        )
    seed_runtime_registry(environment)


_GAME_ASSET_EXCLUDED_NAMES = {
    "imperialism.exe",
    "imperialism.exe.gog-original",
    "imperialism.exe.new",
    "imperialism.exe.pre-resource-run.bak",
    "imperialism.exe.recomp",
    "runtime-test-result.json",
}


def _is_game_asset(relative: Path) -> bool:
    if relative.parts and relative.parts[0].casefold() == "save":
        return False
    return relative.name.casefold() not in _GAME_ASSET_EXCLUDED_NAMES


def _game_asset_manifest(source: Path) -> tuple[str, list[dict[str, object]]]:
    """Keep content-addressed templates without hashing the whole install per launch.

    The asset lock protects this disposable index. Always enumerate the source
    directory so additions, removals and renames still change the manifest.
    """
    index = BUILD_DIR / "game-asset-digests.json"
    try:
        cached = json.loads(index.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        cached = {}
    digests = {}
    rows = []
    for path in sorted(candidate for candidate in source.rglob("*") if candidate.is_file()):
        relative = path.relative_to(source)
        if not _is_game_asset(relative):
            continue
        stat = path.stat()
        # ctime covers in-place edits with a restored modification time. The
        # device and inode also distinguish replacements with matching dates.
        key = f"{stat.st_dev}:{stat.st_ino}:{stat.st_size}:{stat.st_mtime_ns}:{stat.st_ctime_ns}"
        digest = cached.get(key) if isinstance(cached, dict) else None
        if not isinstance(digest, str) or len(digest) != 64:
            digest = file_identity(path)["sha256"]
        digests[key] = digest
        rows.append(
            {
                "path": relative.as_posix(),
                "size": stat.st_size,
                "sha256": digest,
            }
        )
    if cached != digests:
        index.write_text(json.dumps(digests), encoding="utf-8")
    serialized = json.dumps(rows, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode()).hexdigest(), rows


def _make_tree_readonly(root: Path) -> None:
    for path in root.rglob("*"):
        path.chmod(0o555 if path.is_dir() else 0o444)
    root.chmod(0o555)


def _remove_tree(root: Path) -> None:
    """Remove a possibly read-only cache staging tree."""
    if not root.exists():
        return
    for path in root.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
    root.chmod(0o755)
    shutil.rmtree(root)


def ensure_game_asset_template() -> tuple[Path, str]:
    source = retail_game_dir()
    with worktree_lock("game-assets.lock"):
        manifest_hash, rows = _game_asset_manifest(source)
        template = BUILD_DIR / f"game-assets-{manifest_hash[:16]}"
        stamp = template / GAME_ASSET_STAMP_NAME
        try:
            metadata = json.loads(stamp.read_text(encoding="utf-8"))
            if metadata.get("manifest_sha256") == manifest_hash:
                return template, manifest_hash
        except (OSError, ValueError):
            pass
        staging = BUILD_DIR / f".{template.name}.build-{os.getpid()}"
        _remove_tree(staging)
        staging.mkdir(parents=True)
        for row in rows:
            relative = Path(str(row["path"]))
            destination = staging / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    "cp",
                    "--reflink=auto",
                    "--preserve=mode,timestamps",
                    str(source / relative),
                    str(destination),
                ],
                check=True,
                capture_output=True,
                timeout=180,
            )
        (staging / stamp.name).write_text(
            json.dumps(
                {
                    "source": str(source),
                    "manifest_sha256": manifest_hash,
                    "file_count": len(rows),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        _make_tree_readonly(staging)
        try:
            staging.rename(template)
        except FileExistsError:
            _remove_tree(staging)
        return template, manifest_hash


def _link_asset_tree(template: Path, game_dir: Path) -> None:
    """Mirror the immutable asset template into `game_dir` using symlinks.

    Only Imperialism.exe and Save/ differ between attempts, so there is no reason to
    duplicate the retail assets per run: they are ~237MB, and copying them per attempt
    cost 27GB across a single session's runs (enough to fill the disk). Directories are
    created for real so the game can still write new files anywhere it likes; every
    asset file becomes a symlink into the read-only template.

    This preserves the previous behaviour rather than loosening it. The old `cp -a`
    copied the template's modes too, so per-run asset files were already 0444 and the
    game could never write through them -- a symlink into a 0444 file denies writes the
    same way, and denies them at the same place.
    """
    for source in template.rglob("*"):
        relative = source.relative_to(template)
        if relative.name == GAME_ASSET_STAMP_NAME:
            continue
        destination = game_dir / relative
        if source.is_dir():
            destination.mkdir(mode=0o755, parents=True, exist_ok=True)
            continue
        destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        destination.symlink_to(source)


def prepare_game_sandbox(
    run_dir: Path, executable: Path, fixture: Path | None = None
) -> tuple[Path, Path | None, str]:
    """Create one writable working tree backed by immutable cached retail assets."""
    template, manifest_hash = ensure_game_asset_template()
    game_dir = run_dir / "game"
    if game_dir.exists():
        raise RuntimeError(f"attempt game sandbox already exists: {game_dir}")
    game_dir.mkdir(parents=True)
    _link_asset_tree(template, game_dir)
    game_dir.chmod(0o755)
    save_dir = game_dir / "Save"
    save_dir.mkdir(mode=0o755)

    sandbox_executable = game_dir / "Imperialism.exe"
    shutil.copy2(executable, sandbox_executable)
    sandbox_executable.chmod(0o555)
    linker_map = executable.with_suffix(".map")
    if linker_map.is_file():
        shutil.copy2(linker_map, sandbox_executable.with_suffix(".map"))

    staged_fixture = None
    if fixture is not None:
        fixture_dir = run_dir / "fixtures"
        fixture_dir.mkdir()
        staged_fixture = fixture_dir / fixture.name
        shutil.copy2(fixture, staged_fixture)
        staged_fixture.chmod(0o444)
    return game_dir, staged_fixture, manifest_hash


def runtime_provenance(
    executable: Path, asset_manifest_sha256: str, display: str | None,
    fixture: Path | None = None,
) -> dict[str, object]:
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    wine_version = subprocess.run(
        ["wine", "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    return {
        "git_commit": commit,
        "runtime_executable": file_identity(executable),
        "original_executable": file_identity(original_executable()),
        "wine_version": wine_version,
        "retail_asset_manifest_sha256": asset_manifest_sha256,
        "display_mode": os.environ.get("IMPERIALISM_RUNTIME_DISPLAY", "virtual"),
        "display": display or os.environ.get("DISPLAY"),
        "fixture": file_identity(fixture) if fixture is not None else None,
    }


def shut_down_wine_prefix(environment: dict[str, str]) -> None:
    subprocess.run(["wineserver", "-k"], env=environment, check=False, capture_output=True)
    subprocess.run(
        ["wineserver", "--wait"], env=environment, check=False, capture_output=True, timeout=60
    )
