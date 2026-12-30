#!/usr/bin/env python3
"""Contracts for immutable seeded Wine-prefix templates."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from tools.runtime import wine


class WinePrefixTemplateTests(unittest.TestCase):
    def test_isolated_runs_use_another_prefix_only_while_the_first_is_busy(self) -> None:
        with tempfile.TemporaryDirectory() as root, patch.object(wine, "BUILD_DIR", Path(root)):
            primary, secondary = wine.worktree_prefixes()
            with wine.wine_run_lock() as held, wine.wine_run_lock(parallel=True) as concurrent:
                self.assertEqual(held, primary)
                self.assertEqual(concurrent, secondary)
                self.assertNotEqual(held, concurrent)
            with wine.wine_run_lock(parallel=True) as reused:
                self.assertEqual(reused, primary)

    def test_only_shared_worktree_prefixes_keep_wine_warm(self) -> None:
        with (
            patch.object(wine, "ensure_template_prefix") as ensure,
            patch.object(wine, "_restore_mutable_state"),
            patch.object(wine, "seed_runtime_registry") as seed,
            patch.object(wine.subprocess, "run") as run,
            tempfile.TemporaryDirectory() as temporary,
            patch.object(wine, "BUILD_DIR", Path(temporary)),
        ):
            template = Path(temporary) / "template"
            template.mkdir()
            (template / ".imperialism-template").write_bytes(b"current")
            ensure.return_value = template
            primary, secondary = wine.worktree_prefixes()
            disposable = Path(temporary) / "debugger"
            for prefix in (primary, secondary, disposable):
                prefix.mkdir()
                (prefix / "system.reg").touch()
                (prefix / ".imperialism-template").write_bytes(b"current")
                wine.initialize_wine_prefix(prefix, wine.prefix_environment(prefix))
            self.assertEqual(
                [(call.args[0], call.kwargs["env"]["WINEPREFIX"]) for call in run.call_args_list],
                [(["wineserver", "-p60"], str(path)) for path in (primary, secondary)],
            )
            self.assertEqual(seed.call_count, 3)

    def test_worktree_refreshes_after_a_change_of_wine_or_display_policy(self) -> None:
        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(wine, "BUILD_DIR", Path(temporary)),
            patch.object(wine, "ensure_template_prefix") as ensure,
            patch.object(wine, "seed_runtime_registry"),
            patch.object(wine, "shut_down_wine_prefix") as shutdown,
            patch.object(wine.subprocess, "run"),
        ):
            template = Path(temporary) / "template"
            template.mkdir()
            (template / "system.reg").write_bytes(b"current settings")
            (template / ".imperialism-template").write_bytes(b"current")
            ensure.return_value = template
            prefix = wine.worktree_prefixes()[0]
            prefix.mkdir()
            (prefix / "system.reg").write_bytes(b"old settings")
            (prefix / ".imperialism-template").write_bytes(b"old")
            environment = wine.prefix_environment(prefix)
            with patch.object(wine, "_clone_tree", side_effect=shutil.copytree) as copy:
                wine.initialize_wine_prefix(prefix, environment)
                wine.initialize_wine_prefix(prefix, environment)
            copy.assert_called_once()
            shutdown.assert_called_once_with(environment)
            self.assertEqual((prefix / "system.reg").read_bytes(), b"current settings")

    def test_interrupted_prefix_copy_is_not_reused(self) -> None:
        def partial_copy(source: Path, destination: Path) -> None:
            destination.mkdir()
            (destination / "system.reg").touch()
            (destination / ".imperialism-template").write_bytes(b"current")
            raise OSError("disk full")

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(wine, "BUILD_DIR", Path(temporary)),
            patch.object(wine, "ensure_template_prefix", return_value=Path("template")),
            patch.object(wine, "_clone_tree", side_effect=partial_copy),
        ):
            prefix = wine.worktree_prefixes()[0]
            with self.assertRaisesRegex(OSError, "disk full"):
                wine.initialize_wine_prefix(prefix, wine.prefix_environment(prefix))
            self.assertFalse(prefix.exists())

    def test_template_recovers_from_a_missing_registry_or_invalid_stamp(self) -> None:
        def populate(path, _env):
            path.mkdir()
            (path / "system.reg").write_bytes(b"fresh")

        with (
            tempfile.TemporaryDirectory() as temporary,
            patch.object(wine, "BUILD_DIR", Path(temporary)),
            patch.object(wine.subprocess, "run", return_value=SimpleNamespace(stdout="wine-11")),
            patch.object(wine, "populate_wine_prefix", side_effect=populate) as boot,
        ):
            template = wine.ensure_template_prefix({})
            stamp = template / ".imperialism-template"
            expected = stamp.read_bytes()
            stamp.write_bytes(expected.strip())
            self.assertEqual(wine.ensure_template_prefix({}), template)
            boot.assert_called_once()
            stamp.write_bytes(b"invalid")
            self.assertEqual(wine.ensure_template_prefix({}), template)
            self.assertEqual(stamp.read_bytes(), expected)
            registry = template / "system.reg"
            registry.unlink()
            self.assertEqual(wine.ensure_template_prefix({}), template)
            self.assertEqual(registry.read_bytes(), b"fresh")
            self.assertEqual(boot.call_count, 3)

    def test_identity_changes_with_current_template_inputs(self) -> None:
        baseline = wine.template_identity("wine-10.0")
        self.assertNotEqual(wine.template_identity("wine-10.1"), baseline)
        with patch.object(
            wine,
            "SEEDED_REGISTRY_VALUES",
            wine.SEEDED_REGISTRY_VALUES + (("Extra", None, "1"),),
        ):
            self.assertNotEqual(wine.template_identity("wine-10.0"), baseline)

    def test_publication_uses_content_addressed_destination_without_deleting_live_template(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old_template = root / "wineprefix-template-old"
            old_template.mkdir()
            (old_template / "keep").write_text("live", encoding="utf-8")

            environment = {
                "WINEPREFIX": str(root / "wineprefix"),
                "DISPLAY": ":42",
                "IMPERIALISM_WINE_VIRTUAL_DESKTOP": "1",
            }

            def run(command, **kwargs):
                if command == ["wine", "--version"]:
                    return SimpleNamespace(stdout="wine-10.0\n")
                self.assertEqual(kwargs["env"]["DISPLAY"], ":42")
                path = Path(kwargs["env"]["WINEPREFIX"])
                self.assertNotEqual(path, root / "wineprefix")
                if command == ["wineboot", "--init"]:
                    (path / "system.reg").write_text("seeded", encoding="utf-8")

            with (
                patch.object(wine, "BUILD_DIR", root),
                patch.dict(os.environ, {"DISPLAY": ":77"}),
                patch.object(wine, "seed_runtime_registry") as seed,
                patch.object(wine.subprocess, "run", side_effect=run),
            ):
                template = wine.ensure_template_prefix(environment)
                second = wine.ensure_template_prefix(environment)

            seed.assert_called_once()
            self.assertEqual(seed.call_args.args[0]["DISPLAY"], ":42")
            self.assertEqual(environment["WINEPREFIX"], str(root / "wineprefix"))

            self.assertEqual(template, second)
            self.assertTrue((old_template / "keep").is_file())
            stamp = json.loads(
                (template / ".imperialism-template").read_text(encoding="utf-8")
            )
            self.assertEqual(
                stamp,
                {
                    "identity": wine.template_identity("wine-10.0", virtual_desktop=True),
                    "wine": "wine-10.0",
                },
            )
            self.assertTrue((template / "system.reg").is_file())


class RuntimeRegistryTests(unittest.TestCase):
    def test_one_import_resets_settings_and_only_seeds_x11_for_virtual_displays(self) -> None:
        settings = r"HKEY_CURRENT_USER\Software\SSI\Imperialism\Settings"
        expected = [
            "Windows Registry Editor Version 5.00",
            "",
            f"[-{settings}]",
            "",
            f"[{settings}]",
            '"AutoRes"=dword:00000000',
            '"Language"="ENGLISH"',
        ]
        virtual = ["", r"[HKEY_CURRENT_USER\Software\Wine\X11 Driver]", '"Managed"="N"']
        for offscreen, lines in ((False, expected), (True, expected + virtual)):
            environment = {"WINEPREFIX": "/tmp/prefix"}
            if offscreen:
                environment["IMPERIALISM_WINE_VIRTUAL_DESKTOP"] = "1"
            with (
                self.subTest(virtual_desktop=offscreen),
                patch.object(wine, "windows_path") as translate,
                patch.object(wine.subprocess, "run") as run,
            ):
                def read_seed(path, env):
                    self.assertEqual(env, environment)
                    self.assertEqual(path.read_bytes().decode("utf-16").splitlines(), lines)
                    return r"Z:\seed.reg"

                translate.side_effect = read_seed
                wine.seed_runtime_registry(environment)
                run.assert_called_once()
                self.assertEqual(
                    run.call_args.args[0],
                    ["wine", r"C:\windows\system32\reg.exe", "import", r"Z:\seed.reg"],
                )
                self.assertEqual(run.call_args.kwargs["env"], environment)
                self.assertTrue(run.call_args.kwargs["check"])
                self.assertFalse(translate.call_args.args[0].exists())

    def test_import_failure_reports_wine_diagnostics(self) -> None:
        def fail(command, **kwargs):
            kwargs["stdout"].write(b"reg: failed to open the file\n")
            raise wine.subprocess.CalledProcessError(1, command)

        with (
            patch.object(wine, "windows_path", return_value=r"Z:\seed.reg"),
            patch.object(wine.subprocess, "run", side_effect=fail),
            self.assertRaises(wine.subprocess.CalledProcessError) as raised,
        ):
            wine.seed_runtime_registry({"WINEPREFIX": "/tmp/prefix"})
        self.assertIn("reg: failed to open the file", raised.exception.__notes__)


class GameSandboxTests(unittest.TestCase):
    def test_asset_hashes_are_reused_only_for_unchanged_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "retail"
            source.mkdir()
            asset = source / "data.gob"
            asset.write_bytes(b"old")
            original_mtime = asset.stat().st_mtime_ns
            with (
                patch.object(wine, "BUILD_DIR", root),
                patch.object(wine, "file_identity", wraps=wine.file_identity) as hashed,
            ):
                initial = wine._game_asset_manifest(source)
                self.assertEqual(wine._game_asset_manifest(source), initial)
                hashed.assert_called_once_with(asset)

                replacement = root / "replacement"
                replacement.write_bytes(b"new")
                os.utime(replacement, ns=(original_mtime, original_mtime))
                replacement.replace(asset)
                changed = wine._game_asset_manifest(source)
                self.assertNotEqual(initial[0], changed[0])
                self.assertEqual(hashed.call_count, 2)

                extra = source / "new.gob"
                extra.write_bytes(b"extra")
                self.assertNotEqual(wine._game_asset_manifest(source)[0], changed[0])
                extra.unlink()
                self.assertEqual(wine._game_asset_manifest(source), changed)
                self.assertEqual(hashed.call_count, 3)

                (root / "game-asset-digests.json").write_text("{", encoding="utf-8")
                self.assertEqual(wine._game_asset_manifest(source), changed)
                self.assertEqual(hashed.call_count, 4)

    def test_attempts_get_clean_writable_trees_with_read_only_cached_assets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            retail = root / "retail"
            (retail / "Data").mkdir(parents=True)
            (retail / "Data" / "asset.gob").write_bytes(b"asset")
            (retail / "Save").mkdir()
            (retail / "Save" / "contamination.imp").write_bytes(b"old")
            (retail / "Imperialism.exe").write_bytes(b"retail")
            runtime_executable = root / "runtime" / "Imperialism.exe"
            runtime_executable.parent.mkdir()
            runtime_executable.write_bytes(b"instrumented")
            runtime_executable.with_suffix(".map").write_text("map", encoding="utf-8")
            fixture = root / "fixture.imp"
            fixture.write_bytes(b"fixture")

            with (
                patch.object(wine, "BUILD_DIR", root / "build"),
                patch.object(wine, "retail_game_dir", return_value=retail),
            ):
                game1, staged_fixture, identity1 = wine.prepare_game_sandbox(
                    root / "attempt-1", runtime_executable, fixture
                )
                cached_asset = next((root / "build").glob("game-assets-*/Data/asset.gob"))
                asset_stamp = json.loads(
                    (cached_asset.parents[1] / wine.GAME_ASSET_STAMP_NAME).read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(
                    set(asset_stamp), {"source", "manifest_sha256", "file_count"}
                )
                self.assertEqual(asset_stamp["manifest_sha256"], identity1)
                # Assets are shared with the immutable template rather than duplicated
                # per attempt: copying them cost ~237MB a run. Cross-attempt isolation
                # now comes from the template being read-only, not from duplication --
                # a stronger guarantee, since a stray write fails instead of silently
                # diverging one attempt's copy.
                staged_asset = game1 / "Data" / "asset.gob"
                self.assertTrue(staged_asset.is_symlink())
                self.assertEqual(staged_asset.resolve(), cached_asset.resolve())
                with self.assertRaises(PermissionError):
                    staged_asset.open("wb")

                # Directories are real, so the game can still create new files.
                (game1 / "Data" / "scratch.tmp").write_bytes(b"scratch")
                (game1 / "Save" / "new.imp").write_bytes(b"new")
                game2, _, identity2 = wine.prepare_game_sandbox(
                    root / "attempt-2", runtime_executable
                )

            self.assertNotEqual(game1, retail)
            self.assertEqual(identity1, identity2)
            self.assertEqual((game1 / "Imperialism.exe").read_bytes(), b"instrumented")
            # The instrumented binary is a real file, not a link into the template --
            # it is the one thing that differs between attempts.
            self.assertFalse((game1 / "Imperialism.exe").is_symlink())
            self.assertFalse((game1 / "Save" / "contamination.imp").exists())
            self.assertFalse((game2 / "Save" / "new.imp").exists())
            self.assertFalse((game2 / "Data" / "scratch.tmp").exists())
            self.assertEqual((game2 / "Data" / "asset.gob").read_bytes(), b"asset")
            self.assertEqual((game2 / "Data" / "asset.gob").stat().st_mode & 0o222, 0)
            self.assertEqual((retail / "Data" / "asset.gob").read_bytes(), b"asset")
            self.assertEqual(
                (retail / "Save" / "contamination.imp").read_bytes(), b"old"
            )
            self.assertFalse((retail / "Save" / "new.imp").exists())
            self.assertIsNotNone(staged_fixture)
            self.assertEqual(staged_fixture.read_bytes(), b"fixture")
            self.assertEqual(staged_fixture.stat().st_mode & 0o222, 0)


if __name__ == "__main__":
    unittest.main()
