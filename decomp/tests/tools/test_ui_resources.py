import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tools.ui_resources import (
    STRINGS_PATH,
    TEXT_RESOURCES_PATH,
    TextResources,
    UiResourceKey,
    index_ui_views,
    load_text_resources,
    load_text_styles,
)


class UiResourceTests(unittest.TestCase):
    def test_view_ids_are_unique_within_each_file(self) -> None:
        first = {"resource_file": "A.rsrc", "view_id": 16}
        second = {"resource_file": "B.rsrc", "view_id": 16}
        views = index_ui_views({"views": [first, second]})
        self.assertIs(views[UiResourceKey.parse("A.rsrc:0x10")], first)
        with self.assertRaisesRegex(ValueError, "duplicate resource key A.rsrc:16"):
            index_ui_views({"views": [first, first]})

    def test_duplicate_string_keys_fail_loading(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / STRINGS_PATH
            path.parent.mkdir(parents=True)
            path.write_text(
                "resource_file,group_id,string_index,text\nA.rsrc,1,2,first\nA.rsrc,1,2,second\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "duplicate string key"):
                load_text_resources(root)

    def test_duplicate_text_styles_fail_loading(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / TEXT_RESOURCES_PATH
            path.parent.mkdir(parents=True)
            row = {"resource_file": "A.rsrc", "resource_id": 1}
            path.write_text(json.dumps({"text_styles": [row, row]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate text style"):
                load_text_styles(root)

    def test_only_empty_string_sentinels_skip_lookup(self) -> None:
        resources = TextResources({("A.rsrc", 1, 0): "value"}, {})
        key = UiResourceKey("A.rsrc", 16)
        self.assertEqual(resources.value(key, 1, 0), "value")
        for index in (-1, 0xFFFF):
            self.assertEqual(resources.value(key, 1, index), "")
        with self.assertRaisesRegex(ValueError, "A.rsrc:16: missing STR# 1 index 2"):
            resources.value(key, 1, 2)
