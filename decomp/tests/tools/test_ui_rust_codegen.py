from __future__ import annotations

import unittest
from pathlib import Path

from tools.ui_rust_codegen import (
    CAPTIONED_FLOATING_WINDOW,
    CheckboxPictures,
    DEFAULT_WINDOW,
    Node,
    PictureSwap,
    PressedOverlay,
    StaticPicture,
    _classify_picture_behavior,
    _emit_node,
    _is_captioned_floating_window,
    _require_picture,
    _require_slider,
    is_current,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class UiRustCodegenTests(unittest.TestCase):
    def test_generated_output_is_current(self) -> None:
        self.assertTrue(is_current(REPO_ROOT))

    def test_siblings_stay_separate_in_children_and_scene_lists(self) -> None:
        window = Node(
            "1", "fwnd", "WIND", "TFloatWindow", None, (0, 0, 100, 50), 1, 1, 1,
            window=CAPTIONED_FLOATING_WINDOW,
        )
        panel = Node("2", "view", "main", "TView", "1", (1, 2, 80, 40), 1, 1, 1)
        panel.children = [
            Node("3", "cntl", "okay", "TControl", "2", (0, 0, 20, 10), 1, 1, 1),
            Node("4", "cntl", "cncl", "TControl", "2", (20, 0, 20, 10), 1, 1, 1),
        ]
        window.children = [
            panel,
            Node("5", "view", "info", "TInfoBarText", "1", (0, 40, 80, 10), 1, 1, 1),
        ]
        self.assertEqual(_emit_node(window, 0), [
            '@retail_node(fourcc!("WIND"), 0, 0, 100, 50)',
            '@captioned_window(bsn_list! {',
            '    @retail_node(fourcc!("main"), 1, 2, 80, 40)',
            '    Children [',
            '        @retail_node(fourcc!("okay"), 0, 0, 20, 10)',
            '        Button',
            '        --',
            '        @retail_node(fourcc!("cncl"), 20, 0, 20, 10)',
            '        Button',
            '    ]',
            '    --',
            '    @retail_node(fourcc!("info"), 0, 40, 80, 10)',
            '    @hover_help_bar()',
            '})',
        ])

    def test_picture_behavior_normalizes_class_and_catalog_evidence(self) -> None:
        pictures = {801, 1111, 4020, 4024, 4025}
        self.assertEqual(
            _classify_picture_behavior(4024, "TPictureButton", "pict", pictures),
            PressedOverlay(4024),
        )
        self.assertEqual(
            _classify_picture_behavior(4024, "T2PictureButton", "pict", pictures),
            StaticPicture(4024),
        )
        self.assertEqual(
            _classify_picture_behavior(4020, "TRightLeftView", "pict", pictures),
            StaticPicture(4020),
        )
        self.assertEqual(
            _classify_picture_behavior(1111, "TUpDownPictureButton", "pict", pictures),
            PictureSwap(1111, 1111),
        )
        self.assertEqual(
            _classify_picture_behavior(800, "TCzechBox", "chkb", pictures),
            CheckboxPictures(800, 801),
        )

    def test_picture_button_keeps_its_hit_area_when_idle(self) -> None:
        button = Node(
            "1", "pict", "DONE", "TPictureButton", None, (4, 453, 112, 19), 1, 1, 1,
            picture_behavior=PressedOverlay(1011),
        )
        self.assertEqual(_emit_node(button, 0), [
            '@retail_node(fourcc!("DONE"), 4, 453, 112, 19)',
            'Button',
            '@retail_picture(1011)',
            'RetailPictureButtonOverlay',
        ])

    def test_missing_slider_and_picture_fail_generation(self) -> None:
        slider = Node(
            "0x0001", "pict", "slid", "TTwoPicSlider", None, (0, 0, 10, 10),
            1, 1, 1, slider=None,
        )
        placard = Node(
            "0x0002", "pict", "plac", "TPlacard", None, (0, 0, 10, 10),
            1, 1, 1, picture_id=None,
        )
        with self.assertRaises(ValueError):
            _require_slider(slider)
        with self.assertRaises(ValueError):
            _require_picture(placard)

    def test_captioned_floating_window_classification_uses_recovered_fields(self) -> None:
        node = Node(
            "0x0001", "fwnd", "WIND", "TFloatWindow", None,
            (0, 0, 320, 200), 1, 1, 1, window=CAPTIONED_FLOATING_WINDOW,
        )
        self.assertTrue(_is_captioned_floating_window(node))
        node.window = DEFAULT_WINDOW
        self.assertFalse(_is_captioned_floating_window(node))


if __name__ == "__main__":
    unittest.main()
