from __future__ import annotations

import unittest
from dataclasses import replace
from pathlib import Path

from tools.ui_resources import UiResourceKey
from tools.ui_rust_codegen import (
    CAPTIONED_FLOATING_WINDOW,
    DEFAULT_WINDOW,
    Node,
    TextPresentation,
    _apply_patches,
    _build_tree,
    _emit_components,
    _emit_node,
    _index_nodes,
    _is_captioned_floating_window,
    _load_city_building_actions,
    _parse_mac_node,
    _parse_windows_node,
    _patches_by_view,
    _require_picture,
    _require_slider,
    generate,
    is_current,
    render,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class UiRustCodegenTests(unittest.TestCase):
    def test_generated_output_is_current(self) -> None:
        self.assertTrue(is_current(REPO_ROOT, generate(REPO_ROOT)))

    def test_patches_preserve_source_order_within_each_view(self) -> None:
        first = {"view": "A.rsrc:16", "node": 2}
        other = {"view": "B.rsrc:16", "node": 1}
        last = {"view": "A.rsrc:0x10", "node": 1}
        patches = _patches_by_view([first, other, last])
        self.assertEqual(patches[UiResourceKey("A.rsrc", 16)], [first, last])
        self.assertEqual(patches[UiResourceKey("B.rsrc", 16)], [other])

    def test_windows_child_patches_require_unique_ids_and_text_size(self) -> None:
        key = UiResourceKey("Diplo.rsrc", 2008)
        patch = {
            "view": key.text(), "parent": {"node": 321, "tag": "mkey"},
            "type": "stat", "tag": "nam0", "class": "TDeluxeText",
            "geometry": [44, 19, 70, 25], "family": {"text": {"point_size": 10, "flags": 2}},
        }
        evidence = {
            "overrides": {}, "property_patches": {}, "slider_patches": {},
            "child_patches": _patches_by_view([patch]),
        }
        flat = {}
        _apply_patches(flat, key, evidence)
        child = flat["windows:0x0141:nam0"]
        self.assertEqual(child.parent_id, "0x0141")
        self.assertEqual(child.text, TextPresentation("", 1, 2, 10, 1))
        with self.assertRaisesRegex(ValueError, "duplicate node"):
            _apply_patches(flat, key, evidence)
        del patch["family"]["text"]["point_size"]
        with self.assertRaisesRegex(ValueError, "point_size"):
            _apply_patches({}, key, evidence)

    def test_tree_preserves_sibling_order_when_children_precede_parents(self) -> None:
        first = Node("a", "view", "left", "TView", "row", (0, 0, 1, 1), 1, 1, 1)
        row = Node("row", "view", "row ", "TView", None, (0, 0, 2, 1), 1, 1, 1)
        second = Node("b", "view", "rght", "TView", "row", (1, 0, 1, 1), 1, 1, 1)
        root = _build_tree(_index_nodes([first, row, second]))
        self.assertEqual(root.children, [first, second])

    def test_invalid_hierarchies_fail_before_emission(self) -> None:
        root = Node("root", "view", "base", "TView", None, (0, 0, 2, 1), 1, 1, 1)
        a = Node("a", "view", "left", "TView", "b", (0, 0, 1, 1), 1, 1, 1)
        b = Node("b", "view", "rght", "TView", "a", (1, 0, 1, 1), 1, 1, 1)
        with self.assertRaisesRegex(ValueError, "duplicate node a"):
            _index_nodes([root, a, a])
        with self.assertRaisesRegex(ValueError, "node a has missing parent b"):
            _build_tree(_index_nodes([root, a]))
        with self.assertRaisesRegex(ValueError, "parent cycle"):
            _build_tree(_index_nodes([root, a, b]))

    def test_windows_node_overrides_view_defaults_and_uses_picture_catalog(self) -> None:
        button = _parse_windows_node(
            {
                "id": "okay", "parent": "dialog", "type": "pict", "tag": "okay",
                "class": "TUpDownPictureButton", "geometry": [249, 89, 61, 24],
                "state": 0, "family": {"picture_id": 9410},
            },
            {"state": 1, "input_gate": 0},
        )
        self.assertEqual((button.state, button.enabled, button.input_gate), (0, 1, 0))
        self.assertEqual(button.parent_id, "dialog")
        self.assertEqual(button.picture_id, 9410)
        self.assertIn("@retail_picture_swap(9410, 9411)", _emit_components(button, {9410, 9411}))
        self.assertIn("@retail_picture_swap(9410, 9410)", _emit_components(button, {9410}))

    def test_present_picture_button_uses_the_enabled_override(self) -> None:
        button = _parse_mac_node(
            {
                "offset": 1, "type_code": "pict", "tag": "end ", "class_name": "TPictureButton",
                "geometry": {"x": 5, "y": 32, "width": 31, "height": 51},
                "state": 1, "enabled": 0, "input_gate": 1, "family": {"picture_id": 4024},
            },
            UiResourceKey("Transport.rsrc", 2014),
            {"subs": {}, "node_class_subs": {}},
        )
        self.assertEqual(button.enabled, 1)
        lines = _emit_components(button, {4024, 4025})
        self.assertIn("@retail_pressed_overlay(4024)", lines)
        self.assertNotIn("InteractionDisabled", lines)

    def test_control_state_and_input_gate_are_independent_of_picture_availability(self) -> None:
        checkbox = Node(
            "0x0001", "chkb", "flag", "TCzechBox", None, (0, 0, 16, 16),
            1, 1, 0, control_state=1, picture_id=801,
        )
        lines = _emit_components(checkbox, {800})
        self.assertIn("Checkbox", lines)
        self.assertIn("Checked", lines)
        self.assertIn("InteractionDisabled", lines)
        self.assertIn("@retail_picture_swap(800, 800)", lines)

    def test_disabled_picture_number_emits_one_interaction_gate(self) -> None:
        number = Node(
            "0x0001", "nmbr", "fuel", "TPictureNumberText", None, (89, 214, 36, 17),
            1, 0, 1, text=TextPresentation("", 3, 0, 10, 1, color_index=0),
        )
        lines = _emit_components(number, set())
        self.assertIn("Button", lines)
        self.assertIn('@retail_label("", 3, 0, 10, 1, Some(0x0))', lines)
        self.assertEqual(lines.count("InteractionDisabled"), 1)

    def test_text_style_preserves_palette_zero_and_default_black(self) -> None:
        for color, expected in [(None, "None"), (0, "Some(0x0)")]:
            with self.subTest(color=color):
                label = Node(
                    "0x0001", "stat", "text", "TStaticText", None, (0, 0, 24, 10),
                    1, 1, 1, text=TextPresentation("", 1, 0, 10, 1, color_index=color),
                )
                lines = _emit_components(label, set())
                self.assertIn(f'@retail_label("", 1, 0, 10, 1, {expected})', lines)

    def test_centered_captions_and_edits_share_one_style_and_keep_the_top_inset(self) -> None:
        text = TextPresentation("Cost", 0, 1, 9, -1, 0, center_vertically=True)
        caption = Node(
            "1", "stat", "text", "TStaticText", None, (1, 2, 45, 17), 1, 1, 1,
            insets=(0, 3, 5, 1), text=text,
        )
        style = "@retail_centered_text_style(1, 1, 9, -1, Some(0x0), 17, 3)"
        self.assertEqual(_emit_components(caption, set()), ['Text("Cost")', style])
        edit = replace(caption, type_code="edit", class_name="TEditText", max_chars=12)
        self.assertEqual(_emit_components(edit, set()), ['@retail_edit_field("Cost", Some(12))', style])
        edit.text = replace(text, center_vertically=False)
        edit.max_chars = -1
        self.assertEqual(_emit_components(edit, set()), [
            '@retail_edit_field("Cost", None)', "@retail_text_style(1, 1, 9, -1, Some(0x0))",
        ])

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
        self.assertEqual(_emit_node(window, set(), {}), [
            '@retail_node(fourcc!("WIND"), 0, 0, 100, 50)',
            '@captioned_window(bsn_list! {',
            '    @retail_node(fourcc!("main"), 1, 2, 80, 40)',
            '    Children [',
            '        @retail_node(fourcc!("okay"), 0, 0, 20, 10) Button --',
            '        @retail_node(fourcc!("cncl"), 20, 0, 20, 10) Button',
            '    ] --',
            '    @retail_node(fourcc!("info"), 0, 40, 80, 10) @hover_help_bar()',
            '})',
        ])

    def test_only_identical_ordered_controls_share_a_scene_list(self) -> None:
        row = Node("1", "clus", "row1", "TTradeCluster", None, (1, 2, 60, 20), 1, 1, 1)
        button = Node("2", "pict", "okay", "TClickZone", "1", (1, 0, 10, 10), 1, 1, 1, picture_id=5)
        row.children = [button, replace(button, node_id="3", tag="next"),
                        replace(button, node_id="4", tag="back")]
        second = replace(row, node_id="other", tag="row2", geometry=(1, 22, 60, 20), children=[
            replace(child, node_id=f"other{i}", parent_id="other")
            for i, child in enumerate(row.children)
        ])

        def render_rows(other: Node) -> str:
            scenes = [("first", "Trade.rsrc:1", row), ("second", "Trade.rsrc:2", other)]
            return render(scenes, {5, 6})["trade.rs"]

        shared = render_rows(second)
        self.assertEqual(shared.count("-> impl SceneList"), 1)
        self.assertEqual(shared.count("Children [{trade_cluster_1()}]"), 2)
        self.assertIn('retail_view("Trade.rsrc:1", bsn! {', shared)
        self.assertIn('fourcc!("row1"), 1, 2, 60, 20', shared)
        self.assertIn('fourcc!("row2"), 1, 22, 60, 20', shared)
        self.assertLess(shared.index('"okay"'), shared.index('"next"'))
        self.assertLess(shared.index('"next"'), shared.index('"back"'))
        for changed in [
            list(reversed(row.children)),
            [replace(button, geometry=(2, 0, 10, 10)), *row.children[1:]],
            [replace(button, input_gate=0), *row.children[1:]],
            [replace(button, picture_id=6), *row.children[1:]],
            [replace(button, insets=(1, 0, 0, 0)), *row.children[1:]],
        ]:
            with self.subTest(changed=changed):
                source = render_rows(replace(second, children=changed))
                self.assertNotIn("-> impl SceneList", source)

    def test_transport_shares_controls_inside_each_gauge(self) -> None:
        row = Node("1", "pict", "fish", "TTransportPicture", None, (70, 5, 224, 30), 1, 1, 1)
        row.children = [
            Node(tag, "cntl", tag, "TControl", "1", (0, 0, 1, 1), 1, 1, 1)
            for tag in ("left", "rght", "valu")
        ]
        other = replace(row, tag="wood", geometry=(325, 5, 224, 30))
        scenes = [("a", "Transport.rsrc:1", row), ("b", "Transport.rsrc:2", other)]
        source = render(scenes, set())["transport.rs"]
        self.assertEqual(source.count("bsn_list!"), 1)
        for x in (70, 325):
            self.assertIn(f"@transport_allocation_gauge({x}, transport_picture_1())", source)

    def test_matching_toolbars_can_be_shared_across_scene_families(self) -> None:
        bar = Node("1", "clus", "topB", "TToolBarCluster", None, (2, 5, 96, 20), 1, 1, 1)
        bar.children = [
            Node(tag, "cntl", tag, "TControl", "1", (x, 0, 16, 16), 1, 1, 1)
            for tag, x in [("tran", 0), ("city", 32), ("dipl", 64)]
        ]
        outputs = render([
            ("city", "Citymain.rsrc:1", bar),
            ("trade", "Trade.rsrc:2", replace(bar, geometry=(1, 5, 96, 20))),
            ("other", "Trade.rsrc:3", replace(bar, children=list(reversed(bar.children)))),
        ], set())
        self.assertEqual(outputs["mod.rs"].count("-> impl SceneList"), 1)
        for family in ("trade.rs", "city.rs"):
            self.assertEqual(outputs[family].count("Children [{tool_bar_cluster_1()}]"), 1)
        self.assertIn('fourcc!("topB"), 1, 5, 96, 20', outputs["trade.rs"])
        self.assertIn('fourcc!("dipl")', outputs["trade.rs"])

    def test_ship_rows_share_a_pair_of_widgets_with_their_own_parts(self) -> None:
        row = Node("1", "clus", "cls0", "TShipFractionCluster", None, (4, 72, 113, 57), 1, 1, 1)
        row.children = [
            Node("2", "pict", "ship", "TShipPlacard", "1", (0, 0, 100, 57), 1, 1, 1, picture_id=1513),
            Node("3", "cntl", "arro", "TNumberedArrowButton", "1", (100, 0, 11, 41), 1, 1, 1),
        ]
        next_row = replace(row, tag="cls1", geometry=(4, 129, 113, 57))
        panel = Node("0", "view", "unav", "TView", None, (0, 0, 123, 308), 1, 1, 1,
                     children=[row, next_row])
        source = render([("map", "MapView.rsrc:2013", panel)], {1513})["mapview.rs"]
        self.assertEqual(source.count("Children [{ship_fraction_cluster_1()}]"), 2)
        self.assertEqual(source.count("@retail_ship_placard(1513)"), 1)
        self.assertEqual(source.count("@retail_numbered_arrow()"), 1)

    def test_quantity_controls_share_layout_but_keep_their_own_counter_tags(self) -> None:
        row = Node("1", "clus", "clu0", "TCluster", None, (0, 0, 64, 32), 1, 1, 1)
        counter = Node("2", "pict", "num0", "TPicture", "1", (20, 0, 18, 20), 1, 1, 1, picture_id=7)
        label = Node("3", "stat", "numb", "TStaticText", "2", (0, 0, 18, 20), 1, 1, 1,
                     text=TextPresentation("", 1, 0, 12, 1))
        buttons = [
            Node(tag, "cntl", tag, "TControl", "1", (x, 0, 20, 20), 1, 1, 1)
            for tag, x in [("minu", 0), ("plus", 40)]
        ]
        scenes = []
        for i in range(3):
            caption = replace(label, insets=(1, 0, 0, 0)) if i == 2 else label
            picture = replace(counter, tag=f"num{i}", children=[caption])
            cluster = replace(row, tag=f"clu{i}", children=[picture, *buttons])
            scenes.append((f"test_{i}", f"Univ.rsrc:{i}", cluster))
        source = render(scenes, {7})["univ.rs"]
        self.assertEqual(source.count("-> impl SceneList"), 1)
        self.assertIn("counter: FourCc", source)
        self.assertIn("@retail_node(counter, 20, 0, 18, 20)", source)
        for i in range(2):
            self.assertIn(f'quantity_controls_1(fourcc!("num{i}"))', source)
        self.assertIn('@retail_node(fourcc!("num2"), 20, 0, 18, 20)', source)
        self.assertEqual(source.count('fourcc!("numb")'), 2)

    def test_control_class_type_and_catalog_select_the_picture_widget(self) -> None:
        pictures = {801, 1111, 4020, 4024, 4025}
        for cls, code, picture, expected in [
            ("TPictureButton", "pict", 4024, "@retail_pressed_overlay(4024)"),
            ("T2PictureButton", "pict", 4024, "@retail_picture(4024)"),
            ("TRightLeftView", "pict", 4020, "@retail_picture(4020)"),
            ("TUpDownPictureButton", "pict", 1111, "@retail_picture_swap(1111, 1111)"),
            ("TUpDownPictureButton", "pict", 4024, "@retail_picture_swap(4024, 4025)"),
            ("TCzechBox", "pict", 800, "@retail_picture_swap(800, 801)"),
            ("TToggleButton", "chkb", 801, "@retail_picture_swap(800, 801)"),
            ("TMadnessButton", "pict", 4024, "@retail_madness_picture(4024)"),
        ]:
            with self.subTest(cls=cls, code=code, picture=picture):
                node = Node(
                    "1", code, "test", cls, None, (0, 0, 10, 10), 1, 1, 1, picture_id=picture,
                )
                self.assertEqual(_emit_components(node, pictures)[1:], [expected])

    def test_picture_button_keeps_its_hit_area_when_idle(self) -> None:
        button = Node(
            "1", "pict", "DONE", "TPictureButton", None, (4, 453, 112, 19), 1, 1, 1,
            picture_id=1011,
        )
        self.assertEqual(
            " ".join(_emit_node(button, {1011, 1012}, {})),
            '@retail_node(fourcc!("DONE"), 4, 453, 112, 19) Button @retail_pressed_overlay(1011)',
        )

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

    def test_city_action_picture_group_cannot_wrap_to_the_last_slot(self) -> None:
        view = UiResourceKey("Citymain.rsrc", 2011)
        action = {
            "slot": "power_plant", "level": 1, "picture_id": 14990,
            "frame_count": 1, "origin": [0, 0], "frame_size": [1, 1],
        }
        section = {"view": view.text(), "evidence": "test", "actions": [action]}
        with self.assertRaisesRegex(ValueError, "slot or level"):
            _load_city_building_actions(section, view)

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
