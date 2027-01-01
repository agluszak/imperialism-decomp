#!/usr/bin/env python3
"""Generate native Rust BSN UI scenes from committed retail evidence."""

from __future__ import annotations

import argparse
import csv
import json
import re
import subprocess
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from pathlib import Path
from typing import Any, Literal

import yaml

from tools.common.repo import repo_root_from_file, resolve_repo_path
from tools.ui_resources import (
    DEFAULT_CLASSES,
    LAYOUT_FAMILIES,
    MAC_FONT_FAMILY_IDS,
    UiResourceKey,
    load_text_resources,
    load_ui_views,
)

MANIFEST = "config/ui_factory_codegen.yml"
PICTURES_PATH = "vendor/macos_codewarrior/evidence/resources/pictures.csv"
WINDOWS_VIEWS_PATH = "config/ui_factory_windows_views.yml"
DELTAS_PATH = "config/ui_platform_deltas.yml"
RUST_OUT_DIR = "../rust/crates/imperialism-app/src/ui/generated"
RUST_LEGACY_OUT = "../rust/crates/imperialism-app/src/ui/generated.rs"
RUST_CITY_LAYOUT_OUT = (
    "../rust/crates/imperialism-app/src/ui/city/building_layout_generated.rs"
)

CONTAINER_TYPES = frozenset(("view", "clus", "tevw", "wind", "fwnd"))
TEXT_TYPES = frozenset(("stat", "nmbr", "edit"))
ATOMIC_CLASSES = frozenset(
    ("TPlacard", "TArmyPlacard", "TShipPlacard", "TNumberedArrowButton",
     "TIndustryAmtBar", "TRailAmtBar", "TTraderAmtBar", "TTwoPicSlider")
)


@dataclass(frozen=True)
class TextPresentation:
    value: str
    font_family: int
    face_flags: int
    point_size: int
    alignment: int
    color_index: int | None = None
    shadow_color_index: int | None = None
    shadow_offset: tuple[int, int] = (0, 0)
    center_vertically: bool = False


@dataclass(frozen=True)
class WindowPresentation:
    flags: int
    style_type: int
    topmost: int
    resource_6f: int
    resource_6e: int
    captioned_frame: int
    resource_6c: int
    resource_71: int

    @classmethod
    def from_mapping(cls, raw: dict[str, Any]) -> WindowPresentation:
        return cls(
            flags=int(raw["flags"]),
            style_type=int(raw["style_type"]),
            topmost=int(raw["topmost"]),
            resource_6f=int(raw["resource_6f"]),
            resource_6e=int(raw["resource_6e"]),
            captioned_frame=int(raw["captioned_frame"]),
            resource_6c=int(raw["resource_6c"]),
            resource_71=int(raw["resource_71"]),
        )


class PictureBehaviorKind(Enum):
    STATIC = auto()
    SWAP = auto()
    PRESSED_OVERLAY = auto()
    CHECKBOX = auto()
    MADNESS = auto()


@dataclass(frozen=True)
class ControlRule:
    widget: Literal["Button", "Checkbox", "RadioButton", "RetailSidewaysArrow"]
    picture: PictureBehaviorKind = PictureBehaviorKind.STATIC
    enabled_when_present: bool = False


CONTROL_RULES = {
    "T2PictureButton": ControlRule("Button", enabled_when_present=True),
    "TClickZone": ControlRule("Button", PictureBehaviorKind.SWAP),
    "TControl": ControlRule("Button"),
    "TDealTabControl": ControlRule("Button", PictureBehaviorKind.SWAP),
    "TNoHilitePicture": ControlRule("Button", PictureBehaviorKind.SWAP),
    "TPictureButton": ControlRule(
        "Button", PictureBehaviorKind.PRESSED_OVERLAY, enabled_when_present=True
    ),
    "TPictureNumberText": ControlRule("Button", PictureBehaviorKind.SWAP),
    "TTextPictureButton": ControlRule("Button", PictureBehaviorKind.SWAP),
    "TUpDownPictureButton": ControlRule("Button", PictureBehaviorKind.SWAP),
    "TCzechBox": ControlRule("Checkbox", PictureBehaviorKind.CHECKBOX),
    "TMadnessButton": ControlRule("Checkbox", PictureBehaviorKind.MADNESS),
    "TToggleButton": ControlRule("Checkbox"),
    "TCivilianButton": ControlRule("RadioButton", PictureBehaviorKind.SWAP),
    "TOverlayRadioButton": ControlRule("RadioButton", PictureBehaviorKind.SWAP),
    "TRadioPictureButton": ControlRule("RadioButton", PictureBehaviorKind.SWAP),
    "TRadioText": ControlRule("RadioButton"),
    "TRightLeftView": ControlRule("RetailSidewaysArrow"),
    "TSidewaysArrow": ControlRule("RetailSidewaysArrow"),
}


# Node IDs are scoped to a view. Keep resolved nodes distinct across views.
@dataclass(eq=False)
class Node:
    node_id: str
    type_code: str
    tag: str
    class_name: str
    parent_id: str | None
    geometry: tuple[int, int, int, int]
    state: int
    enabled: int
    input_gate: int
    insets: tuple[int, int, int, int] | None = None
    picture_id: int | None = None
    control_state: int | None = None
    text: TextPresentation | None = None
    max_chars: int | None = None
    window: WindowPresentation | None = None
    slider: tuple[int, int, int, int] | None = None
    children: list[Node] = field(default_factory=list)
    show_idle_picture: bool = False


def _rust_enum_variant(value: str) -> str:
    return "".join(part.capitalize() for part in value.split("_"))


def _text_from_patch(text: dict[str, Any]) -> TextPresentation:
    shadow = text.get("shadow_offset", (0, 0))
    return TextPresentation(
        value=str(text.get("value", "")),
        font_family=int(text["font_family"]),
        face_flags=int(text["face_flags"]),
        point_size=int(text["point_size"]),
        alignment=int(text["alignment"]),
        color_index=text.get("color_index"),
        shadow_color_index=text.get("shadow_color_index"),
        shadow_offset=(int(shadow[0]), int(shadow[1])),
        center_vertically=bool(text.get("center_vertically", False)),
    )


def _text_from_windows_child(text: dict[str, Any]) -> TextPresentation:
    return _text_from_patch({
        **text, "value": "", "font_family": text.get("mode", 1),
        "face_flags": text.get("flags", 0), "alignment": 1,
    })


def _require_picture(node: Node) -> int:
    if node.picture_id is None:
        raise ValueError(
            f"{node.tag!r} ({node.class_name}): missing required picture_id"
        )
    return node.picture_id


def _require_slider(node: Node) -> tuple[int, int, int, int]:
    if node.slider is None:
        raise ValueError(
            f"{node.tag!r} ({node.class_name}): missing required two-pic slider facts"
        )
    return node.slider


def _rust_str(value: str) -> str:
    rendered = json.dumps(value, ensure_ascii=False)
    return re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: f"\\u{{{m.group(1)}}}", rendered)


def _fn_name(resource_file: str, resource_id: int) -> str:
    stem = re.sub(r"[^a-z0-9]+", "_", resource_file.removesuffix(".rsrc").casefold()).strip("_")
    return f"{stem}_{resource_id}"


def _fixed24(value: int) -> int:
    if value % 0x100:
        raise ValueError(f"fractional fixed24 value 0x{value:x}")
    return value // 0x100


def _load_node_class_substitutions(rows: list[dict[str, Any]]) -> dict[tuple[str, str], str]:
    substitutions: dict[tuple[str, str], str] = {}
    for index, row in enumerate(rows):
        view = str(row["view"])
        mac_class = str(row["mac_class"])
        windows_class = str(row["windows_class"])
        evidence = str(row.get("evidence", "")).strip()
        if not evidence:
            raise ValueError(f"{DELTAS_PATH}: node_class_substitutions[{index}] missing evidence")
        key = (view, mac_class)
        if key in substitutions:
            raise ValueError(f"{DELTAS_PATH}: duplicate node class substitution for {view} {mac_class}")
        substitutions[key] = windows_class
    return substitutions


def _patches_by_view(rows: list[dict] | None) -> dict[UiResourceKey, list[dict]]:
    patches: dict[UiResourceKey, list[dict]] = {}
    for row in rows or ():
        key = UiResourceKey.parse(row["view"])
        patches.setdefault(key, []).append(row)
    return patches


def _load_evidence(root: Path) -> dict[str, Any]:
    with (root / PICTURES_PATH).open(encoding="utf-8", newline="") as stream:
        picture_ids = {int(row["resource_id"]) for row in csv.DictReader(stream)}
    manifest = yaml.safe_load((root / MANIFEST).read_text(encoding="utf-8"))
    deltas = yaml.safe_load((root / DELTAS_PATH).read_text(encoding="utf-8")) or {}
    win_yaml = yaml.safe_load((root / WINDOWS_VIEWS_PATH).read_text(encoding="utf-8"))
    keys, overrides, win_names = [], {}, []
    for fn in manifest["functions"]:
        for case in fn["cases"]:
            if case.get("rejected"):
                continue
            if case.get("windows_view"):
                win_names.append(str(case["windows_view"]))
                continue
            key = UiResourceKey.parse(str(case["resource"]))
            keys.append(key)
            if case.get("windows_overrides"):
                overrides[key] = [{"node_id": f"0x{int(n):04x}", **p} for n, p in case["windows_overrides"].items()]
    node_sub_rows = deltas.get("node_class_substitutions") or []
    if not isinstance(node_sub_rows, list):
        raise ValueError(f"{DELTAS_PATH}: node_class_substitutions must be a list")
    return {
        "text": load_text_resources(root),
        "pictures": picture_ids,
        "views": load_ui_views(root),
        "keys": sorted(set(keys), key=lambda k: (k.resource_file, k.view_id)),
        "overrides": overrides, "win_names": sorted(set(win_names)),
        "subs": {k: v["windows_class"] for k, v in (deltas.get("class_substitutions") or {}).items()},
        "node_class_subs": _load_node_class_substitutions(node_sub_rows),
        "property_patches": _patches_by_view(deltas.get("node_property_patches")),
        "child_patches": _patches_by_view(deltas.get("windows_child_nodes")),
        "slider_patches": _patches_by_view(deltas.get("two_pic_slider_instances")),
        "windows_views": win_yaml.get("views") or {},
        "city_buildings": deltas.get("city_buildings"),
        "city_building_actions": deltas.get("city_building_actions"),
    }


def _node_id(raw: object) -> str:
    return f"0x{int(str(raw), 0):04x}"


def _resolved_class_name(
    key: UiResourceKey,
    type_code: str,
    raw_class: str | None,
    subs: dict[str, str],
    node_class_subs: dict[tuple[str, str], str],
) -> str:
    class_name = subs.get(str(raw_class), str(raw_class)) if raw_class else DEFAULT_CLASSES[type_code]
    return node_class_subs.get((key.text(), class_name), class_name)


def _parse_mac_node(row: dict, key: UiResourceKey, ev: dict[str, Any]) -> Node:
    type_code, family = str(row["type_code"]), row.get("family", {})
    class_name = _resolved_class_name(
        key, type_code, row.get("class_name"), ev["subs"], ev["node_class_subs"],
    )
    insets = None
    if type_code in LAYOUT_FAMILIES and isinstance(family.get("content_insets"), list):
        insets = tuple(_fixed24(int(v)) for v in family["content_insets"])
    picture_id = int(family["picture_id"]) if type_code in ("pict", "radb", "chkb") and "picture_id" in family else None
    control_state = (
        int(family["control_state"])
        if type_code in ("radb", "chkb") and "control_state" in family
        else None
    )
    text, max_chars = None, None
    if type_code in TEXT_TYPES:
        style_id = family.get("text_style_id")
        style = (
            ev["text"].styles.get((key.resource_file, style_id), {})
            if isinstance(style_id, int)
            else {}
        )
        if type_code == "edit":
            value = ""
            max_chars = int(family.get("max_char_count", 0xFF))
        else:
            value = ev["text"].value(
                key, int(family.get("text_resource_id", 0)),
                int(family.get("text_resource_index", -1)),
            )
        text = TextPresentation(
            value=value,
            font_family=MAC_FONT_FAMILY_IDS.get(str(style.get("font_name", "")).casefold(), 0),
            face_flags=int(style.get("face_flags", 0)),
            point_size=int(style.get("point_size", 0)),
            alignment=int(family.get("text_alignment", 1)),
            center_vertically=type_code == "nmbr",
        )
    geom = row["geometry"]
    window = None
    if type_code in ("wind", "fwnd"):
        window = CAPTIONED_FLOATING_WINDOW if type_code == "fwnd" and family.get("window_flags") == 0x1F40 else DEFAULT_WINDOW
    if class_name == "TInfoBarText" and text is None:
        text = TextPresentation(
            value="",
            font_family=1,
            face_flags=0,
            point_size=12,
            alignment=1,
            color_index=0x28,
            shadow_color_index=0,
            shadow_offset=(1, 1),
        )
    rule = CONTROL_RULES.get(class_name)
    enabled = int(row["enabled"])
    if rule and rule.enabled_when_present and int(row["state"]) != 0:
        enabled = 1
    return Node(
        f"0x{int(row['offset']):04x}",
        type_code,
        str(row["tag"]),
        class_name,
        f"0x{int(row['parent_offset']):04x}"
        if row.get("parent_offset") is not None
        else None,
        (int(geom["x"]), int(geom["y"]), int(geom["width"]), int(geom["height"])),
        int(row["state"]),
        enabled,
        int(row["input_gate"]),
        insets,
        picture_id,
        control_state,
        text,
        max_chars,
        window,
    )


def _parse_windows_node(raw: dict, defaults: dict) -> Node:
    family = raw.get("family", {})
    picture_id = int(family["picture_id"]) if "picture_id" in family else None
    text = None
    spec = family.get("text")
    if isinstance(spec, dict):
        if "font_family" in spec:
            text = _text_from_patch(spec)
        elif "point_size" in spec:
            text = _text_from_windows_child(spec)
    return Node(
        str(raw["id"]), raw["type"], raw["tag"], raw["class"],
        str(raw["parent"]) if raw.get("parent") else None,
        tuple(int(v) for v in raw["geometry"]),
        int(raw.get("state", defaults.get("state", 1))),
        int(raw.get("enabled", defaults.get("enabled", 1))),
        int(raw.get("input_gate", defaults.get("input_gate", 1))),
        insets=tuple(int(v) for v in family["content_insets"]) if "content_insets" in family else None,
        picture_id=picture_id,
        text=text,
        max_chars=int(family["max_chars"]) if "max_chars" in family else None,
        window=WindowPresentation.from_mapping(family["window"]) if family.get("window") else None,
    )


def _index_nodes(nodes: list[Node]) -> dict[str, Node]:
    flat = {}
    for node in nodes:
        if node.node_id in flat:
            raise ValueError(f"duplicate node {node.node_id}")
        flat[node.node_id] = node
    return flat


def _apply_patches(flat: dict[str, Node], key: UiResourceKey, ev: dict[str, Any]) -> None:
    for row in ev["overrides"].get(key, ()):
        node = flat[row["node_id"]]
        if "enabled" in row:
            node.enabled = int(row["enabled"])
        if "content_insets" in row and node.insets is not None:
            node.insets = tuple(int(v) for v in row["content_insets"])
        if "text_source" in row and node.text:
            node.text = replace(node.text, value="")
    for patch in ev["property_patches"].get(key, ()):
        node = flat[_node_id(patch["node"])]
        props = patch["properties"]
        if props.get("show_idle_picture"):
            if node.class_name != "TPictureButton" or node.picture_id is None:
                raise ValueError(f"{key} {node.tag} has no pressed overlay to show")
            node.show_idle_picture = True
        if "text" in props:
            text = props["text"]
            value = node.text.value if node.text else ""
            if "resource_id" in text:
                res = UiResourceKey(text.get("resource_file") or key.resource_file, key.view_id)
                value = ev["text"].value(res, int(text["resource_id"]), int(text["resource_index"]))
            node.text = _text_from_patch({**text, "value": value})
        if "geometry" in props:
            x, y, w, h = node.geometry
            d = int(props["geometry"]["top"])
            node.geometry = (x, y + d, w, h - d)
    for patch in ev["child_patches"].get(key, ()):
        parent_id = _node_id(patch["parent"]["node"])
        node_id = f"windows:{parent_id}:{patch['tag']}"
        if node_id in flat:
            raise ValueError(f"duplicate node {node_id} in {key.text()}")
        child_text = patch["family"].get("text")
        if isinstance(child_text, dict) and "point_size" not in child_text:
            raise ValueError(f"{key.text()}/{node_id}: missing child text point_size")
        raw = {**patch, "id": node_id, "parent": parent_id}
        flat[node_id] = _parse_windows_node(raw, {})
    for patch in ev["slider_patches"].get(key, ()):
        node = flat[_node_id(patch["node"])]
        off = patch["off_string"]
        node.slider = (int(patch["picture_base"]), int(patch["scale"]), int(off["group"]), int(off["index"]))


def _build_tree(flat: dict[str, Node]) -> Node:
    # Dict insertion order is the recovered sibling order. Parents need not
    # precede children, so initialize all child lists before linking any nodes.
    for node in flat.values():
        node.children.clear()
    roots = []
    for node in flat.values():
        if node.parent_id is None:
            roots.append(node)
        elif node.parent_id in flat:
            flat[node.parent_id].children.append(node)
        else:
            raise ValueError(f"node {node.node_id} has missing parent {node.parent_id}")
    if len(roots) != 1:
        raise ValueError(f"expected one root, found {len(roots)}")

    # With one parent per non-root node, only a cycle can leave nodes unreachable.
    unseen = set(flat)
    pending = roots.copy()
    while pending:
        node = pending.pop()
        unseen.remove(node.node_id)
        pending.extend(node.children)
    if unseen:
        raise ValueError(f"parent cycle leaves nodes unreachable: {sorted(unseen)}")
    return roots[0]


def resolve_scenes(evidence: dict[str, Any]) -> list[tuple[str, str, Node]]:
    scenes = []
    for key in evidence["keys"]:
        rows = evidence["views"][key]["nodes"]
        flat = _index_nodes([_parse_mac_node(row, key, evidence) for row in rows])
        _apply_patches(flat, key, evidence)
        scenes.append((_fn_name(key.resource_file, key.view_id), key.text(), _build_tree(flat)))
    for name in evidence["win_names"]:
        view = evidence["windows_views"][name]
        defaults = view.get("defaults", {})
        nodes = [_parse_windows_node(row, defaults) for row in view["nodes"]]
        scenes.append((name, name, _build_tree(_index_nodes(nodes))))
    return scenes


def _emit_picture_art(
    node: Node, picture_ids: set[int], kind: PictureBehaviorKind = PictureBehaviorKind.STATIC,
) -> list[str]:
    picture = node.picture_id
    if picture is None:
        return []
    if kind is PictureBehaviorKind.PRESSED_OVERLAY:
        # TPictureButton toggles a single overlay. The adjacent picture may
        # belong to a different button, as on the transport screen.
        return [f"@retail_pressed_overlay({picture})"]
    if kind is PictureBehaviorKind.CHECKBOX or node.type_code == "chkb":
        idle = picture & ~1
    elif kind is PictureBehaviorKind.SWAP:
        idle = picture
    elif kind is PictureBehaviorKind.MADNESS:
        return [f"@retail_madness_picture({picture})"]
    else:
        return [f"@retail_picture({picture})"]
    active = idle + 1 if idle + 1 in picture_ids else idle
    return [f"@retail_picture_swap({idle}, {active})"]


CAPTIONED_FLOATING_WINDOW = WindowPresentation(
    flags=0x80,
    style_type=0x1F40,
    topmost=1,
    resource_6f=1,
    resource_6e=1,
    captioned_frame=1,
    resource_6c=0,
    resource_71=1,
)
DEFAULT_WINDOW = WindowPresentation(
    flags=8,
    style_type=2,
    topmost=0,
    resource_6f=1,
    resource_6e=1,
    captioned_frame=0,
    resource_6c=0,
    resource_71=1,
)


def _is_captioned_floating_window(node: Node) -> bool:
    return node.window == CAPTIONED_FLOATING_WINDOW


def _emit_text_lines(node: Node) -> list[str]:
    text = node.text
    if text is None:
        return []
    font = text.font_family or 1
    color = "None" if text.color_index is None else f"Some(0x{int(text.color_index):x})"
    style = f"{font}, {text.face_flags}, {text.point_size}, {text.alignment}, {color}"
    value = _rust_str(text.value)
    if node.type_code == "edit":
        limit = node.max_chars
        limit_arg = "None" if limit is None or limit < 0 else f"Some({limit})"
        content = f"@retail_edit_field({value}, {limit_arg})"
    else:
        content = f"Text({value})"
    if text.center_vertically:
        top = node.insets[1] if node.insets else 0
        lines = [content, f"@retail_centered_text_style({style}, {node.geometry[3]}, {top})"]
    elif node.type_code == "edit":
        lines = [content, f"@retail_text_style({style})"]
    else:
        lines = [f"@retail_label({value}, {style})"]
    if text.shadow_color_index is not None:
        lines.append(
            f"@retail_text_shadow(0x{int(text.shadow_color_index):x}, "
            f"{text.shadow_offset[0]}, {text.shadow_offset[1]})"
        )
    return lines


def _emit_components(node: Node, picture_ids: set[int]) -> list[str]:
    cls = node.class_name
    text = _emit_text_lines(node)
    disabled = [] if node.enabled and node.input_gate else ["InteractionDisabled"]
    rule = CONTROL_RULES.get(cls)
    if rule is not None:
        lines = [rule.widget]
        if cls == "TRadioText":
            lines.append("@retail_radio_text_fill()")
        elif cls == "TSidewaysArrow":
            lines.append("RetailSidewaysArrowHilite")
        if (
            rule.widget in ("Checkbox", "RadioButton")
            and node.type_code in ("chkb", "radb")
            and node.control_state == 1
        ):
            lines.append("Checked")
        lines.extend(disabled)
        if cls != "TRadioText":
            kind = PictureBehaviorKind.STATIC if node.show_idle_picture else rule.picture
            lines.extend(_emit_picture_art(node, picture_ids, kind))
    elif cls == "TPageCorner":
        side = {"lcor": "Left", "rcor": "Right"}.get(node.tag)
        if side is None:
            raise ValueError(f"unsupported page corner tag {node.tag!r}")
        lines = [f"RetailPageCorner::{side}", *disabled]
    elif cls == "TInfoBarText":
        lines = ["@hover_help_bar()"]
    elif cls == "TRadioTextCluster":
        lines = ["RadioGroup"]
    elif cls == "TScrollView":
        lines = ["ScrollArea", "Node { overflow: Overflow::scroll_y() }", "Pickable", *disabled]
    elif cls in ("TCityProductionView", "TCitySiteView", "TMapPreviewView"):
        lines = ["RelativeCursorPosition", *disabled]
    elif cls == "TArmyPlacard":
        lines = [f"@retail_army_placard({_require_picture(node)})"]
    elif cls == "TShipPlacard":
        lines = [f"@retail_ship_placard({_require_picture(node)})"]
    elif cls == "TPlacard":
        lines = [f"@retail_placard({_require_picture(node)})"]
    elif cls in ("TIndustryAmtBar", "TRailAmtBar"):
        lines = ["@retail_production_amount_bar()", *disabled]
    elif cls == "TTraderAmtBar":
        lines = ["@retail_trade_amount_bar()", *disabled]
    elif cls == "TNumberedArrowButton":
        lines = ["@retail_numbered_arrow()", *disabled]
    elif cls == "TTwoPicSlider":
        base, scale, group, index = _require_slider(node)
        lines = [f"@retail_two_pic_slider({base}, {scale}, {group}, {index})", *disabled]
    elif cls == "TTransportPicture":
        lines = [*_emit_picture_art(node, picture_ids), *disabled]
    elif node.type_code in ("edit", "nmbr"):
        return [*text, *disabled]
    elif node.type_code in CONTAINER_TYPES or node.type_code == "stat":
        return text
    elif node.type_code == "pict":
        if node.picture_id is None:
            raise ValueError(f"picture node {node.tag!r} missing picture_id")
        lines = _emit_picture_art(node, picture_ids)
    else:
        raise ValueError(f"unsupported node class {cls} type={node.type_code!r} tag={node.tag!r}")
    return [*lines, *text]


def _emit_children(
    node: Node, picture_ids: set[int], names: dict[Node, str],
) -> list[str]:
    lines = []
    for index, child in enumerate(node.children):
        if index:
            lines[-1] += " --"
        lines.extend(_emit_node(child, picture_ids, names))
    return lines


# Containers that recur across scenes always become a row struct, even in a
# scene that holds only one of them, so screens can share their bindings.
ROW_CLASSES = frozenset(("TIndustryCluster", "TRailCluster", "TTransportPicture"))
MANAGEMENT_TOOLBAR = ("city", "dipl", "trad", "tran")

# A row is named after its class unless several classes or shapes would collide.
ROW_NAMES = {
    ("bar", "left", "move_", "rght"): "OrderRow",
    ("minu", "num", "numb", "plus"): "PictureQuantity",
    ("minu", "numb", "plus"): "Quantity",
    ("text",): "TransportCapacity",
    ("left", "rght", "text"): "TransportRow",
    ("left", "rght", "text", "valu"): "TransportMetalRow",
    MANAGEMENT_TOOLBAR: "ManagementToolbar",
}
RUST_KEYWORDS = frozenset(("else", "enum", "impl", "loop", "move", "self", "type"))


@dataclass
class Parts:
    """Typed handles for one tag scope. Rows nest; every other tag is unique."""

    name: str
    node: Node
    fields: dict[str, Node | Parts]


def _part_field(tag: str, container: str = "") -> str:
    tag = tag.rstrip()
    # A row repeats its own number in its children, as with `clu4` and `num4`.
    if tag and container and tag[-1].isdigit() and tag[-1] == container.rstrip()[-1:]:
        tag = tag[:-1]
    field_name = "".join(
        char if char.isalnum() else f"_{ord(char):02x}" for char in tag.lower()
    )
    if field_name[:1].isdigit():
        field_name = f"n{field_name}"
    return f"{field_name}_" if field_name in RUST_KEYWORDS else field_name


def _tag_paths(scope: Node, rows: set[Node]) -> dict[str, list[tuple[Node, ...]]]:
    """Paths below a scope, grouped by tag. Rows hide their descendants."""
    paths: dict[str, list[tuple[Node, ...]]] = {}

    def visit(path: tuple[Node, ...]) -> None:
        for child in path[-1].children:
            below = (*path, child)
            paths.setdefault(child.tag, []).append(below)
            if child not in rows:
                visit(below)

    visit((scope,))
    return paths


def _scope_rows(scope: Node) -> set[Node]:
    """Find the containers that tell repeated tags apart."""
    rows = {
        path[-1]
        for paths in _tag_paths(scope, set()).values()
        for path in paths
        if path[-1].class_name in ROW_CLASSES
        or tuple(sorted(child.tag for child in path[-1].children)) == MANAGEMENT_TOOLBAR
    }
    while True:
        found = set()
        for paths in _tag_paths(scope, rows).values():
            # Retail wraps some canvases in a second canvas with the same tag.
            if len(paths) < 2 or any(
                parent.tag == path[-1].tag for path in paths for parent in path[:-1]
            ):
                continue
            depth = 0
            while all(len(path) > depth + 1 for path in paths) and len(
                {path[depth] for path in paths}
            ) == 1:
                depth += 1
            found.update(path[depth] for path in paths if depth < len(path) - 1)
        if found <= rows:
            return rows
        rows |= found


def scene_parts(name: str, root: Node) -> Parts:
    def scope_parts(scope: Node, name: str) -> Parts:
        rows = _scope_rows(scope)
        fields: dict[str, Node | Parts] = {}
        tags = _tag_paths(scope, rows)
        if scope is root:
            tags.setdefault(root.tag, []).append((root,))
        for tag, paths in tags.items():
            # A repeated sibling tag cannot identify a control, and `base` is only
            # the oversized canvas around a screen.
            if len(paths) > 1 or tag == "base":
                continue
            node = paths[0][-1]
            field_name = _part_field(tag.strip() or "blank", "" if scope is root else scope.tag)
            if field_name in fields:
                raise ValueError(f"{name}: tags collide as {field_name}")
            fields[field_name] = scope_parts(node, "") if node in rows else node
        if not name:
            name = ROW_NAMES.get(tuple(sorted(fields)), scope.class_name.removeprefix("T"))
        return Parts(name, scope, fields)

    return scope_parts(root, "".join(part.capitalize() for part in name.split("_")))


def all_scene_parts(scenes: list[tuple[str, str, Node]]) -> dict[str, Parts]:
    """Variants in one resource family with the same controls share the first one's type."""
    by_controls: dict[tuple[str, tuple[str, ...]], str] = {}
    by_scene = {}
    for name, view, root in scenes:
        parts = scene_parts(name, root)
        controls = tuple(sorted(
            f"{field}:{part.name if isinstance(part, Parts) else ''}"
            for field, part in parts.fields.items()
        ))
        parts.name = by_controls.setdefault((_scene_family(view), controls), parts.name)
        by_scene[name] = parts
    return by_scene


def _node_names(parts: Parts, prefix: str = "") -> dict[Node, str]:
    names = {} if prefix == "" else {parts.node: prefix}
    for field_name, part in parts.fields.items():
        path = f"{prefix}_{field_name}" if prefix else field_name
        if isinstance(part, Parts):
            names |= _node_names(part, path)
        else:
            names[part] = path
    return names


def _emit_parts(parts: Parts, names: dict[Node, str], *, row: bool = False) -> list[str]:
    fields = [f"node: #{names[parts.node]}"] if row else []
    lines = [f"{parts.name} {{"]
    for field_name, part in parts.fields.items():
        if isinstance(part, Parts):
            inner = _emit_parts(part, names, row=True)
            fields.append(" ".join([f"{field_name}:", *(line.strip() for line in inner)]))
        else:
            fields.append(f"{field_name}: #{names[part]}")
    for field_text in fields:
        if len(lines) == 1 or len(lines[-1]) + len(field_text) > 88:
            lines.append(f"    {field_text},")
        else:
            lines[-1] += f" {field_text},"
    return [*lines, "}"]


def _parts_struct(parts: Parts, *, scene: bool) -> list[str]:
    derives = "Component, FromTemplate, Clone, Copy" if scene else "FromTemplate, Clone, Copy"
    fields = [] if scene else ["node: Entity"]
    fields += [
        f"{name}: {part.name if isinstance(part, Parts) else 'Entity'}"
        for name, part in (parts.fields.items() if scene else sorted(parts.fields.items()))
    ]
    return [
        f"#[derive({derives})]",
        f"pub struct {parts.name} {{",
        *(f"    pub {field}," for field in fields),
        "}",
        "",
    ]


def _row_structs(scenes: Iterable[Parts]) -> list[str]:
    structs: dict[str, list[str]] = {}
    pending = list(scenes)
    while pending:
        for part in pending.pop().fields.values():
            if not isinstance(part, Parts):
                continue
            pending.append(part)
            struct = _parts_struct(part, scene=False)
            if structs.setdefault(part.name, struct) != struct:
                raise ValueError(f"several row shapes are named {part.name}")
    return [line for name in sorted(structs) for line in structs[name]]


def _emit_node(
    node: Node, picture_ids: set[int], names: dict[Node, str],
) -> list[str]:
    x, y, w, h = node.geometry
    name = f"#{names[node]} " if node in names else ""
    lines = [f"{name}@retail_node({x}, {y}, {w}, {h})"]
    if node.insets and any(node.insets):
        left, top, right, bottom = node.insets
        lines[0] += f" @retail_padding({left}, {top}, {right}, {bottom})"
    components = _emit_components(node, picture_ids)
    if node.class_name == "TTransportPicture":
        gauge = "transport_capacity_gauge" if node.tag == "tota" else "transport_allocation_gauge"
        components.append(f"@{gauge}({x})")
    elif _is_captioned_floating_window(node):
        components.append("@captioned_window()")
    for component in components:
        if len(lines[-1]) + len(component) < 88:
            lines[-1] += f" {component}"
        else:
            lines.append(component)

    if node.class_name in ATOMIC_CLASSES and node.children:
        raise ValueError(f"{node.tag}: atomic class {node.class_name} cannot have children")
    # Widget scenes add their private children first. BSN appends these to them.
    if node.children:
        lines.append("Children [")
        lines.extend(f"    {line}" for line in _emit_children(node, picture_ids, names))
        lines.append("]")
    return lines


def _scene_family(view_name: str) -> str:
    if ":" not in view_name:
        windows_families = {"join_selector_message": "multiplayer"}
        return windows_families[view_name]
    resource_file, _ = view_name.split(":", 1)
    stem = re.sub(
        r"[^a-z0-9]+", "_", resource_file.removesuffix(".rsrc").casefold()
    ).strip("_")
    return {
        "citydlog": "city",
        "citymain": "city",
        "diplo": "diplomacy",
        "tech": "technology",
        "techstore": "technology",
    }.get(stem, stem)


def _render_family(
    scenes: list[tuple[str, str, Node]], picture_ids: set[int], scene_controls: dict[str, Parts],
) -> str:
    body = [
        "// @generated by tools.ui_rust_codegen. Do not edit by hand.",
        "use super::*;",
        "",
    ]
    for fn, view_name, root in scenes:
        parts = scene_controls[fn]
        names = _node_names(parts)
        # A shared type belongs to the scene that supplied its name.
        if parts.name == scene_parts(fn, root).name:
            body += _parts_struct(parts, scene=True)
        body += [
            "#[rustfmt::skip]",
            f"pub fn {fn}() -> impl Scene {{",
            "    bsn! {",
        ]
        scene = _emit_parts(parts, names)
        node = _emit_node(root, picture_ids, names)
        if _is_captioned_floating_window(root):
            scene = [*scene, *node]
        else:
            scene = [
                f"@retail_view({_rust_str(view_name)})", *scene,
                "Children [", *(f"    {line}" for line in node), "]",
            ]
        body.extend(f"        {line}" for line in scene)
        body += ["    }", "}", ""]
    return "\n".join(body)


def render(scenes: list[tuple[str, str, Node]], picture_ids: set[int]) -> dict[str, str]:
    families: dict[str, list[tuple[str, str, Node]]] = {}
    for scene in scenes:
        families.setdefault(_scene_family(scene[1]), []).append(scene)

    family_names = sorted(families)
    index_lines = [
        "// @generated by tools.ui_rust_codegen. Do not edit by hand.",
        "#![allow(dead_code, clippy::identity_op, unused_imports)]",
        "",
        "use super::hover_help::hover_help_bar;",
        "use super::retail::*;",
        "use super::widgets::*;",
        "use super::window::captioned_window;",
        "use bevy::prelude::*;",
        "use bevy::ui::{Checked, InteractionDisabled, RelativeCursorPosition};",
        "use bevy::ui_widgets::{Button, Checkbox, RadioButton, RadioGroup, ScrollArea};",
        "",
    ]
    for family in family_names:
        index_lines.append(f"mod {family};")
    index_lines.append("")
    for family in family_names:
        index_lines.append(f"pub use {family}::*;")
    index_lines.extend(
        ["", "pub const LOGICAL_RESOLUTION: [u32; 2] = [640, 480];", ""]
    )
    controls = all_scene_parts(scenes)
    index_lines.extend(_row_structs(controls.values()))
    outputs = {"mod.rs": "\n".join(index_lines)}
    for family in family_names:
        outputs[f"{family}.rs"] = _render_family(families[family], picture_ids, controls)
    return outputs


def _load_city_buildings(section: object, scene_keys: set[UiResourceKey]) -> tuple[list[dict], UiResourceKey]:
    context = f"{DELTAS_PATH}: city_buildings"
    if not isinstance(section, dict):
        raise ValueError(f"{context}: missing city_buildings section")
    if set(section) != {"view", "evidence", "visuals"}:
        raise ValueError(f"{context}: expected view, evidence, and visuals")
    if not str(section["evidence"]).strip():
        raise ValueError(f"{context}: evidence is required")
    view = UiResourceKey.parse(str(section["view"]))
    if view not in scene_keys:
        raise ValueError(f"{context}: view {view.text()} is not in the native Rust UI")
    visuals_raw = section["visuals"]
    if not isinstance(visuals_raw, list) or len(visuals_raw) != 16:
        raise ValueError(f"{context}/visuals: expected exactly 16 entries")
    visuals: list[dict] = []
    slots: set[str] = set()
    for index, raw_row in enumerate(visuals_raw):
        row_context = f"{context}/visuals[{index}]"
        if not isinstance(raw_row, dict) or set(raw_row) != {"slot", "origin", "dialog"}:
            raise ValueError(f"{row_context}: expected slot, origin, and dialog")
        slot = str(raw_row["slot"])
        if not slot or slot in slots:
            raise ValueError(f"{row_context}: duplicate or empty slot {slot!r}")
        slots.add(slot)
        origin = raw_row["origin"]
        if not isinstance(origin, list) or len(origin) != 2:
            raise ValueError(f"{row_context}/origin: expected [x, y]")
        dialog = UiResourceKey.parse(str(raw_row["dialog"]))
        if dialog not in scene_keys:
            raise ValueError(f"{row_context}: dialog {dialog.text()} is not in the native Rust UI")
        visuals.append({"slot": slot, "origin": (int(origin[0]), int(origin[1])), "dialog": dialog})
    return visuals, view


def _load_city_building_actions(section: object, buildings_view: UiResourceKey) -> list[dict]:
    context = f"{DELTAS_PATH}: city_building_actions"
    if not isinstance(section, dict):
        raise ValueError(f"{context}: missing city_building_actions section")
    if set(section) != {"view", "evidence", "actions"}:
        raise ValueError(f"{context}: expected view, evidence, and actions")
    if not str(section["evidence"]).strip():
        raise ValueError(f"{context}: evidence is required")
    view = UiResourceKey.parse(str(section["view"]))
    if view != buildings_view:
        raise ValueError(
            f"{context}: view must match city_buildings view {buildings_view.text()}"
        )
    slots_by_group = (
        "textile_mill", "clothing_factory", "steel_mill", "metalworks",
        "lumber_mill", "furniture_factory", "oil_refinery", "power_plant",
    )
    actions_raw = section["actions"]
    if not isinstance(actions_raw, list) or not actions_raw:
        raise ValueError(f"{context}/actions: expected a non-empty list")
    actions: list[dict] = []
    for index, raw_row in enumerate(actions_raw):
        row_context = f"{context}/actions[{index}]"
        if not isinstance(raw_row, dict):
            raise ValueError(f"{row_context}: expected a mapping")
        expected_fields = {"slot", "level", "picture_id", "frame_count", "origin", "frame_size"}
        if set(raw_row) != expected_fields:
            raise ValueError(f"{row_context}: malformed city building action")
        picture_id = int(raw_row["picture_id"])
        group, offset = divmod(picture_id - 15000, 10)
        level = offset // 3 + 1
        slot = str(raw_row["slot"])
        if (
            not 0 <= group < len(slots_by_group)
            or slot != slots_by_group[group]
            or int(raw_row["level"]) != level
        ):
            raise ValueError(f"{row_context}: slot or level does not match picture id")
        frame_count = int(raw_row["frame_count"])
        if not 0 < frame_count <= 255:
            raise ValueError(f"{row_context}: frame count must fit a nonzero byte")
        origin = raw_row["origin"]
        frame_size = raw_row["frame_size"]
        if not isinstance(origin, list) or len(origin) != 2:
            raise ValueError(f"{row_context}/origin: expected [x, y]")
        if not isinstance(frame_size, list) or len(frame_size) != 2:
            raise ValueError(f"{row_context}/frame_size: expected [w, h]")
        origin_pair = (int(origin[0]), int(origin[1]))
        frame_size_pair = (int(frame_size[0]), int(frame_size[1]))
        if min(*origin_pair, *frame_size_pair) < 0 or min(frame_size_pair) == 0:
            raise ValueError(f"{row_context}: origin must be nonnegative and frame size positive")
        if origin_pair[0] + frame_size_pair[0] > 640 or origin_pair[1] + frame_size_pair[1] > 480:
            raise ValueError(f"{row_context}: frame falls outside the retail canvas")
        actions.append({
            "slot": slot,
            "level": level,
            "picture_id": picture_id,
            "frame_count": frame_count,
            "origin": origin_pair,
            "frame_size": frame_size_pair,
        })
    return actions


def render_city_building_layout(evidence: dict[str, Any]) -> str:
    visuals, view = _load_city_buildings(evidence["city_buildings"], set(evidence["keys"]))
    actions = _load_city_building_actions(evidence["city_building_actions"], view)
    lines = [
        "// @generated by tools.ui_rust_codegen. Do not edit by hand.",
        "",
        "use super::building_visuals::{CityBuildingActionVisual, CityBuildingVisual};",
        "use imperialism_formats::PictureId;",
        "use imperialism_model::CityFacilitySlot;",
        "",
        "const fn building(slot: CityFacilitySlot, x: i32, y: i32) -> CityBuildingVisual {",
        "    CityBuildingVisual {",
        "        slot,",
        "        origin: [x, y],",
        "    }",
        "}",
        "",
        "const fn action(",
        "    slot: CityFacilitySlot,",
        "    level: u8,",
        "    picture: i16,",
        "    frames: u8,",
        "    x: i32,",
        "    y: i32,",
        "    w: i32,",
        "    h: i32,",
        ") -> CityBuildingActionVisual {",
        "    CityBuildingActionVisual {",
        "        slot,",
        "        level,",
        "        picture_id: PictureId::new(picture),",
        "        frame_count: frames,",
        "        origin: [x, y],",
        "        frame_size: [w, h],",
        "    }",
        "}",
        "",
        "pub(in crate::ui::city) const CITY_BUILDINGS: &[CityBuildingVisual] = &[",
    ]
    for visual in visuals:
        x, y = visual["origin"]
        lines.append(
            f"    building(CityFacilitySlot::{_rust_enum_variant(visual['slot'])}, {x}, {y}),"
        )
    lines.extend(["];", "", "pub(in crate::ui::city) const CITY_BUILDING_ACTIONS: &[CityBuildingActionVisual] = &["])
    for action in actions:
        x, y = action["origin"]
        w, h = action["frame_size"]
        lines.append(
            f"    action(CityFacilitySlot::{_rust_enum_variant(action['slot'])}, "
            f"{action['level']}, {action['picture_id']}, {action['frame_count']}, "
            f"{x}, {y}, {w}, {h}),"
        )
    lines.extend(["];", ""])
    source = "\n".join(lines)
    return subprocess.run(
        ("rustfmt", "--emit", "stdout"),
        input=source,
        text=True,
        check=True,
        capture_output=True,
    ).stdout


def generate(root: Path) -> dict[Path, str]:
    evidence = _load_evidence(root)
    out_dir = resolve_repo_path(root, RUST_OUT_DIR)
    scenes = render(resolve_scenes(evidence), evidence["pictures"])
    outputs = {out_dir / name: source for name, source in scenes.items()}
    outputs[resolve_repo_path(root, RUST_CITY_LAYOUT_OUT)] = render_city_building_layout(evidence)
    return outputs


def _stale_files(root: Path, outputs: dict[Path, str]) -> set[Path]:
    out_dir = resolve_repo_path(root, RUST_OUT_DIR)
    legacy_out = resolve_repo_path(root, RUST_LEGACY_OUT)
    stale = set(out_dir.glob("*.rs")) - outputs.keys()
    if legacy_out.exists():
        stale.add(legacy_out)
    return stale


def write_output(root: Path, outputs: dict[Path, str]) -> None:
    for stale in sorted(_stale_files(root, outputs)):
        if not stale.read_text(encoding="utf-8").startswith("// @generated"):
            raise ValueError(f"refusing to remove non-generated file {stale}")
        stale.unlink()
    for path, output in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(output, encoding="utf-8")


def is_current(root: Path, outputs: dict[Path, str]) -> bool:
    return not _stale_files(root, outputs) and all(
        path.is_file() and path.read_text(encoding="utf-8") == output
        for path, output in outputs.items()
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    root = repo_root_from_file(__file__, levels_up=1)
    outputs = generate(root)
    if args.write:
        write_output(root, outputs)
        for ui_out in outputs:
            print(f"wrote {ui_out}")
    if args.check and not is_current(root, outputs):
        raise SystemExit("generated Rust UI is stale; run tools.ui_rust_codegen --write")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
