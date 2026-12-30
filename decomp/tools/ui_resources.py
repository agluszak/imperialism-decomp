"""Read the committed Mac View and text evidence used by both UI generators."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from pathlib import Path

IR_PATH = "vendor/macos_codewarrior/evidence/resources/ui_views.json"
STRINGS_PATH = "vendor/macos_codewarrior/evidence/resources/strings.csv"
TEXT_RESOURCES_PATH = "vendor/macos_codewarrior/evidence/resources/text_resources.json"

DEFAULT_CLASSES = {
    "view": "TView",
    "pict": "TPicture",
    "cntl": "TControl",
    "stat": "TStaticText",
    "clus": "TCluster",
    "tevw": "TTEView",
    "edit": "TEditText",
    "nmbr": "TNumberText",
    "radb": "TRadioPictureButton",
    "chkb": "TCzechBox",
    "wind": "TWindow",
    "fwnd": "TFloatWindow",
}

LAYOUT_FAMILIES = frozenset(
    ("pict", "cntl", "stat", "clus", "edit", "nmbr", "radb", "chkb")
)

# Font Manager IDs retained by the Windows builder ABI.  The historical
# binary-backed recipes confirm A/Geneva -> 3 and Helvetica -> 21; the other
# named entries are the corresponding classic system-font IDs.  An unknown or
# inherited font stays zero instead of inventing a Windows substitution.
MAC_FONT_FAMILY_IDS = {
    "": 0,
    "a": 3,
    "chicago": 0,
    "geneva": 3,
    "helvetica": 21,
    "palatino": 16,
}


@dataclass(frozen=True)
class UiResourceKey:
    resource_file: str
    view_id: int

    @classmethod
    def parse(cls, value: str) -> "UiResourceKey":
        resource_file, separator, raw_id = value.rpartition(":")
        if not separator or not resource_file:
            raise ValueError(f"invalid resource key {value!r}; expected FILE:ID")
        return cls(resource_file, int(raw_id, 0))

    def text(self) -> str:
        return f"{self.resource_file}:{self.view_id}"


@dataclass(frozen=True)
class TextResources:
    strings: dict[tuple[str, int, int], str]
    styles: dict[tuple[str, int], dict]

    def value(self, key: UiResourceKey, group_id: int, index: int) -> str:
        if index in (-1, 0xFFFF):
            return ""
        try:
            return self.strings[(key.resource_file, group_id, index)]
        except KeyError as exc:
            raise ValueError(
                f"{key.text()}: missing STR# {group_id} index {index} in {STRINGS_PATH}"
            ) from exc


def load_ui_views(repo_root: Path) -> dict[UiResourceKey, dict]:
    data = json.loads((repo_root / IR_PATH).read_text(encoding="utf-8"))
    return index_ui_views(data)


def index_ui_views(data: dict) -> dict[UiResourceKey, dict]:
    views: dict[UiResourceKey, dict] = {}
    for row in data.get("views", []):
        key = UiResourceKey(str(row["resource_file"]), int(row["view_id"]))
        if key in views:
            raise ValueError(f"{IR_PATH}: duplicate resource key {key.text()}")
        views[key] = row
    return views


def load_text_styles(repo_root: Path) -> dict[tuple[str, int], dict]:
    text_resources = json.loads(
        (repo_root / TEXT_RESOURCES_PATH).read_text(encoding="utf-8")
    )
    styles = {}
    for row in text_resources["text_styles"]:
        key = (str(row["resource_file"]), int(row["resource_id"]))
        if key in styles:
            raise ValueError(f"{TEXT_RESOURCES_PATH}: duplicate text style {key!r}")
        styles[key] = row
    return styles


def load_text_resources(repo_root: Path) -> TextResources:
    strings: dict[tuple[str, int, int], str] = {}
    with (repo_root / STRINGS_PATH).open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            key = (
                str(row["resource_file"]),
                int(row["group_id"]),
                int(row["string_index"]),
            )
            if key in strings:
                raise ValueError(f"{STRINGS_PATH}: duplicate string key {key!r}")
            strings[key] = str(row["text"])
    return TextResources(strings, load_text_styles(repo_root))
