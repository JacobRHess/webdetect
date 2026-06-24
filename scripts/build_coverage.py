"""Generate the ATT&CK coverage artifacts from detections.yml.

Single source of truth: detections.yml. This emits an ATT&CK Navigator layer
(coverage.json) and a Markdown table (COVERAGE.md). A test re-runs these
builders in memory and fails if the committed files are stale.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
DETECTIONS = ROOT / "detections.yml"
LAYER_PATH = ROOT / "coverage.json"
TABLE_PATH = ROOT / "COVERAGE.md"

Case = dict[str, Any]


def load_attacks() -> list[Case]:
    cases: list[Case] = yaml.safe_load(DETECTIONS.read_text(encoding="utf-8"))["cases"]
    return [c for c in cases if c.get("attack")]


def by_technique(attacks: list[Case]) -> dict[str, list[Case]]:
    grouped: dict[str, list[Case]] = defaultdict(list)
    for c in attacks:
        grouped[c["technique"]].append(c)
    return dict(sorted(grouped.items()))


def build_layer(attacks: list[Case]) -> dict[str, Any]:
    grouped = by_technique(attacks)
    scores = {tid: len(cases) for tid, cases in grouped.items()}
    techniques = [
        {
            "techniqueID": tid,
            "score": scores[tid],
            "color": "#2f7d3a",
            "comment": ", ".join(c["id"] for c in grouped[tid]),
            "enabled": True,
        }
        for tid in grouped
    ]
    return {
        "name": "webdetect",
        "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": "16"},
        "domain": "enterprise-attack",
        "description": "Web-layer detections proven against ModSecurity + OWASP CRS in CI.",
        "techniques": techniques,
        "gradient": {
            "colors": ["#d7f0d7", "#2f7d3a"],
            "minValue": 0,
            "maxValue": max(scores.values(), default=1),
        },
        "hideDisabled": True,
    }


def build_table(attacks: list[Case]) -> str:
    grouped = by_technique(attacks)
    lines = [
        "# ATT&CK coverage",
        "",
        "Generated from `detections.yml` by `scripts/build_coverage.py`. Do not edit by hand.",
        "",
        "| Technique | Detections | Cases |",
        "|-----------|------------|-------|",
    ]
    for tid, cases in grouped.items():
        ids = ", ".join(f"`{c['id']}`" for c in cases)
        lines.append(f"| {tid} | {len(cases)} | {ids} |")
    lines.append("")
    lines.append(f"**{len(attacks)} attack detections across {len(grouped)} ATT&CK techniques.**")
    lines.append("")
    return "\n".join(lines)


def render() -> tuple[str, str]:
    attacks = load_attacks()
    layer = json.dumps(build_layer(attacks), indent=2) + "\n"
    table = build_table(attacks)
    return layer, table


def main() -> None:
    layer, table = render()
    LAYER_PATH.write_text(layer, encoding="utf-8")
    TABLE_PATH.write_text(table, encoding="utf-8")
    print(f"wrote {LAYER_PATH.name} and {TABLE_PATH.name}")


if __name__ == "__main__":
    main()
