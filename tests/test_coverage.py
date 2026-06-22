"""The committed coverage artifacts must match what detections.yml generates."""

from pathlib import Path

from scripts.build_coverage import LAYER_PATH, TABLE_PATH, render

ROOT = Path(__file__).resolve().parent.parent


def test_coverage_artifacts_current():
    layer, table = render()
    assert LAYER_PATH.read_text(encoding="utf-8") == layer, (
        "coverage.json is stale - run scripts/build_coverage.py"
    )
    assert TABLE_PATH.read_text(encoding="utf-8") == table, (
        "COVERAGE.md is stale - run scripts/build_coverage.py"
    )
