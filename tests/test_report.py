"""The committed report.html must match what detections.yml generates, and the
page must be self-contained, deterministic, and HTML escaped."""

from scripts.build_report import REPORT_PATH, load_cases, render


def test_report_current():
    assert REPORT_PATH.read_text(encoding="utf-8") == render(), (
        "report.html is stale - run scripts/build_report.py"
    )


def test_report_is_deterministic_and_self_contained():
    html_a = render()
    html_b = render()
    assert html_a == html_b
    assert html_a.startswith("<!doctype html>")
    assert "webdetect detection catalog" in html_a
    # No external resources and no JavaScript at view time.
    assert "http://" not in html_a
    assert "https://" not in html_a
    assert "<script" not in html_a


def test_every_case_appears():
    html_out = render()
    for case in load_cases():
        assert case["id"] in html_out
