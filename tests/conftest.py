import json
import os
import time
import uuid
from pathlib import Path

import pytest
import requests
import yaml

BASE_URL = os.environ.get("WEBDETECT_URL", "http://localhost:8080")
AUDIT_LOG = Path(os.environ.get("WEBDETECT_AUDIT", ".audit/audit.log"))
ROOT = Path(__file__).resolve().parent.parent

# Unique per test session so audit correlation never picks up a stale entry.
SESSION = uuid.uuid4().hex[:8]
CASE_HEADER = "X-Webdetect-Case"


def load_cases():
    data = yaml.safe_load((ROOT / "detections.yml").read_text())
    return data["cases"]


@pytest.fixture(scope="session", autouse=True)
def wait_for_waf():
    deadline = time.time() + 90
    last = None
    while time.time() < deadline:
        try:
            r = requests.get(BASE_URL, timeout=3)
            if r.status_code < 500:
                return
        except requests.RequestException as exc:  # noqa: PERF203
            last = exc
        time.sleep(2)
    pytest.fail(f"WAF at {BASE_URL} never came up: {last}")


def send(case):
    """Send one case's request, tagged with a unique session+case marker."""
    req = case["request"]
    marker = f"{case['id']}:{SESSION}"
    headers = dict(req.get("headers", {}))
    headers[CASE_HEADER] = marker
    url = BASE_URL + req.get("path", "/")
    method = req.get("method", "GET").upper()

    kwargs = {"headers": headers, "params": req.get("params"), "timeout": 10}
    if "files" in req:
        files = {}
        for field, spec in req["files"].items():
            content = spec["content"].encode("latin-1", "backslashreplace")
            files[field] = (spec["filename"], content, spec.get("content_type"))
        kwargs["files"] = files

    resp = requests.request(method, url, **kwargs)
    return marker, resp


def fired_rule_ids(marker):
    """Rule ids ModSecurity logged for the request carrying this marker."""
    if not AUDIT_LOG.exists():
        return []
    ids = []
    for line in AUDIT_LOG.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or marker not in line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        tx = entry.get("transaction", {})
        hdrs = tx.get("request", {}).get("headers", {})
        if hdrs.get(CASE_HEADER) != marker:
            continue
        for msg in tx.get("messages", []):
            rid = msg.get("details", {}).get("ruleId")
            if rid:
                ids.append(str(rid))
    return ids
