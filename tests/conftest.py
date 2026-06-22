import json
import os
import shlex
import subprocess
import time
import uuid
from pathlib import Path

import pytest
import requests
import yaml

BASE_URL = os.environ.get("WEBDETECT_URL", "http://localhost:8080")
ROOT = Path(__file__).resolve().parent.parent

# How to read ModSecurity's audit log. Reading it back out of the container
# (rather than a host bind-mount) avoids cross-user file-permission differences
# between Docker Desktop and the Linux CI runner.
LOG_CMD = os.environ.get(
    "WEBDETECT_LOG_CMD",
    "docker compose exec -T -u root waf cat /tmp/modsec_audit.log",
)

# Unique per test session so audit correlation never picks up a stale entry.
SESSION = uuid.uuid4().hex[:8]
CASE_HEADER = "X-Webdetect-Case"


def load_cases():
    data = yaml.safe_load((ROOT / "detections.yml").read_text(encoding="utf-8"))
    return data["cases"]


@pytest.fixture(scope="session")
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


def _read_audit():
    try:
        out = subprocess.run(
            shlex.split(LOG_CMD),
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=20,
        )
        return out.stdout
    except (subprocess.SubprocessError, OSError):
        return ""


def fired_rule_ids(marker):
    """Rule ids ModSecurity logged for the request carrying this marker."""
    ids = []
    for line in _read_audit().splitlines():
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
