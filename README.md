# webdetect

Web-attack detections shipped with the requests that prove they fire, replayed
through a real ModSecurity + OWASP Core Rule Set engine in CI.

Every other layer of my detection work covers network, cloud, host, and IDS
telemetry. This one covers the application edge: the HTTP request itself. Each
detection ships with two fixtures, a malicious request that must be blocked and
a benign one that must pass, and CI fails if either stops behaving.

## How it works

```
fixture request ─▶ nginx + ModSecurity + OWASP CRS ─▶ backend
                          │
                          └─▶ JSON audit log ─▶ pytest asserts the verdict
```

`docker-compose.yml` runs the official `owasp/modsecurity-crs` image in front of
a throwaway echo backend. `detections.yml` describes each case; `pytest` sends
the request, checks whether it was blocked (HTTP 403), and reads the ModSecurity
audit log to confirm the *expected rule family* fired. Benign cases must reach
the backend and trigger nothing.

`rule_prefix` matches the start of a fired rule id, so the suite survives CRS
minor-version bumps (`942` = SQLi, `941` = XSS, `930` = LFI, `932` = RCE,
`913` = scanner, `9001` = my custom rules).

## Coverage

| Case | ATT&CK | Engine |
|------|--------|--------|
| UNION SQL injection | T1190 | CRS 942 |
| Reflected XSS | T1190 | CRS 941 |
| Path traversal / LFI | T1190 | CRS 930 |
| OS command injection | T1059 | CRS 932 |
| Log4Shell / JNDI lookup | T1190 | CRS 944 |
| PHP code injection | T1190 | CRS 933 |
| CRLF / response splitting | T1190 | CRS 921 |
| SSRF to cloud metadata | T1552.005 | CRS 934 |
| Scanner User-Agent (sqlmap) | T1595 | CRS 913 |
| Web shell access by name | T1505.003 | `rules/` 900100 |
| Executable script upload | T1505.003 | `rules/` 900110 |

CRS is the baseline; the two web-shell rules in `rules/REQUEST-905-WEBDETECT.conf`
are mine. CRS won't flag a bare `GET /uploads/c99.php`, and a shell dropped by a
known name is exactly the post-exploitation step worth catching.

The ATT&CK mapping lives in [`COVERAGE.md`](COVERAGE.md) and an importable
[Navigator layer](coverage.json), both generated from `detections.yml` by
`scripts/build_coverage.py`. A test fails if they drift out of sync.

[`report.html`](report.html) is a self-contained catalog of the whole pack:
every attack with the verdict it must get and the CRS family or custom rule that
delivers it, paired against the benign traffic that must pass. Also generated
from `detections.yml` (`scripts/build_report.py`), also guarded by a staleness
test. Open it offline; it loads no external resources.

## Run it

```bash
docker compose up -d
uv sync
uv run pytest -v
docker compose down -v
```

## Layout

```
docker-compose.yml   nginx + ModSecurity + CRS, plus an echo backend
detections.yml       attack/benign fixtures with expected verdicts
rules/               custom SecRules (the authored detection layer)
scripts/             build_coverage.py + build_report.py, both from detections.yml
COVERAGE.md          generated ATT&CK coverage table
coverage.json        generated ATT&CK Navigator layer
report.html          generated self-contained detection catalog
tests/               replay runner: send request, assert block + rule id
.github/workflows/   CI that stands the stack up and replays every fixture
```
