# ATT&CK coverage

Generated from `detections.yml` by `scripts/build_coverage.py` — do not edit by hand.

| Technique | Detections | Cases |
|-----------|------------|-------|
| T1059 | 1 | `rce-command-injection` |
| T1190 | 6 | `sqli-union-select`, `xss-script-tag`, `path-traversal-passwd`, `log4shell-jndi-header`, `php-code-injection`, `crlf-response-splitting` |
| T1505.003 | 2 | `webshell-known-filename`, `webshell-script-upload` |
| T1552.005 | 1 | `ssrf-cloud-metadata` |
| T1595 | 1 | `scanner-sqlmap-ua` |

**11 attack detections across 5 ATT&CK techniques.**
