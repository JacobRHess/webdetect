# Security

## Threat model

webdetect stands up a WAF (ModSecurity + OWASP CRS) in Docker and fires
crafted HTTP requests through it, then reads back the audit log to confirm
the right rule fired. The attack payloads in `detections.yml` are real
(SQL injection strings, an XSS tag, a JNDI lookup, a tiny PHP web shell),
so a few precautions are deliberate:

- Payloads are sent to a throwaway echo backend that only reflects the
  request. No interpreter runs them. The web-shell fixture
  (`<?php system($_GET['c']); ?>`) is matched on its filename by a
  ModSecurity rule and is never executed: nothing in the stack speaks PHP.
- The whole stack is a disposable Docker network bound to localhost. CI
  tears it down with `docker compose down -v` on every run. Nothing
  touches the host filesystem except the read-only rules mount.
- The test harness reads the audit log with a fixed `docker compose exec`
  argument list (no shell, no untrusted string in argv). A hostile value
  in a fixture cannot become a command.
- Both container images are pinned by digest, so the engine under test
  cannot shift out from under the fixtures between runs.

ModSecurity, the CRS, and the base images are outside this project's trust
boundary. Use the pinned, packaged builds.

## Reporting a vulnerability

Open a private security advisory on the repository (Security tab,
"Report a vulnerability") with a description and, if you can, a minimal
reproducer. I will respond within seven days. For anything where GitHub
itself is the wrong channel, email `hess.jacobr@gmail.com` with the
subject prefix `[webdetect security]`.

## Known accepted risks

None outstanding. `pip-audit` runs in CI and currently reports no known
vulnerabilities in the dependency set.
