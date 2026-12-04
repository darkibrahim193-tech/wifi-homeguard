# Changelog

## v3.0.0 - 2026-12-04

- First release of WiFi-HomeGuard by DARK IBRAHIM.
- Home router security checker with ISF-style ASCII banner
  (red boxes, cyan labels, yellow menu numbers, 01-08, 00 Exit).
- Gateway/router detection, reachability and latency check.
- Dangerous open-port check by plain TCP connect only.
- Router brand fingerprint from public HTTP title/headers,
  honest Unknown when there is no evidence.
- Connected-device discovery (ARP table + optional authorized
  ping sweep) with offline MAC vendor hints.
- Known-device save/compare with new-device alerts.
- DNS check, local WiFi password strength check (password never
  stored or reported), transparent 0-100 score, TXT/JSON reports.
- Optional internet ping + approximate speed test with data-use
  warning, WPS/Remote Management guide, firmware update guide.
- Defensive only: no login attempts, no credential trying,
  authorization prompt before probes, private-IP targets only.
