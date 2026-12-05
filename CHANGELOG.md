# Changelog

## v3.2.0 - 2026-12-05

Fixes:
- Android/Termux: when /proc/net/arp and `ip neigh` are blocked
  and the device list comes back empty, discovery now falls back
  to a ping sweep (plus `arp -a` parsing) and prints a clear
  message explaining why the list may be short.
- Gateway detection fallbacks for Android without root:
  `ip route get` (local lookup, no packet sent), getprop DHCP
  gateway, termux-wifi-connectioninfo and `route -n`. The user is
  asked only when every method fails; nothing is guessed.
- Ping sweep reads the real netmask (ip addr / /proc/net/route
  mask / ifconfig) instead of assuming /24, with a safety limit
  of 1024 hosts closest to the router.
- MAC vendor lookup loads an optional larger offline `oui.txt`
  next to the script (IEEE formats supported); no match stays
  Unknown. A small oui.txt ships with the tool.
- WPA type detection improved: nmcli active network + key-mgmt,
  wpa_cli status, iw/iwconfig and termux-wifi-connectioninfo.
  WPA2/WPA3 mixed mode and WPA/TKIP are reported; the honest
  "not detected" fallback stays.
- Boxed TXT report stays aligned at every width 40-78 columns.
- Menu extended to 01-12 (00 Exit); old tests updated for the
  new version, menu and report text.

New functions (each with unit tests):
- check_https_admin(ip): HTTPS admin page + HTTP redirect check
  with finding and fix; integrated into the full check.
- log_watch_events(path) + watch mode: join/leave alerts written
  to a local log (time, MAC, IP only); devices that LEFT are
  reported too. Menu 09, --watch.
- export_markdown(report): Markdown report for GitHub issues
  (--report md / all).
- check_ipv6_exposure(): this device's global IPv6 addresses and
  firewall-risk explanation; nobody else is probed. Menu 10.
- list_mdns_devices(): passive mDNS listening (sends nothing)
  to name IoT devices - printer, camera, TV. Menu 11, --mdns.
- compare_scans(file_a, file_b): diff two saved JSON reports -
  score change, new/closed ports, new/gone devices. Menu 12,
  --compare.
- --config file support (JSON: known_file, interval, output_dir,
  router, sweep, watch_log). See wifi-homeguard.example.json.

Defensive rules unchanged: no login attempts, no default
credentials, no brute force, private RFC1918 targets only,
authorization prompt before any probe, no password ever stored
or reported, results never faked.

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
