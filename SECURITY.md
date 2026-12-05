# Security Policy

## Supported version

WiFi-HomeGuard v3.2.0 is the current release.

## Reporting a vulnerability

If you find a security issue in WiFi-HomeGuard, please contact
DARK IBRAHIM privately first instead of posting it publicly:

- Telegram: https://t.me/Hunter_1B4H14
- GitHub: https://github.com/darkibrahim193-tech/wifi-homeguard

Please include the version, your operating system, and clear steps
to reproduce the issue. Do not include real passwords or private
network details in a report.

## Defensive-use promise

WiFi-HomeGuard is a defensive checker for your own home router and
network. It never tries router logins or default credentials, never
brute-forces, and refuses public IP targets. The HTTPS admin check
sends two plain GET requests with no credentials. mDNS discovery is
passive listening only - it sends nothing. The IPv6 check reads
only this device's own addresses. Watch mode logs only the time,
MAC and IP of joining/leaving devices, locally. Reports of misuse
features being requested will be declined.
