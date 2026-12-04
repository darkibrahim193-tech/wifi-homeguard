<div align="center">

# WiFi-HomeGuard

**Home Router Security Checker**

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="220">

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-3.0.0-orange)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech/wifi-homeguard
Telegram  : https://t.me/Hunter_1B4H14
Website   : https://darkibrahim193-tech.github.io/
```

</div>

```
 __        ___ _____ _       _   _                      
 \ \      / (_)/ __(_)     | | | | ___  _ __ ___   ___ 
  \ \ /\ / /| | |_  | |_____| |_| |/ _ \| '_ ` _ \ / _ \
   \ V  V / | |  _| | |_____|  _  | (_) | | | | | |  __/
    \_/\_/  |_|_|   |_|     |_| |_|\___/|_| |_| |_|\___|
                 G U A R D                              
        Home Router Security Checker  v3.0.0
```

**WiFi-HomeGuard** checks your **own** home router and home network
for the mistakes that actually get home networks hacked: dangerous
open ports (Telnet, UPnP, TR-069, SMB and more), an unknown device
sitting on your WiFi, weak WiFi passwords, broken DNS, WPS and
Remote Management left on, and old firmware. It gives a transparent
**0-100 security score** - every deducted point is a named finding
with a plain-English fix.

Defensive only, by design:

- **No router login attempts. No default-credential trying.**
- **No brute force, no exploit, no WPS attack.**
- Router targets must be private home-network addresses
  (10.x.x.x, 172.16-31.x.x, 192.168.x.x). Public IPs are refused.
- An authorization prompt (y/n) runs before any network probe.
  Answering `n` stops the tool before a single packet is sent.
- The WiFi password check is fully local. The password is never
  stored, logged, sent, or written into any report.
- Results are never faked. If the WPA2/WPA3 type cannot be detected
  on your device, the tool says so and tells you how to check it
  manually in the router settings.

## Features

| # | Feature |
| --- | --- |
| 01 | Full Router Check - gateway detection, reachability + latency, dangerous-port check, brand fingerprint, devices, DNS, score |
| 02 | Connected Devices - ARP table plus optional authorized ping sweep, offline MAC vendor hints |
| 03 | Known Devices - save your device MAC list (only after you confirm), alert on new/unknown devices next run |
| 04 | WiFi Password Strength - fully local, password never stored or reported |
| 05 | DNS Check - system resolvers, resolution test, private/public resolver note |
| 06 | Internet Ping + Speed - optional, warns about data use first, result labelled approximate |
| 07 | WPS + Remote Management hardening guide, generic per-brand steps |
| 08 | Firmware Update guide - official firmware only, backup warning, never auto-updates |

Router brand fingerprinting covers TP-Link, Tenda, Huawei, ZTE,
MikroTik, D-Link, ASUS, Netgear, Linksys, Xiaomi, Mercusys,
TOTOLINK, FiberHome, Nokia, Zyxel, Cisco, Ubiquiti, Ruijie, Cudy
and Netis - from the public HTTP title/headers only. With no
evidence the brand is reported as **Unknown**, never guessed.

Reports export as English **TXT** and/or **JSON**, with every
finding, its deduction, and its fix.

## Requirements

- Python 3.8 or newer. No third-party packages.
- Works on Kali Linux, Kali NetHunter and Arch Linux.

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/wifi-homeguard.git
```

```bash
cd wifi-homeguard
```

```bash
python3 wifi_homeguard.py
```

## Usage

Interactive menu (ISF-style, numbered 01-08, 00 Exit):

```bash
python3 wifi_homeguard.py
```

Full check (asks for authorization first):

```bash
python3 wifi_homeguard.py --full
```

Full check for a specific router, with device ping sweep:

```bash
python3 wifi_homeguard.py --full --router 192.168.0.1 --sweep
```

Export TXT + JSON reports:

```bash
python3 wifi_homeguard.py --full --report both
```

List connected devices:

```bash
python3 wifi_homeguard.py --devices --sweep
```

Save/compare known devices:

```bash
python3 wifi_homeguard.py --known --sweep
```

Check WiFi password strength (hidden prompt, never stored):

```bash
python3 wifi_homeguard.py --password-check
```

DNS check:

```bash
python3 wifi_homeguard.py --dns
```

Internet ping + approximate speed test (uses about 5 MB data, asks first):

```bash
python3 wifi_homeguard.py --speed
```

Hardening guides:

```bash
python3 wifi_homeguard.py --guide wps
```

```bash
python3 wifi_homeguard.py --guide firmware
```

Skip the authorization prompt only on your own network:

```bash
python3 wifi_homeguard.py --full --authorize
```

## Honest limits

- Port checks are plain TCP connect checks only. UDP services
  (for example UPnP on UDP) are not proven closed by a closed
  TCP result.
- Device discovery can miss sleeping or powered-off devices.
  Wake devices and run the ping sweep for a fuller list.
- MAC vendor names come from a small offline table and are hints
  only. MAC addresses can be spoofed or randomized; unknown
  vendors are reported as Unknown.
- The WPA2/WPA3 type often cannot be detected from the client
  device. When it cannot, the tool says so instead of guessing.
- The speed test is approximate and uses about 5 MB of data.
  Real speed varies by time, signal strength and server load.
- DNS failure is reported as failure, never dressed up as
  "DNS hijacking" without evidence.
- A good score is not a guarantee of safety. Keep firmware
  updated and passwords strong.
- Not yet tested on the author's phone - please report issues.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Author

**DARK IBRAHIM** - Cyber Security Expert & Bug Hunter

- GitHub: https://github.com/darkibrahim193-tech/wifi-homeguard
- Telegram: https://t.me/Hunter_1B4H14
- Website: https://darkibrahim193-tech.github.io/

## Disclaimer

WiFi-HomeGuard is strictly for educational purposes and defensive,
authorized security checking of your own home router and network
only. DARK IBRAHIM is not responsible for any misuse of this tool.

## License

MIT - see [LICENSE](LICENSE).
