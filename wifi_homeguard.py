#!/usr/bin/env python3
"""
WiFi-HomeGuard - Home Router Security Checker

A defensive checker for your OWN home router and home network, by
DARK IBRAHIM. It detects the router (gateway) address, checks whether
the router answers, looks for dangerous open ports with plain TCP
connect checks, fingerprints the router brand from its public HTTP
title/headers, lists devices seen on the home network, checks DNS,
checks WiFi password strength fully locally, and produces a
transparent 0-100 security score with a fix for every finding.

Defensive only, by design:
  * No router login attempts. No default-credential trying.
  * No brute force, no exploit, no WPS attack.
  * Router targets must be private RFC1918 addresses; public IPs
    are refused.
  * An authorization prompt (y/n) runs before any network probe.
    Answering "n" stops the tool before a single packet is sent.
  * The WiFi password is checked in memory only. It is never
    stored, logged, or written into any report.
  * Results are never faked. If something cannot be detected on
    this device (for example the WPA2/WPA3 type), the tool says so
    and explains how to check it manually in the router settings.

Runs on Kali Linux, Kali NetHunter, Arch Linux and Termux
(Android) with Python 3. Standard library only - no pip packages
needed. Android/Termux often blocks the ARP table and gateway
lookup without root; v3.2.0 adds honest fallbacks for both and
says clearly when a result could not be detected.

Copyright (c) 2026 DARK IBRAHIM. Released under the MIT License.
"""
from __future__ import annotations

import argparse
import getpass
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Optional

__author__ = "DARK IBRAHIM"
# Version set by DARK IBRAHIM. Change it HERE only, then update the
# matching version in README.md and CHANGELOG.md.
VERSION = "3.2.0"
__version__ = VERSION
__license__ = "MIT"

GITHUB_URL = "https://github.com/darkibrahim193-tech/wifi-homeguard"
TELEGRAM_URL = "https://t.me/Hunter_1B4H14"
WEBSITE_URL = "https://darkibrahim193-tech.github.io/"

EXIT_OK, EXIT_ERROR, EXIT_INTERRUPTED = 0, 1, 130

# ==========================================================
#  THEME (ISF style: red boxes, cyan labels, yellow numbers)
# ==========================================================
GREEN, CYAN, PINK = 46, 51, 201
RED, ORANGE, YELLOW, WHITE, GRAY = 196, 208, 226, 255, 244

USE_COLOR = False


def init_color(force_off: bool = False) -> None:
    """Colour only on a real terminal; never when piped/redirected."""
    global USE_COLOR
    USE_COLOR = (
        sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and not force_off
    )
    if USE_COLOR and os.name == "nt":
        os.system("")


def paint(text: str, color: Optional[int] = None, bold: bool = False) -> str:
    if not USE_COLOR:
        return text
    codes = "\033[1m" if bold else ""
    if color is not None:
        codes += f"\033[38;5;{color}m"
    return f"{codes}{text}\033[0m"


def term_width() -> int:
    return shutil.get_terminal_size((80, 24)).columns


def _box_top(title: str, w: int) -> str:
    label = f" {title} "
    left = max(2, (w - len(label)) // 2)
    right = max(0, w - left - len(label))
    return (paint("+" + "-" * left, RED)
            + paint(label, RED, bold=True)
            + paint("-" * right + "+", RED))


def _box_row(label: str, value: str, w: int) -> str:
    inner = w - 2
    text = f" {label:<9}: {value}"
    text = text[:inner].ljust(inner)
    # Colour the label part cyan, the value white, borders red.
    split = min(len(f" {label:<9}: "), inner)
    return (paint("|", RED) + paint(text[:split], CYAN)
            + paint(text[split:], WHITE) + paint("|", RED))


def _box_bottom(w: int) -> str:
    return paint("+" + "-" * (w - 2) + "+", RED)


ASCII_ART = [
    r" __        ___ _____ _       _   _                      ",
    r" \ \      / (_)/ __(_)     | | | | ___  _ __ ___   ___ ",
    "  \\ \\ /\\ / /| | |_  | |_____| |_| |/ _ \\| '_ ` _ \\ / _ \\",
    r"   \ V  V / | |  _| | |_____|  _  | (_) | | | | | |  __/",
    r"    \_/\_/  |_|_|   |_|     |_| |_|\___/|_| |_| |_|\___|",
    r"                 G U A R D                              ",
]


def banner() -> str:
    """ASCII banner + DARK IBRAHIM header box, narrow-phone friendly."""
    w = max(40, min(term_width() - 2, 58))
    rows = [paint(line[:w].center(w), RED, bold=True) for line in ASCII_ART]
    rows.append(paint("Home Router Security Checker".center(w), WHITE, bold=True))
    rows.append(_box_top("DARK IBRAHIM", w))
    rows.append(_box_row("Version", f"v{VERSION}", w))
    rows.append(_box_row("Author", "DARK IBRAHIM", w))
    rows.append(_box_row("GitHub", "github.com/darkibrahim193-tech", w))
    rows.append(_box_row("Telegram", TELEGRAM_URL, w))
    rows.append(_box_row("Title", "Cyber Security Expert & Bug Hunter", w))
    rows.append(_box_bottom(w))
    return "\n".join(rows)


MENU_ITEMS = [
    ("01", "Full Router Check"),
    ("02", "Connected Devices"),
    ("03", "Known Devices: Save / Compare"),
    ("04", "WiFi Password Strength"),
    ("05", "DNS Check"),
    ("06", "Internet Ping + Speed (approx)"),
    ("07", "WPS + Remote Management Guide"),
    ("08", "Firmware Update Guide"),
    ("09", "Watch Mode (join/leave log)"),
    ("10", "IPv6 Exposure Check"),
    ("11", "mDNS Devices (passive)"),
    ("12", "Compare Two Saved Reports"),
    ("00", "Exit"),
]


def menu() -> str:
    w = max(40, min(term_width() - 2, 58))
    rows = [_box_top("MENU", w)]
    for number, label in MENU_ITEMS:
        inner = w - 2
        text = f" [{number}] {label}"[:inner].ljust(inner)
        rows.append(paint("|", RED)
                    + paint(text[:6], YELLOW, bold=True)
                    + paint(text[6:], CYAN)
                    + paint("|", RED))
    rows.append(_box_bottom(w))
    rows.append(paint("Only check a router/network you own or manage.", GRAY))
    return "\n".join(rows)


# ==========================================================
#  DATA MODEL
# ==========================================================
@dataclass
class Finding:
    severity: str          # CRITICAL / HIGH / MEDIUM / LOW / INFO / OK
    title: str
    detail: str
    remediation: str
    deduction: int = 0     # points removed from the 100 score


@dataclass
class Device:
    ip: str
    mac: str
    vendor: str = "Unknown"
    source: str = "arp"    # arp / sweep / arp+sweep


@dataclass
class Report:
    router_ip: Optional[str] = None
    router_reachable: Optional[bool] = None
    router_latency_ms: Optional[float] = None
    router_brand: str = "Unknown"
    brand_evidence: str = ""
    open_ports: list = field(default_factory=list)   # list of dicts
    devices: list = field(default_factory=list)      # list of Device
    new_devices: list = field(default_factory=list)  # list of Device
    dns_resolvers: list = field(default_factory=list)
    dns_resolution_ok: Optional[bool] = None
    wpa_type: Optional[str] = None     # None = could not detect
    password_label: Optional[str] = None   # label only, never the password
    password_score: Optional[int] = None
    https_admin: dict = field(default_factory=dict)  # check_https_admin
    device_note: str = ""          # why the device list may be short
    subnet_prefixlen: Optional[int] = None  # real netmask, e.g. 24
    findings: list = field(default_factory=list)     # list of Finding
    score: int = 100
    generated_at: str = ""

    def verdict(self) -> str:
        if self.score >= 85:
            return "GOOD - keep it maintained"
        if self.score >= 65:
            return "FAIR - fix the findings below"
        if self.score >= 40:
            return "WEAK - fix the high findings soon"
        return "RISKY - fix the critical findings now"


# ==========================================================
#  ADDRESS VALIDATION (private RFC1918 only)
# ==========================================================
RFC1918_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def is_private_rfc1918(value: str) -> bool:
    """True only for 10/8, 172.16/12, 192.168/16 addresses."""
    try:
        addr = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    if not isinstance(addr, ipaddress.IPv4Address):
        return False
    return any(addr in net for net in RFC1918_NETWORKS)


def validate_router_ip(value: str) -> str:
    """Return the cleaned router IP or raise ValueError with a reason."""
    cleaned = str(value).strip()
    try:
        ipaddress.ip_address(cleaned)
    except ValueError:
        raise ValueError(f"'{cleaned}' is not a valid IP address.")
    if not is_private_rfc1918(cleaned):
        raise ValueError(
            f"'{cleaned}' is not a private home-network address. "
            "WiFi-HomeGuard only checks routers on private RFC1918 "
            "networks (10.x.x.x, 172.16-31.x.x, 192.168.x.x). "
            "Public IP addresses are refused."
        )
    return cleaned


# ==========================================================
#  AUTHORIZATION GATE (before any probe)
# ==========================================================
def require_authorization(
    authorized: bool = False,
    input_func: Callable[[str], str] = input,
    print_func: Callable[[str], None] = print,
) -> bool:
    """Ask y/n unless --authorize was given. 'n' means: send nothing."""
    if authorized:
        return True
    print_func("")
    print_func(paint("AUTHORIZATION CHECK", YELLOW, bold=True))
    print_func("This tool sends network probes (port connect checks,")
    print_func("device discovery) to the router and home network.")
    print_func("Only continue on a router/network you own or manage.")
    try:
        answer = input_func("Is this your own home network? (y/n): ")
    except (EOFError, KeyboardInterrupt):
        print_func("\nStopped. No probes were sent.")
        return False
    if str(answer).strip().lower() in ("y", "yes"):
        return True
    print_func("Stopped. No probes were sent.")
    return False


# ==========================================================
#  GATEWAY DETECTION (parse only; probing happens later)
# ==========================================================
def parse_proc_net_route(text: str) -> Optional[str]:
    """Parse Linux /proc/net/route content; return default gateway."""
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 3:
            continue
        destination, gateway_hex = parts[1], parts[2]
        if destination != "00000000" or gateway_hex == "00000000":
            continue
        try:
            raw = bytes.fromhex(gateway_hex)
        except ValueError:
            continue
        if len(raw) != 4:
            continue
        # /proc/net/route stores the gateway little-endian.
        return ".".join(str(b) for b in reversed(raw))
    return None


def parse_ip_route(text: str) -> Optional[str]:
    """Parse `ip route` output; return the default gateway."""
    for line in (text or "").splitlines():
        match = re.match(r"default\s+via\s+(\d+\.\d+\.\d+\.\d+)", line.strip())
        if match:
            return match.group(1)
    return None


def parse_route_n(text: str) -> Optional[str]:
    """Parse `route -n` / `netstat -rn` output; return the gateway."""
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "default"):
            if is_private_rfc1918(parts[1]):
                return parts[1]
    return None


def parse_ip_route_get(text: str) -> Optional[str]:
    """Parse `ip route get 1.1.1.1` output. This is a local route
    lookup only - it sends no packet to the internet."""
    match = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", text or "")
    if match and is_private_rfc1918(match.group(1)):
        return match.group(1)
    return None


def parse_termux_wifi_info(text: str) -> dict:
    """Parse termux-wifi-connectioninfo JSON. Returns {} on bad input.
    Note: Termux:API normally reports SSID/IP/link speed, not the
    gateway or the WPA type, so missing keys stay missing - they
    are never invented."""
    try:
        data = json.loads(text or "")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _run_command_text(cmd: list, runner: Optional[Callable] = None) -> str:
    """Run a local read-only command, return stdout text or ''.
    When no runner is injected, missing binaries are skipped
    quietly (common on Android/Termux)."""
    if runner is None:
        if shutil.which(cmd[0]) is None:
            return ""
        def runner(command):
            return subprocess.run(command, capture_output=True,
                                  text=True, timeout=5)
    try:
        result = runner(cmd)
    except (OSError, subprocess.SubprocessError):
        return ""
    if isinstance(result, str):
        return result
    return getattr(result, "stdout", "") or ""


def detect_gateway(runner: Optional[Callable] = None,
                   proc_route_text: Optional[str] = None) -> Optional[str]:
    """Best-effort gateway detection with Android/Termux fallbacks.
    Returns None - never a guess - so the caller can ask the user
    only when every method has failed. Order: /proc/net/route,
    `ip route`, `ip route get` (local lookup, no packet sent),
    Android getprop DHCP gateway, termux-wifi-connectioninfo,
    then `route -n`."""
    if proc_route_text is None:
        try:
            proc_route_text = Path("/proc/net/route").read_text(
                encoding="utf-8", errors="ignore")
        except OSError:
            proc_route_text = ""
    gateway = parse_proc_net_route(proc_route_text)
    if gateway and is_private_rfc1918(gateway):
        return gateway
    for cmd, parser in (
            (["ip", "route"], parse_ip_route),
            (["ip", "-4", "route", "show", "default"], parse_ip_route),
            (["ip", "route", "get", "1.1.1.1"], parse_ip_route_get)):
        gateway = parser(_run_command_text(cmd, runner))
        if gateway and is_private_rfc1918(gateway):
            return gateway
    # Android without root: the DHCP gateway is often in getprop.
    for key in ("dhcp.wlan0.gateway", "dhcp.eth0.gateway",
                "dhcp.wlan1.gateway"):
        value = _run_command_text(["getprop", key], runner).strip()
        if is_private_rfc1918(value):
            return value
    info = parse_termux_wifi_info(
        _run_command_text(["termux-wifi-connectioninfo"], runner))
    for key in ("gateway", "router", "gateway_ip"):
        value = str(info.get(key, "")).strip()
        if is_private_rfc1918(value):
            return value
    gateway = parse_route_n(_run_command_text(["route", "-n"], runner))
    if gateway and is_private_rfc1918(gateway):
        return gateway
    return None


def ask_router_ip(
    input_func: Callable[[str], str] = input,
    print_func: Callable[[str], None] = print,
) -> Optional[str]:
    """Ask the user for the router IP when detection fails."""
    print_func("Could not detect the router (gateway) address automatically.")
    print_func("It is usually printed on the sticker under the router,")
    print_func("or shown as 'Gateway' in your WiFi connection details.")
    for _ in range(3):
        try:
            value = input_func("Enter your router IP (blank to cancel): ")
        except (EOFError, KeyboardInterrupt):
            return None
        if not str(value).strip():
            return None
        try:
            return validate_router_ip(value)
        except ValueError as exc:
            print_func(str(exc))
    print_func("Too many invalid attempts. Stopping.")
    return None


# ==========================================================
#  PORT CHECKS (plain TCP connect only, no login, no exploit)
# ==========================================================
# port -> (service, severity, deduction, remediation)
PORT_RISKS = {
    21: ("FTP", "HIGH", 15,
         "Disable FTP on the router; it sends passwords in plain text."),
    22: ("SSH", "MEDIUM", 5,
         "Keep SSH only if you use it; use a strong admin password and "
         "never expose SSH to the internet."),
    23: ("Telnet", "CRITICAL", 20,
         "Disable Telnet immediately; it sends everything, including "
         "passwords, in plain text."),
    53: ("DNS", "LOW", 3,
         "DNS on the home network is normal. Make sure it is not open "
         "to the internet (WAN side) in the router settings."),
    80: ("HTTP admin panel", "MEDIUM", 5,
         "The admin panel is reachable over plain HTTP on the home "
         "network. Change the default admin password; use HTTPS if "
         "the router offers it."),
    139: ("NetBIOS", "HIGH", 12,
          "Disable NetBIOS/file sharing on the router unless you "
          "really need it."),
    161: ("SNMP", "HIGH", 12,
          "Disable SNMP, or change the default community string; "
          "SNMP can leak full device details."),
    443: ("HTTPS admin panel", "INFO", 0,
          "HTTPS admin access is the safer option. Keep the admin "
          "password strong and unique."),
    445: ("SMB file sharing", "HIGH", 15,
          "Disable SMB sharing on the router unless you really need "
          "it; never expose it to the internet."),
    1900: ("UPnP", "HIGH", 12,
           "Disable UPnP in the router settings; it lets apps open "
           "internet ports without asking you. Note: UPnP also uses "
           "UDP, so a closed TCP result is not proof it is off."),
    3389: ("Remote Desktop (RDP)", "HIGH", 15,
           "Disable RDP forwarding; never expose Remote Desktop to "
           "the internet."),
    5900: ("VNC", "HIGH", 15,
           "Disable VNC on the router/network edge; never expose it "
           "to the internet."),
    7547: ("TR-069 (ISP management)", "HIGH", 12,
           "TR-069 is used by some ISPs to manage the router. If your "
           "ISP does not need it, ask them or disable CWMP/TR-069 in "
           "the settings."),
    8080: ("HTTP alt / remote admin", "MEDIUM", 8,
           "An extra HTTP service is open. Check whether Remote "
           "Management (WAN admin) is enabled and turn it off."),
    8291: ("MikroTik WinBox", "MEDIUM", 8,
           "WinBox management is open on the home network. Use a "
           "strong password and never expose WinBox to the internet."),
    8443: ("HTTPS alt admin", "LOW", 2,
           "An extra HTTPS admin service is open. Confirm you "
           "enabled it and keep the admin password strong."),
}

CHECK_PORTS = sorted(PORT_RISKS)


def port_risk(port: int) -> tuple:
    """Return (service, severity, deduction, remediation) for a port."""
    return PORT_RISKS.get(
        int(port),
        ("Unknown service", "MEDIUM", 5,
         "An unexpected service is open. Identify it in the router "
         "settings and disable it if you do not need it."),
    )


def tcp_connect(ip: str, port: int, timeout: float = 1.0) -> bool:
    """One plain TCP connect. True if the port accepts a connection.

    ConnectionRefusedError is re-raised on purpose: a refusal is a
    clear answer from the host (it proves the host is reachable),
    which is different from a timeout or no answer at all. Callers
    that only care about open/closed must catch it (scan_ports does).
    Other OSErrors (timeout, unreachable, ...) return False.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except ConnectionRefusedError:
        raise
    except (OSError, OverflowError):
        # OverflowError: port outside 0-65535 (socket raises it,
        # it is not an OSError subclass).
        return False


def check_router_reachable(
    ip: str,
    connector: Callable[[str, int, float], bool] = tcp_connect,
    timeout: float = 1.5,
) -> tuple:
    """Return (reachable, latency_ms). A refused connection still
    proves the router answered (tcp_connect re-raises
    ConnectionRefusedError for exactly this check), so a refusal
    counts as reachable. The ping fallback runs only when no port
    gave a clear answer (all timeouts / no reply)."""
    start = time.monotonic()
    for port in (80, 443, 53):
        try:
            if connector(ip, port, timeout):
                return True, round((time.monotonic() - start) * 1000, 1)
        except ConnectionRefusedError:
            return True, round((time.monotonic() - start) * 1000, 1)
        except (OSError, OverflowError):
            continue
    # No clear TCP answer; fall back to ping if present.
    if connector is tcp_connect and ping_host(ip, timeout=2):
        return True, round((time.monotonic() - start) * 1000, 1)
    return False, None


def ping_host(ip: str, timeout: int = 2) -> bool:
    """ICMP ping via the system ping command, if available."""
    flag = "-n" if os.name == "nt" else "-c"
    wait = ["-w", str(timeout * 1000)] if os.name == "nt" else ["-W", str(timeout)]
    try:
        result = subprocess.run(
            ["ping", flag, "1", *wait, ip],
            capture_output=True, text=True, timeout=timeout + 3)
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def scan_ports(
    ip: str,
    ports: Iterable[int] = CHECK_PORTS,
    connector: Callable[[str, int, float], bool] = tcp_connect,
    timeout: float = 0.8,
) -> list:
    """TCP-connect check of the known-risk port list. Returns dicts."""
    validate_router_ip(ip)
    open_ports = []
    for port in ports:
        try:
            port_number = int(port)
            is_open = connector(ip, port_number, timeout)
        except (OSError, ValueError, OverflowError):
            # Refused / timed out / bad port value: not open.
            # One bad port must never crash the whole scan.
            continue
        if is_open:
            service, severity, deduction, remediation = port_risk(port_number)
            open_ports.append({
                "port": port_number,
                "service": service,
                "severity": severity,
                "deduction": deduction,
                "remediation": remediation,
            })
    return open_ports


# ==========================================================
#  ROUTER BRAND FINGERPRINT (public HTTP title/headers only)
# ==========================================================
# Ordered: more specific brands first. Evidence is required; with no
# evidence the brand stays "Unknown" - it is never guessed.
BRAND_PATTERNS = [
    ("MikroTik", ["mikrotik", "routeros", "winbox"]),
    ("TP-Link", ["tp-link", "tplink", "archer", "deco"]),
    ("Mercusys", ["mercusys"]),
    ("Tenda", ["tenda"]),
    ("TOTOLINK", ["totolink"]),
    ("Huawei", ["huawei", "echolife", "hg8245", "hg8546"]),
    ("ZTE", ["zte", "zxhn"]),
    ("FiberHome", ["fiberhome", "an5506"]),
    ("Nokia", ["nokia", "alcatel-lucent"]),
    ("D-Link", ["d-link", "dlink", "dir-"]),
    ("ASUS", ["asus", "asuswrt", "rt-ac", "rt-ax"]),
    ("Netgear", ["netgear", "nighthawk", "orbi"]),
    ("Linksys", ["linksys"]),
    ("Xiaomi", ["xiaomi", "miwifi", "mi router", "redmi router"]),
    ("Zyxel", ["zyxel"]),
    ("Cisco", ["cisco"]),
    ("Ubiquiti", ["ubiquiti", "unifi", "edgerouter"]),
    ("Ruijie", ["ruijie", "reyee"]),
    ("Cudy", ["cudy"]),
    ("Netis", ["netis"]),
]


def fingerprint_brand(title: str = "", server: str = "",
                      headers: Optional[dict] = None,
                      body: str = "") -> tuple:
    """Return (brand, evidence). Unknown when there is no evidence.
    Non-string inputs are treated as no evidence, never a crash."""
    if not isinstance(title, str):
        title = ""
    if not isinstance(server, str):
        server = ""
    if not isinstance(body, str):
        body = ""
    if not isinstance(headers, dict):
        headers = {}
    header_text = " ".join(
        f"{k}: {v}" for k, v in headers.items())
    haystacks = [
        ("page title", title or ""),
        ("Server header", server or ""),
        ("HTTP headers", header_text),
        ("page content", (body or "")[:4000]),
    ]
    seen = set()
    for brand, keywords in BRAND_PATTERNS:
        if brand in seen:
            continue
        seen.add(brand)
        for source, text in haystacks:
            lowered = text.lower()
            for keyword in keywords:
                if keyword in lowered:
                    return brand, f"'{keyword}' found in {source}"
    return "Unknown", "No brand evidence in the router web page/headers"


REDIRECT_STATUSES = (301, 302, 303, 307, 308)
MAX_REDIRECTS = 3


def _redirect_target(scheme: str, ip: str, port: int, path: str,
                     location: str) -> Optional[tuple]:
    """Resolve a Location header to (scheme, ip, port, path), or
    None when it must not be followed. Only http/https redirects to
    a private RFC1918 IP literal are followed: hostnames are refused
    (no DNS lookup, so no DNS-rebinding to a public address) and
    public IPs are refused via validate_router_ip."""
    base = f"{scheme}://{ip}:{port}{path}"
    joined = urllib.parse.urljoin(base, (location or "").strip())
    try:
        parsed = urllib.parse.urlparse(joined)
        target_port = parsed.port
    except ValueError:
        return None
    target_scheme = (parsed.scheme or "").lower()
    if target_scheme not in ("http", "https"):
        return None
    host = parsed.hostname or ""
    try:
        target_ip = validate_router_ip(host)
    except ValueError:
        return None
    if target_port is None:
        target_port = 443 if target_scheme == "https" else 80
    if not 1 <= target_port <= 65535:
        return None
    target_path = parsed.path or "/"
    if parsed.query:
        target_path = f"{target_path}?{parsed.query}"
    return target_scheme, target_ip, target_port, target_path


def fetch_router_http(ip: str, timeout: float = 3.0) -> dict:
    """GET / from the router admin page. No login, no credentials.
    Follows at most MAX_REDIRECTS redirects (many routers redirect
    HTTP to HTTPS or to a login page), but only to private RFC1918
    destinations - see _redirect_target."""
    validate_router_ip(ip)
    result = {"title": "", "server": "", "headers": {}, "body": "",
              "status": None, "port": None}
    redirects_followed = 0
    for start_port in (80, 8080):
        scheme, target_ip, port, path = "http", ip, start_port, "/"
        for _hop in range(MAX_REDIRECTS + 1):
            conn = None
            try:
                if scheme == "https":
                    # Fingerprint only: no credentials or user data
                    # are sent, and router certificates are almost
                    # always self-signed for an IP address, so the
                    # certificate cannot be verified here. The page
                    # is used as brand evidence, never trusted.
                    context = ssl.create_default_context()
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                    conn = http.client.HTTPSConnection(
                        target_ip, port, timeout=timeout, context=context)
                else:
                    conn = http.client.HTTPConnection(
                        target_ip, port, timeout=timeout)
                conn.request("GET", path, headers={
                    "User-Agent": f"WiFi-HomeGuard/{VERSION} "
                                  "(defensive checker)",
                    "Accept": "text/html",
                })
                response = conn.getresponse()
                raw = response.read(65536)
                result["status"] = response.status
                result["port"] = port
                result["headers"] = {k: v for k, v in response.getheaders()}
                result["server"] = response.getheader("Server", "") or ""
                text = raw.decode("utf-8", errors="ignore")
                result["body"] = text
                result["title"] = ""
                match = re.search(r"<title[^>]*>(.*?)</title>", text,
                                  re.IGNORECASE | re.DOTALL)
                if match:
                    result["title"] = re.sub(
                        r"\s+", " ", match.group(1)).strip()
                location = response.getheader("Location", "") or ""
                if (response.status in REDIRECT_STATUSES and location
                        and redirects_followed < MAX_REDIRECTS):
                    target = _redirect_target(
                        scheme, target_ip, port, path, location)
                    if target is not None:
                        redirects_followed += 1
                        scheme, target_ip, port, path = target
                        continue
                    # Redirect to a non-private / unsupported
                    # destination: do not follow it. Keep this
                    # response as the evidence.
                break
            except (OSError, ValueError, http.client.HTTPException):
                # ValueError: malformed redirect path (spaces or
                # control characters) rejected by http.client.
                break
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        if result["title"] or result["server"] or result["body"]:
            return result
    return result



# ==========================================================
#  HTTPS ADMIN PAGE CHECK (no login, no credentials)
# ==========================================================
def _admin_page_probe(ip: str, port: int, scheme: str,
                      timeout: float = 3.0) -> tuple:
    """GET / on the router admin page. Returns (status, headers)
    with lower-case header names, or (None, {}) when there is no
    HTTP answer. Redirects are NOT followed here: the caller needs
    to see whether HTTP redirects to HTTPS. No login is attempted
    and no credentials are sent."""
    conn = None
    try:
        if scheme == "https":
            # Router certificates are almost always self-signed for
            # an IP address, so verification is impossible here.
            # Nothing secret is sent; we only learn whether an
            # HTTPS admin page answers at all.
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(
                ip, port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        conn.request("GET", "/", headers={
            "User-Agent": f"WiFi-HomeGuard/{VERSION} (defensive checker)",
            "Accept": "text/html",
        })
        response = conn.getresponse()
        response.read(4096)
        headers = {k.lower(): v for k, v in response.getheaders()}
        return response.status, headers
    except (OSError, ValueError, http.client.HTTPException):
        return None, {}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def check_https_admin(ip: str, timeout: float = 3.0,
                      fetcher: Optional[Callable] = None) -> dict:
    """Does the router admin page offer HTTPS, and does plain HTTP
    redirect to it? Defensive only: two plain GET / requests, no
    login attempt, no credentials, private RFC1918 target only.

    Returns a dict: https_available, http_available,
    http_redirects_to_https, https_port, http_status,
    https_status, and a Finding (with fix text) under "finding".
    fetcher(ip, port, scheme, timeout) -> (status, headers) can be
    injected for tests."""
    validate_router_ip(ip)
    probe = fetcher or _admin_page_probe
    http_status, http_headers = probe(ip, 80, "http", timeout)
    https_status, _https_headers = probe(ip, 443, "https", timeout)
    https_port = 443 if https_status is not None else None
    if https_status is None:
        # Some routers put the HTTPS admin page on 8443 instead.
        alt_status, _alt_headers = probe(ip, 8443, "https", timeout)
        if alt_status is not None:
            https_status, https_port = alt_status, 8443
    http_available = http_status is not None
    https_available = https_status is not None
    location = ""
    if isinstance(http_headers, dict):
        location = str(http_headers.get("location")
                       or http_headers.get("Location") or "")
    redirects = bool(
        http_status in REDIRECT_STATUSES
        and urllib.parse.urlparse(location).scheme.lower() == "https")
    if https_available and redirects:
        finding = Finding(
            "OK", "Admin page uses HTTPS",
            f"HTTP redirects to HTTPS and the HTTPS admin page "
            f"answers on port {https_port}.",
            "Keep using the HTTPS address for router settings and "
            "keep the admin password strong and unique.", 0)
    elif https_available and http_available:
        finding = Finding(
            "LOW", "HTTPS admin available, HTTP does not redirect",
            f"The HTTPS admin page answers on port {https_port}, "
            "but plain HTTP also answers without redirecting to "
            "HTTPS, so the admin login can still be sent unencrypted.",
            "Use the https:// address yourself, and in the router "
            "settings enable 'redirect HTTP to HTTPS' or disable "
            "plain HTTP admin access if the option exists.", 2)
    elif http_available and not https_available:
        finding = Finding(
            "MEDIUM", "Admin page is HTTP only (no HTTPS)",
            "The router admin page answers over plain HTTP and no "
            "HTTPS admin page was found on port 443 or 8443. Anyone "
            "on the home network could read the admin login.",
            "Check the router settings for an HTTPS / secure admin "
            "option and enable it. If the router has none, use a "
            "strong unique admin password, keep unknown devices off "
            "the WiFi, and plan a firmware update or newer router.", 5)
    elif https_available:
        finding = Finding(
            "OK", "Admin page uses HTTPS",
            f"Only the HTTPS admin page answers (port {https_port}); "
            "plain HTTP does not.",
            "Keep using the HTTPS address for router settings.", 0)
    else:
        finding = Finding(
            "INFO", "Admin page not found on HTTP/HTTPS",
            "No admin page answered on port 80, 443 or 8443. The "
            "router may use a different port or an app only. This "
            "is reported as not detected, not guessed.",
            "Check the sticker/manual for the correct admin "
            "address. No action is needed from this result alone.", 0)
    return {
        "https_available": https_available,
        "http_available": http_available,
        "http_redirects_to_https": redirects,
        "https_port": https_port,
        "http_status": http_status,
        "https_status": https_status,
        "finding": finding,
    }


# ==========================================================
#  CONNECTED DEVICES (ARP table + optional authorized sweep)
# ==========================================================
# Small offline OUI table (first 3 MAC bytes). A vendor is a hint
# only: MACs can be spoofed or randomized. Unknown is never guessed.
OUI_VENDORS = {
    "00:0C:42": "MikroTik",
    "00:14:6C": "Netgear",
    "00:17:F2": "Apple",
    "00:1B:11": "D-Link",
    "00:1B:21": "Intel",
    "00:1C:42": "Parallels (virtual machine)",
    "00:1D:60": "ASUS",
    "00:50:56": "VMware (virtual machine)",
    "00:E0:4C": "Realtek",
    "00:E0:FC": "Huawei",
    "08:00:27": "VirtualBox (virtual machine)",
    "24:0A:C4": "Espressif (ESP32/ESP8266 device)",
    "30:AE:A4": "Espressif (ESP32/ESP8266 device)",
    "3C:15:C2": "Apple",
    "4C:5E:0C": "MikroTik",
    "50:C7:BF": "TP-Link",
    "64:09:80": "Xiaomi",
    "84:CC:A8": "Espressif (ESP32/ESP8266 device)",
    "A4:83:E7": "Apple",
    "B8:27:EB": "Raspberry Pi",
    "C8:3A:35": "Tenda",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "F0:18:98": "Apple",
}

MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")


def normalize_mac(mac: str) -> str:
    cleaned = str(mac).strip().upper().replace("-", ":")
    parts = cleaned.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        return cleaned
    try:
        [int(p, 16) for p in parts]
    except ValueError:
        return cleaned
    return ":".join(parts)


def is_randomized_mac(mac: str) -> bool:
    """Locally-administered bit set = private/randomized MAC."""
    normalized = normalize_mac(mac)
    try:
        first = int(normalized.split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first & 0x02)


# Optional larger offline OUI database. Drop the IEEE oui.txt (or
# any file in the formats parse_oui_text understands) next to
# wifi_homeguard.py and it is loaded automatically. Without it the
# small built-in table above is used. No network lookup is made.
OUI_FILE = Path(__file__).resolve().parent / "oui.txt"
_OUI_CACHE: dict = {}


def parse_oui_text(text: str) -> dict:
    """Parse an OUI file into {"AA:BB:CC": "Vendor"}. Understands
    the IEEE formats:
        00-0C-42   (hex)        MikroTik
        000C42     (base 16)    MikroTik
    and simple lines:
        00:0C:42 MikroTik   /   00:0C:42,MikroTik
    Bad lines are skipped, never guessed."""
    table = {}
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(
            r"^([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})[-:]([0-9A-Fa-f]{2})"
            r"[\s,]+(?:\(hex\)\s*)?(.+)$", stripped)
        if not match:
            match = re.match(
                r"^([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})"
                r"\s+\(base 16\)\s*(.+)$", stripped)
        if not match:
            continue
        oui = ":".join(match.group(i).upper() for i in (1, 2, 3))
        vendor = match.group(4).strip().strip(",").strip()
        if vendor:
            table[oui] = vendor
    return table


def load_oui_file(path: Optional[Path] = None) -> dict:
    """Load oui.txt (next to the script by default). Missing or
    unreadable file returns {} - the built-in table still applies."""
    target = Path(path) if path is not None else OUI_FILE
    try:
        return parse_oui_text(target.read_text(
            encoding="utf-8", errors="ignore"))
    except OSError:
        return {}


def _cached_oui_table() -> dict:
    try:
        stamp = OUI_FILE.stat().st_mtime
    except OSError:
        stamp = None
    if _OUI_CACHE.get("stamp") != stamp:
        _OUI_CACHE.clear()
        _OUI_CACHE["stamp"] = stamp
        _OUI_CACHE["table"] = load_oui_file() if stamp is not None else {}
    return _OUI_CACHE.get("table", {})


def clear_oui_cache() -> None:
    _OUI_CACHE.clear()


def mac_vendor(mac: str, oui_table: Optional[dict] = None) -> str:
    """Vendor hint for a MAC. Checks the optional oui.txt table
    first, then the built-in table. No match stays "Unknown"."""
    normalized = normalize_mac(mac)
    if is_randomized_mac(normalized):
        return "Unknown (private/randomized MAC)"
    table = oui_table if oui_table is not None else _cached_oui_table()
    if normalized[:8] in table:
        return table[normalized[:8]]
    return OUI_VENDORS.get(normalized[:8], "Unknown")


def parse_proc_net_arp(text: str) -> list:
    """Parse Linux /proc/net/arp into Device objects."""
    devices = []
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        ip, _hw, flags, mac = parts[0], parts[1], parts[2], parts[3]
        if mac == "00:00:00:00:00:00" or flags == "0x0":
            continue
        if not MAC_RE.fullmatch(mac):
            continue
        normalized = normalize_mac(mac)
        devices.append(Device(ip=ip, mac=normalized,
                              vendor=mac_vendor(normalized), source="arp"))
    return devices


def parse_ip_neigh(text: str) -> list:
    """Parse `ip neigh` output into Device objects."""
    devices = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 5 or "lladdr" not in parts:
            continue
        if "FAILED" in parts or "INCOMPLETE" in parts:
            continue
        lladdr_index = parts.index("lladdr")
        if lladdr_index + 1 >= len(parts):
            continue
        ip = parts[0]
        mac = parts[lladdr_index + 1]
        if not MAC_RE.fullmatch(mac):
            continue
        normalized = normalize_mac(mac)
        devices.append(Device(ip=ip, mac=normalized,
                              vendor=mac_vendor(normalized), source="arp"))
    return devices


def parse_arp_a(text: str) -> list:
    """Parse `arp -a` output into Device objects."""
    devices = []
    for line in (text or "").splitlines():
        if "incomplete" in line.lower():
            continue
        ip_match = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)", line)
        mac_match = MAC_RE.search(line)
        if not ip_match or not mac_match:
            continue
        normalized = normalize_mac(mac_match.group(0))
        devices.append(Device(ip=ip_match.group(1), mac=normalized,
                              vendor=mac_vendor(normalized), source="arp"))
    return devices


def read_arp_devices(runner: Optional[Callable] = None) -> list:
    """Devices from the local ARP/neighbour table (no probing).
    Android/Termux without root often blocks /proc/net/arp and
    `ip neigh`, so an empty list here does NOT prove the network
    is empty - discover_devices() adds a ping-sweep fallback."""
    try:
        text = Path("/proc/net/arp").read_text(encoding="utf-8", errors="ignore")
        devices = parse_proc_net_arp(text)
        if devices:
            return devices
    except OSError:
        pass
    devices = parse_ip_neigh(_run_command_text(["ip", "neigh"], runner))
    if devices:
        return devices
    return parse_arp_a(_run_command_text(["arp", "-a"], runner))


# ==========================================================
#  REAL NETMASK + SAFE PING SWEEP
# ==========================================================
MAX_SWEEP_HOSTS = 1024


def parse_ip_addr_cidr(text: str, router_ip: str) -> Optional[int]:
    """From `ip -o -f inet addr show`, the prefix length of the
    interface whose network contains the router."""
    try:
        router = ipaddress.ip_address(router_ip)
    except ValueError:
        return None
    best = None
    for match in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", text or ""):
        try:
            network = ipaddress.ip_network(
                f"{match.group(1)}/{match.group(2)}", strict=False)
        except ValueError:
            continue
        if router in network and (best is None or network.prefixlen > best):
            best = network.prefixlen
    return best


def parse_ifconfig_netmask(text: str, router_ip: str) -> Optional[int]:
    """From `ifconfig` output, prefix length for the interface
    whose network contains the router (dotted or hex netmask)."""
    try:
        router = ipaddress.ip_address(router_ip)
    except ValueError:
        return None
    best = None
    for match in re.finditer(
            r"inet\s+(?:addr:)?(\d+\.\d+\.\d+\.\d+).*?"
            r"(?:netmask\s+|Mask:)(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)",
            text or "", re.IGNORECASE):
        mask_text = match.group(2)
        try:
            if mask_text.lower().startswith("0x"):
                mask = str(ipaddress.ip_address(int(mask_text, 16)))
            else:
                mask = mask_text
            network = ipaddress.ip_network(
                f"{match.group(1)}/{mask}", strict=False)
        except ValueError:
            continue
        if router in network and (best is None or network.prefixlen > best):
            best = network.prefixlen
    return best


def parse_proc_route_mask(text: str, router_ip: str) -> Optional[int]:
    """From /proc/net/route, the mask of the connected route whose
    network contains the router. Masks there are little-endian hex."""
    try:
        router = ipaddress.ip_address(router_ip)
    except ValueError:
        return None
    best = None
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 8:
            continue
        try:
            destination = ipaddress.ip_address(
                ".".join(str(b) for b in reversed(bytes.fromhex(parts[1]))))
            mask = ipaddress.ip_address(
                ".".join(str(b) for b in reversed(bytes.fromhex(parts[7]))))
            network = ipaddress.ip_network(
                f"{destination}/{mask}", strict=False)
        except ValueError:
            continue
        if router in network and (best is None or network.prefixlen > best):
            best = network.prefixlen
    return best


def detect_subnet_prefixlen(router_ip: str,
                            runner: Optional[Callable] = None,
                            proc_route_text: Optional[str] = None) -> int:
    """The real subnet prefix length (netmask) around the router,
    e.g. 24 for 255.255.255.0. Falls back to 24 - the usual home
    size - only when nothing can be read; callers tell the user."""
    validate_router_ip(router_ip)
    found = parse_ip_addr_cidr(
        _run_command_text(["ip", "-o", "-f", "inet", "addr", "show"],
                          runner), router_ip)
    if found is not None:
        return found
    if proc_route_text is None:
        try:
            proc_route_text = Path("/proc/net/route").read_text(
                encoding="utf-8", errors="ignore")
        except OSError:
            proc_route_text = ""
    found = parse_proc_route_mask(proc_route_text, router_ip)
    if found is not None:
        return found
    found = parse_ifconfig_netmask(
        _run_command_text(["ifconfig"], runner), router_ip)
    if found is not None:
        return found
    return 24


def subnet_hosts(router_ip: str, prefixlen: int = 24,
                 max_hosts: int = MAX_SWEEP_HOSTS) -> list:
    """Host addresses in the router's subnet, using the real
    prefix length. Safety limit: at most max_hosts addresses are
    returned (the ones closest to the router), so a huge subnet
    can never turn into an endless sweep."""
    validate_router_ip(router_ip)
    prefixlen = max(8, min(32, int(prefixlen)))
    if prefixlen >= 31:
        return [router_ip]
    network = ipaddress.ip_network(f"{router_ip}/{prefixlen}", strict=False)
    hosts = [str(host) for host in network.hosts()]
    if len(hosts) > max_hosts:
        router_value = int(ipaddress.ip_address(router_ip))
        hosts.sort(key=lambda ip: abs(
            int(ipaddress.ip_address(ip)) - router_value))
        hosts = hosts[:max_hosts]
        hosts.sort(key=lambda ip: int(ipaddress.ip_address(ip)))
    return hosts


def sweep_plan(router_ip: str, prefixlen: Optional[int] = None,
               max_hosts: int = MAX_SWEEP_HOSTS,
               runner: Optional[Callable] = None) -> dict:
    """What a ping sweep would do: real prefix, host list, and
    whether the safety limit cut the list short."""
    if prefixlen is None:
        prefixlen = detect_subnet_prefixlen(router_ip, runner=runner)
    network = ipaddress.ip_network(f"{router_ip}/{prefixlen}", strict=False)
    total = max(0, network.num_addresses - 2) if prefixlen < 31 else 1
    hosts = subnet_hosts(router_ip, prefixlen, max_hosts)
    return {"prefixlen": prefixlen, "hosts": hosts,
            "total_hosts": total, "truncated": total > len(hosts),
            "max_hosts": max_hosts}


def ping_sweep(router_ip: str,
               ping_func: Callable[[str], bool] = ping_host,
               max_workers: int = 32,
               prefixlen: Optional[int] = None,
               max_hosts: int = MAX_SWEEP_HOSTS) -> list:
    """Ping hosts in the router's real subnet (netmask is read,
    not assumed /24), capped by the MAX_SWEEP_HOSTS safety limit.
    Authorization is the caller's job and must happen before this
    is called."""
    hosts = sweep_plan(router_ip, prefixlen=prefixlen,
                       max_hosts=max_hosts)["hosts"]
    alive = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for ip, ok in zip(hosts, pool.map(ping_func, hosts)):
            if ok:
                alive.append(ip)
    return alive


def merge_devices(arp_devices: list, sweep_ips: list) -> list:
    """Merge ARP devices with sweep results, de-duplicated by IP/MAC.
    Input Device objects are copied, never mutated: the caller's
    list keeps its original source values. Entries that are not
    Device objects are ignored instead of crashing the merge."""
    by_ip = {d.ip: replace(d) for d in arp_devices
             if isinstance(d, Device) and isinstance(d.ip, str) and d.ip}
    for ip in sweep_ips:
        if ip in by_ip:
            if by_ip[ip].source == "arp":
                by_ip[ip].source = "arp+sweep"
        else:
            by_ip[ip] = Device(ip=ip, mac="Unknown", vendor="Unknown",
                               source="sweep")
    return sorted(by_ip.values(),
                  key=lambda d: tuple(int(p) for p in d.ip.split("."))
                  if re.match(r"^\d+\.\d+\.\d+\.\d+$", d.ip) else (999,))



ANDROID_ARP_NOTE = (
    "The ARP/neighbour table gave no devices. On Android/Termux "
    "without root this table is often blocked, so the list can be "
    "short even when devices are connected. A ping sweep was used "
    "as a fallback; swept devices show MAC 'Unknown' because "
    "Android hides MAC addresses from apps. Sleeping devices can "
    "still be missed."
)


def discover_devices(router_ip: Optional[str] = None,
                     sweep: bool = False,
                     arp_func: Callable = read_arp_devices,
                     sweep_func: Callable = ping_sweep) -> tuple:
    """Connected devices with an Android/Termux fallback.

    Returns (devices, note, sweep_used). The ARP table is read
    first. A ping sweep runs when the user asked for it OR when
    the ARP table came back empty (the usual Android/Termux
    no-root case) - in that case `note` explains in plain words
    why the list may be short. Authorization must already have
    been given by the caller before any sweep probe is sent."""
    arp_devices = list(arp_func() or [])
    note = ""
    sweep_used = False
    sweep_ips = []
    if sweep or not arp_devices:
        if router_ip:
            sweep_ips = list(sweep_func(validate_router_ip(router_ip)) or [])
            sweep_used = True
            if not arp_devices:
                note = ANDROID_ARP_NOTE
        elif not arp_devices:
            note = (ANDROID_ARP_NOTE + " No router address was known, "
                    "so the ping-sweep fallback could not run.")
    return merge_devices(arp_devices, sweep_ips), note, sweep_used


# ==========================================================
#  KNOWN DEVICES (save/compare MAC list, only after confirm)
# ==========================================================
DEFAULT_KNOWN_FILE = Path.home() / ".wifi-homeguard-known.json"


def load_known_devices(path: Path = DEFAULT_KNOWN_FILE) -> list:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        macs = data.get("macs", [])
    elif isinstance(data, list):
        macs = data
    else:
        return []
    return sorted({normalize_mac(m) for m in macs if MAC_RE.fullmatch(str(m).strip())})


def save_known_devices(devices: list, path: Path = DEFAULT_KNOWN_FILE) -> list:
    """Save MAC addresses only (no IPs, no names). Returns saved MACs."""
    macs = sorted({normalize_mac(d.mac) for d in devices
                   if MAC_RE.fullmatch(d.mac or "")})
    payload = {
        "tool": "WiFi-HomeGuard",
        "version": VERSION,
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "macs": macs,
    }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return macs


def diff_known_devices(devices: list, known_macs: list) -> tuple:
    """Return (new_devices, missing_macs) compared with the saved list."""
    known = {normalize_mac(m) for m in known_macs}
    current = {normalize_mac(d.mac) for d in devices
               if MAC_RE.fullmatch(d.mac or "")}
    new_devices = [d for d in devices
                   if MAC_RE.fullmatch(d.mac or "")
                   and normalize_mac(d.mac) not in known]
    missing = sorted(known - current)
    return new_devices, missing



# ==========================================================
#  WATCH MODE (join/leave alerts, local log: time/MAC/IP only)
# ==========================================================
DEFAULT_WATCH_LOG = Path.home() / ".wifi-homeguard-watch.log"
DEFAULT_WATCH_INTERVAL = 60


def _device_key(device) -> str:
    mac = normalize_mac(getattr(device, "mac", "") or "")
    if MAC_RE.fullmatch(mac):
        return mac
    return str(getattr(device, "ip", "") or "")


def diff_watch_events(previous: list, current: list) -> tuple:
    """Return (joined, left) Device lists between two scans.
    Devices are matched by MAC when known, else by IP. A device
    that LEFT is reported just like one that joined."""
    before = {_device_key(d): d for d in previous if _device_key(d)}
    after = {_device_key(d): d for d in current if _device_key(d)}
    joined = [after[key] for key in sorted(after) if key not in before]
    left = [before[key] for key in sorted(before) if key not in after]
    return joined, left


def log_watch_events(path, previous: list, current: list,
                     timestamp: Optional[str] = None) -> list:
    """Write join/leave alerts to a local log file and return the
    event lines. Each line holds ONLY the time, the event word,
    the MAC and the IP - no names, no passwords, nothing else.
    Example: 2026-12-05T10:00:00+00:00 JOINED B8:27:EB:11:22:33 192.168.0.5
    """
    stamp = timestamp or datetime.now(timezone.utc).isoformat()
    joined, left = diff_watch_events(previous, current)
    lines = []
    for word, devices in (("JOINED", joined), ("LEFT", left)):
        for device in devices:
            mac = normalize_mac(device.mac or "")
            if not MAC_RE.fullmatch(mac):
                mac = "Unknown"
            lines.append(f"{stamp} {word} {mac} {device.ip}")
    if lines:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            for line in lines:
                handle.write(line + "\n")
    return lines


def watch_devices(router_ip: Optional[str] = None,
                  interval: float = DEFAULT_WATCH_INTERVAL,
                  log_path: Path = DEFAULT_WATCH_LOG,
                  iterations: Optional[int] = None,
                  sweep: bool = False,
                  device_func: Optional[Callable] = None,
                  sleep_func: Callable = time.sleep,
                  print_func: Callable = print) -> list:
    """Watch the home network: scan, wait `interval` seconds,
    scan again, and log/print devices that JOINED or LEFT.
    The first scan is the baseline (no alerts). Runs until
    Ctrl-C, or `iterations` scans when a limit is given.
    Authorization is the caller's job. Returns all event lines."""
    if device_func is None:
        def device_func():
            devices, _note, _used = discover_devices(
                router_ip=router_ip, sweep=sweep)
            return devices
    interval = max(1.0, float(interval))
    previous = None
    all_lines = []
    scan_number = 0
    while iterations is None or scan_number < iterations:
        scan_number += 1
        current = list(device_func() or [])
        if previous is None:
            print_func(f"Watching: {len(current)} device(s) seen. "
                       "New or leaving devices will be logged to "
                       f"{log_path}. Press Ctrl-C to stop.")
        else:
            lines = log_watch_events(log_path, previous, current)
            for line in lines:
                print_func(paint("ALERT: " + line, YELLOW, bold=True))
            all_lines.extend(lines)
            if not lines:
                print_func(f"Watch scan {scan_number}: no change "
                           f"({len(current)} device(s)).")
        previous = current
        if iterations is not None and scan_number >= iterations:
            break
        sleep_func(interval)
    return all_lines


# ==========================================================
#  DNS CHECK (evidence only - never a hijack claim)
# ==========================================================
def parse_resolv_conf(text: str) -> list:
    resolvers = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith(";"):
            continue
        parts = stripped.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            resolvers.append(parts[1])
    return resolvers


def read_dns_resolvers() -> list:
    try:
        return parse_resolv_conf(
            Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="ignore"))
    except OSError:
        return []


def classify_resolver(resolver: str) -> str:
    if is_private_rfc1918(resolver):
        return "private (router or ISP local resolver)"
    try:
        addr = ipaddress.ip_address(resolver)
    except ValueError:
        return "unknown format"
    if addr.is_loopback:
        return "loopback (local resolver on this device)"
    return "public resolver"


def check_dns(
    resolvers: Optional[list] = None,
    resolver_func: Optional[Callable] = None,
) -> tuple:
    """Return (resolvers, resolution_ok). Resolution is tested by
    resolving a well-known name; failure is reported as failure,
    never dressed up as 'DNS hijacking' without evidence."""
    if resolvers is None:
        resolvers = read_dns_resolvers()
    resolve = resolver_func or socket.getaddrinfo
    try:
        resolve("example.com", 80)
        ok = True
    except OSError:
        ok = False
    return resolvers, ok


# ==========================================================
#  WIFI PASSWORD STRENGTH (local only, never stored/logged)
# ==========================================================
COMMON_PASSWORDS = {
    "12345678", "123456789", "1234567890", "password", "password1",
    "admin", "admin123", "letmein", "qwerty123", "11111111",
    "00000000", "iloveyou", "welcome1", "wifi1234", "internet",
    "bangladesh", "12341234", "abcd1234", "87654321", "11223344",
    "router123", "home1234", "default", "changeme", "secret123",
}


def password_strength(password: str) -> tuple:
    """Return (score 0-100, label, tips). The password itself is
    never returned, stored, or logged anywhere."""
    pw = password or ""
    tips = []
    if not pw:
        return 0, "Weak", ["Enter a password to check."]
    if pw.lower() in COMMON_PASSWORDS:
        return 5, "Weak", [
            "This is a very common password. Change it today.",
            "Use at least 12 characters with letters, numbers and symbols.",
        ]
    score = 0
    length = len(pw)
    if length >= 8:
        score += 20
    else:
        tips.append("Use at least 12 characters (8 is the bare minimum).")
    if length >= 12:
        score += 20
    elif length >= 8:
        tips.append("12 or more characters is much stronger.")
    if length >= 16:
        score += 10
    classes = 0
    if re.search(r"[a-z]", pw):
        classes += 1
    if re.search(r"[A-Z]", pw):
        classes += 1
    else:
        tips.append("Add uppercase letters.")
    if re.search(r"\d", pw):
        classes += 1
    else:
        tips.append("Add numbers.")
    if re.search(r"[^A-Za-z0-9]", pw):
        classes += 1
    else:
        tips.append("Add symbols like ! # $ %.")
    score += classes * 10
    unique_ratio = len(set(pw)) / max(length, 1)
    if unique_ratio >= 0.6:
        score += 10
    else:
        tips.append("Avoid repeating the same characters.")
    lowered = pw.lower()
    sequences = ["1234", "abcd", "qwerty", "asdf", "zxcv", "9876", "dcba"]
    if any(seq in lowered for seq in sequences):
        score -= 15
        tips.append("Avoid keyboard sequences like 1234 or qwerty.")
    if re.search(r"(.)\1\1", pw):
        score -= 10
        tips.append("Avoid triple repeats like aaa or 111.")
    score = max(0, min(100, score))
    if score >= 85:
        label = "Very strong"
    elif score >= 65:
        label = "Strong"
    elif score >= 40:
        label = "Fair"
    else:
        label = "Weak"
    if label in ("Strong", "Very strong") and not tips:
        tips.append("Good password. Do not reuse it anywhere else.")
    return score, label, tips


def password_deduction(label: Optional[str]) -> int:
    return {"Weak": 20, "Fair": 10, "Strong": 0, "Very strong": 0}.get(
        label or "", 0)


# ==========================================================
#  WPA TYPE (honest: often not detectable from the client)
# ==========================================================
WPA_MANUAL_GUIDE = (
    "The WiFi security type (WPA2/WPA3) could not be detected from "
    "this device, so it is NOT guessed. Check it manually: open the "
    "router settings, go to Wireless / WiFi Security, and confirm it "
    "says WPA3 or WPA2/WPA3 mixed mode. Avoid WEP and WPA/TKIP - "
    "both are broken. If the router only offers WPA2, WPA2-AES is "
    "acceptable with a strong password."
)


def parse_wpa_output(text: str) -> Optional[str]:
    """Parse nmcli/iw/wpa_cli style output for the WiFi security
    type. Mixed WPA2/WPA3 is reported as such. No evidence returns
    None - the type is never guessed."""
    lowered = (text or "").lower()
    has_wpa3 = "wpa3" in lowered or re.search(r"\bsae\b", lowered)
    has_wpa2 = ("wpa2" in lowered or re.search(r"\brsn\b", lowered)
                or "wpa2-psk" in lowered)
    if has_wpa3 and has_wpa2:
        return "WPA2/WPA3"
    if has_wpa3:
        return "WPA3"
    if has_wpa2:
        return "WPA2"
    if "wep" in lowered:
        return "WEP"
    if "tkip" in lowered or re.search(r"\bwpa1\b", lowered):
        return "WPA/TKIP"
    if re.search(r"\bopen\b|\bnone\b", lowered) and "security" in lowered:
        return "Open (no password)"
    return None


def _parse_key_mgmt(text: str) -> Optional[str]:
    """Map a key-management value (nmcli / wpa_cli) to a WPA type.
    sae = WPA3, wpa-psk / WPA2-PSK = WPA2 (nmcli naming)."""
    lowered = (text or "").lower()
    if "sae" in lowered and ("wpa-psk" in lowered or "wpa2" in lowered):
        return "WPA2/WPA3"
    if "sae" in lowered:
        return "WPA3"
    if "wpa2-psk" in lowered or "wpa-psk" in lowered:
        return "WPA2"
    if "wpa1" in lowered or "tkip" in lowered:
        return "WPA/TKIP"
    return parse_wpa_output(text)


def detect_wpa_type(runner: Optional[Callable] = None) -> Optional[str]:
    """Detect the connected WiFi security type, trying in order:
    nmcli (active network), nmcli key-mgmt of the active
    connection, wpa_cli status, iw / iwconfig, and
    termux-wifi-connectioninfo. Returns None when it cannot be
    detected on this device - the honest fallback, never a guess.
    Note: termux-wifi-connectioninfo normally does not report the
    security type at all, so on Android this often stays None."""
    # 1) nmcli: only trust the ACTIVE / in-use network line.
    for cmd, markers in (
            (["nmcli", "-t", "-f", "ACTIVE,SECURITY", "dev", "wifi"],
             ("yes", "active")),
            (["nmcli", "-t", "-f", "IN-USE,SECURITY", "dev", "wifi", "list"],
             ("*", "yes"))):
        text = _run_command_text(cmd, runner)
        active = [ln for ln in text.splitlines()
                  if ln.strip().lower().startswith(markers)]
        found = parse_wpa_output("\n".join(active)) if active else None
        if found:
            return found
    # 2) nmcli key-mgmt of the active connection.
    text = _run_command_text(
        ["nmcli", "-t", "-f", "802-11-wireless-security.key-mgmt",
         "connection", "show", "--active"], runner)
    if text.strip():
        found = _parse_key_mgmt(text)
        if found:
            return found
    # 3) wpa_cli status (wpa_supplicant).
    text = _run_command_text(["wpa_cli", "status"], runner)
    for line in text.splitlines():
        if line.strip().lower().startswith("key_mgmt="):
            found = _parse_key_mgmt(line.split("=", 1)[1])
            if found:
                return found
    # 4) iw: find interfaces, then read each link. iw usually does
    #    not print the security type, so this is best-effort only.
    interfaces = re.findall(r"Interface\s+(\S+)",
                            _run_command_text(["iw", "dev"], runner))
    for iface in interfaces:
        for cmd in (["iw", "dev", iface, "link"], ["iwconfig", iface]):
            found = parse_wpa_output(_run_command_text(cmd, runner))
            if found:
                return found
    # 5) Termux:API - only if a security field is actually present.
    info = parse_termux_wifi_info(
        _run_command_text(["termux-wifi-connectioninfo"], runner))
    for key in ("security", "security_type", "wpa_type", "encryption"):
        if info.get(key):
            found = parse_wpa_output(str(info[key]))
            if found:
                return found
    return None


# ==========================================================
#  INTERNET PING + APPROXIMATE SPEED (optional, uses data)
# ==========================================================
SPEED_TEST_URL = "https://speed.cloudflare.com/__down?bytes=5000000"
SPEED_TEST_MAX_BYTES = 5_000_000


def internet_ping_ms(host: str = "1.1.1.1", port: int = 443,
                     timeout: float = 3.0,
                     connector: Optional[Callable] = None) -> Optional[float]:
    """TCP connect time to a public host, as a rough ping."""
    start = time.monotonic()
    try:
        if connector is not None:
            ok = connector(host, port, timeout)
        else:
            with socket.create_connection((host, port), timeout=timeout):
                ok = True
    except OSError:
        return None
    if not ok:
        return None
    return round((time.monotonic() - start) * 1000, 1)


def download_speed_mbps(url: str = SPEED_TEST_URL,
                        max_bytes: int = SPEED_TEST_MAX_BYTES,
                        timeout: float = 20.0,
                        opener: Optional[Callable] = None) -> Optional[dict]:
    """Approximate download speed. Downloads up to max_bytes of test
    data - the caller MUST warn the user about data use first."""
    import urllib.request
    open_url = opener or urllib.request.urlopen
    downloaded = 0
    start = time.monotonic()
    try:
        request = urllib.request.Request(
            url, headers={"User-Agent": f"WiFi-HomeGuard/{VERSION}"})
        with open_url(request, timeout=timeout) as response:
            while downloaded < max_bytes:
                chunk = response.read(min(65536, max_bytes - downloaded))
                if not chunk:
                    break
                downloaded += len(chunk)
    except (OSError, urllib.error.URLError, ValueError,
            http.client.HTTPException):
        # Network/URL failures only. KeyboardInterrupt and SystemExit
        # are BaseExceptions and were never caught here, and real
        # programming errors should surface instead of hiding as a
        # silent "speed test failed".
        return None
    seconds = time.monotonic() - start
    if downloaded == 0 or seconds <= 0:
        return None
    mbps = (downloaded * 8) / seconds / 1_000_000
    return {
        "mbps": round(mbps, 2),
        "downloaded_bytes": downloaded,
        "seconds": round(seconds, 2),
        "note": "Approximate result. Real speed varies by time, "
                "signal strength and server load.",
    }



# ==========================================================
#  IPV6 EXPOSURE (this device only - nobody else is probed)
# ==========================================================
def parse_ip6_addr(text: str) -> list:
    """Parse `ip -6 addr show` output into IPv6 address strings."""
    return re.findall(r"inet6\s+([0-9a-fA-F:]+)/\d+", text or "")


def _local_ipv6_addresses(runner: Optional[Callable] = None) -> list:
    addresses = parse_ip6_addr(
        _run_command_text(["ip", "-6", "addr", "show"], runner))
    if addresses:
        return addresses
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None,
                                   socket.AF_INET6)
        return sorted({info[4][0].split("%")[0] for info in infos})
    except OSError:
        return []


def check_ipv6_exposure(addresses: Optional[list] = None,
                        runner: Optional[Callable] = None) -> dict:
    """List THIS device's IPv6 addresses and explain the firewall
    risk. No other device is probed. A global IPv6 address is
    normal on modern networks and does not by itself mean the
    device is reachable from the internet - the router firewall
    decides that - but it must be checked, because IPv6 has no
    NAT hiding devices the way IPv4 home networks do."""
    if addresses is None:
        addresses = _local_ipv6_addresses(runner)
    global_addrs, link_local, unique_local = [], [], []
    for value in addresses or []:
        try:
            addr = ipaddress.ip_address(str(value).split("%")[0].strip())
        except ValueError:
            continue
        if not isinstance(addr, ipaddress.IPv6Address):
            continue
        if addr.is_link_local:
            link_local.append(str(addr))
        elif addr.is_private:
            unique_local.append(str(addr))
        elif addr.is_global:
            global_addrs.append(str(addr))
    if global_addrs:
        finding = Finding(
            "INFO", "This device has a global IPv6 address",
            f"Global IPv6: {', '.join(global_addrs)}. With IPv6 "
            "there is no NAT hiding your devices, so the router "
            "firewall is the only thing blocking incoming "
            "connections from the internet. A global address alone "
            "does not prove the device is reachable - most routers "
            "block unsolicited incoming IPv6 by default.",
            "In the router settings, confirm the IPv6 firewall is "
            "ON and incoming connections are blocked. Do not add "
            "IPv6 port-forwarding / pinhole rules you do not "
            "understand. Keep device firewalls on as well.", 0)
    else:
        finding = Finding(
            "OK", "No global IPv6 address on this device",
            "Only link-local / unique-local IPv6 (or none) was "
            "found, so this device has no direct IPv6 internet "
            "address right now.",
            "No action needed. If your ISP later enables IPv6, "
            "run this check again and confirm the router IPv6 "
            "firewall is on.", 0)
    return {
        "global_addresses": global_addrs,
        "link_local_addresses": link_local,
        "unique_local_addresses": unique_local,
        "finding": finding,
        "note": "Only this device was checked. No other device "
                "was probed.",
    }


# ==========================================================
#  MDNS PASSIVE DISCOVERY (listen only, send nothing)
# ==========================================================
MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353

MDNS_SERVICE_KINDS = {
    "_ipp._tcp": "Printer",
    "_ipps._tcp": "Printer",
    "_printer._tcp": "Printer",
    "_pdl-datastream._tcp": "Printer",
    "_googlecast._tcp": "TV / Chromecast",
    "_airplay._tcp": "TV / Apple TV",
    "_raop._tcp": "Speaker / AirPlay audio",
    "_spotify-connect._tcp": "Speaker",
    "_sonos._tcp": "Speaker",
    "_rtsp._tcp": "Camera",
    "_axis-video._tcp": "Camera",
    "_homekit._tcp": "Smart home device",
    "_hap._tcp": "Smart home device",
    "_matter._tcp": "Smart home device",
    "_http._tcp": "Web device (camera/router/IoT)",
    "_https._tcp": "Web device (camera/router/IoT)",
    "_ssh._tcp": "Computer / server",
    "_smb._tcp": "File sharing device",
    "_afpovertcp._tcp": "File sharing device",
    "_workstation._tcp": "Computer",
    "_companion-link._tcp": "Phone / tablet",
}


def classify_mdns_service(service: str) -> str:
    lowered = (service or "").lower()
    for suffix, kind in MDNS_SERVICE_KINDS.items():
        if lowered == suffix or lowered.endswith("." + suffix) \
                or suffix in lowered:
            return kind
    return "IoT / network device"


def _decode_dns_name(data: bytes, offset: int) -> tuple:
    """Decode a DNS name (with compression pointers).
    Returns (name, next_offset). Raises ValueError on bad data."""
    labels = []
    jumped = False
    next_offset = offset
    seen_pointers = set()
    while True:
        if offset >= len(data):
            raise ValueError("name runs past end of packet")
        length = data[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if pointer in seen_pointers:
                raise ValueError("compression pointer loop")
            seen_pointers.add(pointer)
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        if length & 0xC0:
            raise ValueError("bad label length")
        start, end = offset + 1, offset + 1 + length
        if end > len(data):
            raise ValueError("label runs past end of packet")
        labels.append(data[start:end].decode("utf-8", errors="ignore"))
        offset = end
    return ".".join(labels), next_offset


def parse_mdns_packet(data: bytes) -> list:
    """Parse one mDNS response packet into service dicts:
    {name, service, kind, host, ip, port}. Bad packets return [].
    Only answers/additionals are read; nothing is sent."""
    try:
        if len(data) < 12:
            return []
        _tid, _flags, qdcount, ancount, nscount, arcount = struct.unpack(
            ">HHHHHH", data[:12])
        offset = 12
        for _ in range(qdcount):
            _name, offset = _decode_dns_name(data, offset)
            offset += 4
        records = []
        for _ in range(ancount + nscount + arcount):
            name, offset = _decode_dns_name(data, offset)
            if offset + 10 > len(data):
                return records
            rtype, _rclass, _ttl, rdlength = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            rdata_start = offset
            rdata_end = offset + rdlength
            if rdata_end > len(data):
                return records
            records.append((name, rtype, rdata_start, rdlength))
            offset = rdata_end
    except (ValueError, struct.error, IndexError):
        return []
    hosts_ip = {}
    services = {}
    for name, rtype, start, rdlength in records:
        try:
            if rtype == 1 and rdlength == 4:            # A
                hosts_ip[name.lower()] = socket.inet_ntoa(
                    data[start:start + 4])
            elif rtype == 28 and rdlength == 16:        # AAAA
                hosts_ip.setdefault(
                    name.lower(),
                    socket.inet_ntop(socket.AF_INET6,
                                     data[start:start + 16]))
            elif rtype == 12:                           # PTR
                target, _ = _decode_dns_name(data, start)
                service = name
                if service.lower().endswith(".local"):
                    service = service[:-len(".local")]
                instance = target
                if instance.lower().endswith(".local"):
                    instance = instance[:-len(".local")]
                services.setdefault(instance.lower(), {
                    "name": instance, "service": service,
                    "kind": classify_mdns_service(service),
                    "host": "", "ip": "", "port": None})
            elif rtype == 33 and rdlength >= 6:         # SRV
                _prio, _weight, port = struct.unpack(
                    ">HHH", data[start:start + 6])
                host, _ = _decode_dns_name(data, start + 6)
                instance = name
                if instance.lower().endswith(".local"):
                    instance = instance[:-len(".local")]
                entry = services.setdefault(instance.lower(), {
                    "name": instance, "service": "",
                    "kind": "IoT / network device",
                    "host": "", "ip": "", "port": None})
                entry["host"] = host
                entry["port"] = port
                if not entry["service"]:
                    for suffix in MDNS_SERVICE_KINDS:
                        if suffix in instance.lower():
                            entry["service"] = suffix
                            entry["kind"] = classify_mdns_service(suffix)
                            break
        except (ValueError, struct.error, IndexError, OSError):
            continue
    for entry in services.values():
        if entry["host"]:
            entry["ip"] = hosts_ip.get(entry["host"].lower(), "")
    return sorted(services.values(),
                  key=lambda e: (e["kind"], e["name"].lower()))


def list_mdns_devices(timeout: float = 3.0,
                      socket_factory: Optional[Callable] = None,
                      max_packets: int = 200) -> list:
    """Passively listen for mDNS announcements on your own home
    network and name the IoT devices (printer, camera, TV...).
    This sends NOTHING - it only listens to the multicast group
    devices already announce to. Android may block multicast
    listening without extra permissions; an empty result then
    means 'nothing heard', never 'no devices exist'."""
    factory = socket_factory or (
        lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM,
                              socket.IPPROTO_UDP))
    sock = None
    found = {}
    try:
        sock = factory()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", MDNS_PORT))
        membership = struct.pack(
            "4sl", socket.inet_aton(MDNS_GROUP), socket.INADDR_ANY)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                        membership)
        sock.settimeout(max(0.1, float(timeout)))
        deadline = time.monotonic() + max(0.1, float(timeout))
        packets = 0
        while packets < max_packets:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, _addr = sock.recvfrom(65535)
            except (socket.timeout, TimeoutError):
                break
            packets += 1
            for entry in parse_mdns_packet(data):
                key = (entry["name"].lower(), entry["service"].lower())
                existing = found.get(key)
                if existing is None:
                    found[key] = entry
                else:
                    for field_name in ("host", "ip", "port"):
                        if not existing.get(field_name) \
                                and entry.get(field_name):
                            existing[field_name] = entry[field_name]
    except OSError:
        return sorted(found.values(),
                      key=lambda e: (e["kind"], e["name"].lower()))
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass
    return sorted(found.values(),
                  key=lambda e: (e["kind"], e["name"].lower()))


# ==========================================================
#  GUIDES (English, generic per-brand steps)
# ==========================================================
def wps_remote_guide() -> str:
    return """WPS + REMOTE MANAGEMENT HARDENING GUIDE
========================================

WHY IT MATTERS
  WPS lets devices join WiFi with a short PIN or a button press.
  The PIN method has been broken for years - turn WPS off.
  Remote Management (WAN admin) exposes the router login page to
  the whole internet. Turn it off unless you truly need it.

GENERAL STEPS (most routers)
  1. Connect to your home WiFi and open the router address in a
     browser (often 192.168.0.1 or 192.168.1.1 - check the sticker).
  2. Log in with YOUR admin password (change it if it is default).
  3. Wireless / WiFi settings -> WPS -> Disable / Off -> Save.
  4. Advanced / System / Administration -> Remote Management /
     WAN Access / Remote Web Access -> Disable -> Save.
  5. Also turn OFF: UPnP, Telnet, FTP, and port forwarding rules
     you do not recognise.
  6. Restart the router, then run WiFi-HomeGuard again.

PER-BRAND SHORTCUTS
  TP-Link : Advanced -> Wireless -> WPS (off);
            Advanced -> System Tools -> Administration ->
            Remote Management (off).
  Tenda   : WiFi Settings -> WPS (off);
            Advanced -> Remote Web Management (off).
  Huawei  : More Functions -> Wi-Fi Settings -> WPS (off);
            More Functions -> System Settings -> Remote (off).
  ZTE     : WLAN -> WPS (off);
            Management / Remote Management (off).
  D-Link  : Advanced -> Wi-Fi Protected Setup (off);
            Tools -> Admin -> Remote Management (off).
  ASUS    : Wireless -> WPS (off);
            Administration -> System -> Enable Web Access
            from WAN (off).
  Netgear : Advanced -> Advanced Setup -> Wireless Settings ->
            disable WPS; Advanced -> Remote Management (off).
  MikroTik: Wireless -> disable WPS on the interface;
            IP -> Services -> disable services you do not use
            and restrict the rest to your home network only.

Menu names vary by model and firmware. If you cannot find an
option, check the manual for your exact model on the official
brand website. Never download router tools from random sites."""


def firmware_guide() -> str:
    return """FIRMWARE UPDATE GUIDE
=====================

WHY IT MATTERS
  Firmware updates fix security holes in the router itself. An
  old, unpatched router is one of the easiest targets on a home
  network. WiFi-HomeGuard never updates firmware for you - you
  stay in control.

BEFORE YOU START
  1. Note your current firmware version (router settings ->
     Status / About / System Information).
  2. Back up the router configuration if the settings offer
     Backup / Export. Save the file somewhere safe.
  3. Write down your WiFi name, WiFi password and any special
     settings (port forwarding, static IPs) on paper.
  4. Update over a cable if possible, or stand close to the
     router. Never unplug the router during an update.

SAFE UPDATE STEPS
  1. Open the router settings and look for Firmware Update /
     Online Update / Check for Updates. Prefer this built-in
     check - it gets firmware from the maker directly.
  2. If updating manually, download firmware ONLY from the
     official brand website, for your EXACT model and hardware
     version (printed on the sticker). Firmware for a similar
     model can brick the router.
  3. Start the update and wait. It can take several minutes.
     Do not close the page, do not power off.
  4. After the restart, log in again, confirm the new version,
     and re-check: admin password, WPA2/WPA3, WPS off, Remote
     Management off.
  5. Run WiFi-HomeGuard again to confirm the score improved.

WARNINGS
  * Official firmware only. Random "custom firmware" files from
    forums or videos can contain malware or break the router.
  * If your ISP gave you the router, ask them before a manual
    update - they may manage updates themselves.
  * If the router is very old and no longer gets updates, plan
    to replace it. No setting can fix unpatched firmware."""


# ==========================================================
#  SCORING (transparent: every deduction is a named finding)
# ==========================================================
def build_findings(report: Report) -> list:
    findings = []
    if report.router_reachable is False:
        findings.append(Finding(
            "HIGH", "Router did not answer",
            f"No response from {report.router_ip}. The address may be "
            "wrong, or you may not be connected to the home WiFi.",
            "Confirm you are on your home WiFi and the router IP is "
            "correct, then run the check again.", 10))
    for entry in report.open_ports:
        if not isinstance(entry, dict):
            continue
        try:
            deduction = int(entry.get("deduction", 0))
        except (TypeError, ValueError):
            deduction = 0
        findings.append(Finding(
            str(entry.get("severity", "MEDIUM")),
            f"Port {entry.get('port', '?')} open "
            f"({entry.get('service', 'Unknown service')})",
            f"TCP connect to {report.router_ip}:"
            f"{entry.get('port', '?')} succeeded.",
            str(entry.get("remediation",
                          "Disable this service if you do not need it.")),
            deduction))
    if report.router_reachable and not report.open_ports:
        findings.append(Finding(
            "OK", "No dangerous ports found open",
            "None of the checked risky ports accepted a connection.",
            "Keep it that way: leave unused services disabled.", 0))
    if report.dns_resolution_ok is False:
        findings.append(Finding(
            "MEDIUM", "DNS resolution failed",
            "A test name could not be resolved. This can mean the "
            "internet link is down or DNS is misconfigured. It is "
            "not, by itself, proof of DNS hijacking.",
            "Check the internet connection, restart the router, and "
            "confirm the DNS settings in the router admin page.", 8))
    elif report.dns_resolution_ok:
        resolver_note = ", ".join(
            f"{r} ({classify_resolver(r)})" for r in report.dns_resolvers
        ) or "no resolver listed in system settings"
        findings.append(Finding(
            "INFO", "DNS resolution works",
            f"Resolvers: {resolver_note}.",
            "No action needed. A private resolver usually means the "
            "router/ISP answers DNS; a public resolver is also fine "
            "if you chose it yourself.", 0))
    if report.wpa_type is None:
        findings.append(Finding(
            "INFO", "WiFi security type not detected",
            WPA_MANUAL_GUIDE,
            "Check Wireless Security in the router settings manually.", 0))
    elif report.wpa_type in ("WEP", "WPA/TKIP", "Open (no password)"):
        findings.append(Finding(
            "CRITICAL", f"WiFi security is {report.wpa_type}",
            "This WiFi protection is broken or missing. Anyone nearby "
            "can join or read traffic.",
            "Switch to WPA3 or WPA2/WPA3 mixed mode with a strong "
            "password today.", 25))
    elif report.wpa_type == "WPA2":
        findings.append(Finding(
            "LOW", "WiFi security is WPA2",
            "WPA2-AES with a strong password is acceptable.",
            "Use WPA3 or WPA2/WPA3 mixed mode if the router offers it.", 3))
    elif report.wpa_type == "WPA3":
        findings.append(Finding(
            "OK", "WiFi security is WPA3",
            "WPA3 is the current strong standard.",
            "Keep the WiFi password strong and unique.", 0))
    elif report.wpa_type == "WPA2/WPA3":
        findings.append(Finding(
            "OK", "WiFi security is WPA2/WPA3 mixed mode",
            "Mixed mode lets newer devices use WPA3 while older "
            "devices still connect with WPA2.",
            "Keep the WiFi password strong and unique. Move to "
            "WPA3-only when all your devices support it.", 0))
    https_finding = None
    if isinstance(report.https_admin, dict):
        https_finding = report.https_admin.get("finding")
    if isinstance(https_finding, Finding):
        findings.append(https_finding)
    elif isinstance(https_finding, dict):
        try:
            findings.append(Finding(
                str(https_finding.get("severity", "INFO")),
                str(https_finding.get("title", "HTTPS admin check")),
                str(https_finding.get("detail", "")),
                str(https_finding.get("remediation", "")),
                int(https_finding.get("deduction", 0))))
        except (TypeError, ValueError):
            pass
    if report.password_label:
        deduction = password_deduction(report.password_label)
        severity = ("HIGH" if report.password_label == "Weak"
                    else "MEDIUM" if report.password_label == "Fair" else "OK")
        findings.append(Finding(
            severity, f"WiFi password strength: {report.password_label}",
            f"Local check score {report.password_score}/100. "
            "The password itself was not stored or reported.",
            "Use 12+ characters with upper/lowercase, numbers and "
            "symbols. Never reuse the WiFi password elsewhere."
            if deduction else "Keep this password private and unique.",
            deduction))
    if report.new_devices:
        names = ", ".join(
            f"{d.ip} ({d.mac}, {d.vendor})" for d in report.new_devices)
        findings.append(Finding(
            "HIGH", f"{len(report.new_devices)} new/unknown device(s)",
            f"Not in your saved known-device list: {names}",
            "If you do not recognise a device, change the WiFi "
            "password, reconnect your own devices, then save the "
            "known-device list again.", 10))
    return findings


def compute_score(findings: list) -> int:
    return max(0, min(100, 100 - sum(f.deduction for f in findings)))


# ==========================================================
#  REPORT RENDERING + EXPORT (English, no password ever)
# ==========================================================
def report_to_dict(report: Report) -> dict:
    data = asdict(report)
    data["tool"] = "WiFi-HomeGuard"
    data["version"] = VERSION
    data["author"] = __author__
    data["verdict"] = report.verdict()
    return data


def _boxed_report_lines(lines: list, width: int) -> list:
    """Wrap plain lines into an aligned box. Every returned line
    is exactly `width` characters, at any width from 40 to 78."""
    width = max(40, min(78, int(width)))
    inner = width - 4
    boxed = ["+" + "-" * (width - 2) + "+"]
    for line in lines:
        if line == "\x00rule":
            boxed.append("| " + "-" * inner + " |")
            continue
        wrapped = textwrap.wrap(
            line, width=inner, break_long_words=True,
            break_on_hyphens=False) or [""]
        for part in wrapped:
            boxed.append("| " + part.ljust(inner) + " |")
    boxed.append("+" + "-" * (width - 2) + "+")
    return boxed


def render_report_text(report: Report,
                       width: Optional[int] = None) -> str:
    """Boxed text report. The box stays aligned at every terminal
    width from 40 (narrow phone) to 78 columns."""
    if width is None:
        width = max(40, min(term_width() - 2, 78))
    lines = []
    lines.append(f"WiFi-HomeGuard v{VERSION} - Home Router Report")
    lines.append(f"Author : {__author__}")
    lines.append(f"GitHub : {GITHUB_URL}")
    if report.generated_at:
        lines.append(f"Date   : {report.generated_at}")
    lines.append("\x00rule")
    lines.append(f"Router IP      : {report.router_ip or 'not set'}")
    reachable = ("yes" if report.router_reachable else
                 "no" if report.router_reachable is False else "not checked")
    lines.append(f"Router answers : {reachable}")
    if report.router_latency_ms is not None:
        lines.append(f"Router latency : {report.router_latency_ms} ms")
    lines.append(f"Router brand   : {report.router_brand}"
                 + (f" ({report.brand_evidence})" if report.brand_evidence else ""))
    lines.append(f"WiFi security  : {report.wpa_type or 'not detected on this device'}")
    if isinstance(report.https_admin, dict) and report.https_admin:
        https = report.https_admin
        if https.get("https_available"):
            https_text = f"yes (port {https.get('https_port')})"
            https_text += ("; HTTP redirects to HTTPS"
                           if https.get("http_redirects_to_https")
                           else "; HTTP does not redirect")
        elif https.get("http_available"):
            https_text = "no - HTTP only"
        else:
            https_text = "not detected on 80/443/8443"
        lines.append(f"HTTPS admin    : {https_text}")
    if report.open_ports:
        lines.append("Open ports     : " + ", ".join(
            f"{p['port']} ({p['service']})" for p in report.open_ports))
    else:
        lines.append("Open ports     : none of the checked risky ports")
    if report.subnet_prefixlen:
        lines.append(f"Subnet         : /{report.subnet_prefixlen} "
                     "(real netmask)")
    lines.append(f"Devices seen   : {len(report.devices)}")
    for device in report.devices:
        lines.append(f"  - {device.ip} {device.mac} "
                     f"{device.vendor} [{device.source}]")
    if report.device_note:
        lines.append(f"Device note    : {report.device_note}")
    if report.new_devices:
        lines.append(f"NEW devices    : {len(report.new_devices)} "
                     "(not in your saved known list)")
    lines.append("DNS resolvers  : "
                 + (", ".join(report.dns_resolvers) or "none listed"))
    dns_ok = ("yes" if report.dns_resolution_ok else
              "no" if report.dns_resolution_ok is False else "not checked")
    lines.append(f"DNS works      : {dns_ok}")
    if report.password_label:
        lines.append(f"Password check : {report.password_label} "
                     f"({report.password_score}/100, checked locally, "
                     "password not stored)")
    lines.append("\x00rule")
    lines.append(f"SECURITY SCORE : {report.score}/100 - {report.verdict()}")
    lines.append("\x00rule")
    lines.append("FINDINGS (every deduction is listed):")
    for finding in report.findings:
        lines.append(f"[{finding.severity}] {finding.title}"
                     + (f" (-{finding.deduction})" if finding.deduction else ""))
        lines.append(f"    {finding.detail}")
        lines.append(f"    Fix: {finding.remediation}")
    lines.append("\x00rule")
    lines.append("Honest limits: TCP connect checks only; UDP services "
                 "are not proven closed. Device discovery can miss "
                 "sleeping devices. A good score is not a guarantee.")
    lines.append("Defensive use only, on your own home network.")
    return "\n".join(_boxed_report_lines(lines, width))


def _md_escape(value) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def export_markdown(report: Report,
                    output_dir: Optional[Path] = None):
    """Markdown (.md) report, ready to paste into a GitHub issue.
    With no output_dir, returns the markdown text. With an
    output_dir, writes the .md file there and returns its Path.
    The WiFi password is never included - label and score only."""
    lines = []
    lines.append(f"# WiFi-HomeGuard v{VERSION} - Home Router Report")
    lines.append("")
    lines.append(f"By **{__author__}** - {GITHUB_URL}")
    if report.generated_at:
        lines.append(f"\nGenerated: `{report.generated_at}`")
    lines.append("")
    lines.append(f"## Security score: {report.score}/100")
    lines.append("")
    lines.append(f"**{report.verdict()}**")
    lines.append("")
    lines.append("| Item | Result |")
    lines.append("| --- | --- |")
    reachable = ("yes" if report.router_reachable else
                 "no" if report.router_reachable is False else "not checked")
    rows = [
        ("Router IP", report.router_ip or "not set"),
        ("Router answers", reachable),
        ("Router brand", report.router_brand),
        ("WiFi security", report.wpa_type or "not detected on this device"),
        ("Open ports", ", ".join(
            f"{p['port']} ({p['service']})" for p in report.open_ports)
         or "none of the checked risky ports"),
        ("Devices seen", str(len(report.devices))),
        ("DNS resolvers", ", ".join(report.dns_resolvers) or "none listed"),
        ("DNS works", "yes" if report.dns_resolution_ok else
         "no" if report.dns_resolution_ok is False else "not checked"),
    ]
    if isinstance(report.https_admin, dict) and report.https_admin:
        rows.insert(4, ("HTTPS admin",
                        "yes" if report.https_admin.get("https_available")
                        else "no / not detected"))
    if report.password_label:
        rows.append(("Password check",
                     f"{report.password_label} ({report.password_score}/100, "
                     "checked locally, password not stored)"))
    for label, value in rows:
        lines.append(f"| {_md_escape(label)} | {_md_escape(value)} |")
    if report.devices:
        lines.append("")
        lines.append("## Devices seen")
        lines.append("")
        lines.append("| IP | MAC | Vendor | Source |")
        lines.append("| --- | --- | --- | --- |")
        for device in report.devices:
            lines.append(f"| {_md_escape(device.ip)} | "
                         f"{_md_escape(device.mac)} | "
                         f"{_md_escape(device.vendor)} | "
                         f"{_md_escape(device.source)} |")
    if report.device_note:
        lines.append("")
        lines.append(f"> Note: {_md_escape(report.device_note)}")
    lines.append("")
    lines.append("## Findings")
    for finding in report.findings:
        deduction = f" (-{finding.deduction})" if finding.deduction else ""
        lines.append("")
        lines.append(f"### [{finding.severity}] "
                     f"{_md_escape(finding.title)}{deduction}")
        lines.append("")
        lines.append(_md_escape(finding.detail))
        lines.append("")
        lines.append(f"**Fix:** {_md_escape(finding.remediation)}")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("Honest limits: TCP connect checks only; UDP services "
                 "are not proven closed. Device discovery can miss "
                 "sleeping devices. A good score is not a guarantee. "
                 "Defensive use only, on your own home network.")
    text = "\n".join(lines) + "\n"
    if output_dir is None:
        return text
    written = export_report(report, "md", Path(output_dir))
    return written[0] if written else None


def export_report(report: Report, fmt: str = "txt",
                  output_dir: Path = Path(".")) -> list:
    """Write TXT / JSON / Markdown report. fmt: txt, json, md,
    both (txt+json, as before) or all (txt+json+md).
    Returns written file paths."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    # Microseconds plus a counter suffix: two exports in the same
    # second (or even the same microsecond) never overwrite each
    # other.
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    extensions = []
    if fmt in ("txt", "both", "all"):
        extensions.append("txt")
    if fmt in ("json", "both", "all"):
        extensions.append("json")
    if fmt in ("md", "markdown", "all"):
        extensions.append("md")
    suffix = ""
    counter = 0
    while any((output_dir / f"wifi-homeguard-report-{stamp}{suffix}.{ext}")
              .exists() for ext in extensions):
        counter += 1
        suffix = f"-{counter}"
    written = []
    for ext in extensions:
        path = output_dir / f"wifi-homeguard-report-{stamp}{suffix}.{ext}"
        if ext == "txt":
            path.write_text(render_report_text(report), encoding="utf-8")
        elif ext == "md":
            path.write_text(export_markdown(report), encoding="utf-8")
        else:
            path.write_text(json.dumps(report_to_dict(report), indent=2),
                            encoding="utf-8")
        written.append(path)
    return written


# ==========================================================
#  COMPARE TWO SAVED JSON REPORTS
# ==========================================================
def _load_report_json(source) -> dict:
    if isinstance(source, dict):
        return source
    path = Path(source)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"Cannot read report file {path}: {exc}")
    except ValueError:
        raise ValueError(f"{path} is not a valid JSON report. "
                         "Use a wifi-homeguard-report-*.json file.")
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a WiFi-HomeGuard JSON report.")
    return data


def _report_port_set(data: dict) -> set:
    ports = set()
    for entry in data.get("open_ports") or []:
        if isinstance(entry, dict):
            try:
                ports.add(int(entry.get("port")))
            except (TypeError, ValueError):
                continue
    return ports


def _report_device_map(data: dict) -> dict:
    devices = {}
    for entry in data.get("devices") or []:
        if not isinstance(entry, dict):
            continue
        mac = normalize_mac(str(entry.get("mac", "")))
        key = mac if MAC_RE.fullmatch(mac) else str(entry.get("ip", ""))
        if key:
            devices[key] = entry
    return devices


def compare_scans(file_a, file_b,
                  print_func: Optional[Callable] = print) -> dict:
    """Diff two saved JSON reports and print what changed: score,
    new/removed open ports, new/gone devices, brand and WiFi
    security changes. Accepts file paths or already-loaded dicts.
    Returns the diff as a dict (with printable "changes" lines)."""
    before = _load_report_json(file_a)
    after = _load_report_json(file_b)
    score_before = before.get("score")
    score_after = after.get("score")
    try:
        score_change = int(score_after) - int(score_before)
    except (TypeError, ValueError):
        score_change = None
    ports_before, ports_after = _report_port_set(before), _report_port_set(after)
    new_ports = sorted(ports_after - ports_before)
    removed_ports = sorted(ports_before - ports_after)
    devices_before = _report_device_map(before)
    devices_after = _report_device_map(after)
    new_devices = [devices_after[k] for k in sorted(devices_after)
                   if k not in devices_before]
    gone_devices = [devices_before[k] for k in sorted(devices_before)
                    if k not in devices_after]
    changes = []
    if score_change is None:
        changes.append("Score: could not compare (missing score).")
    elif score_change == 0:
        changes.append(f"Score: unchanged at {score_after}/100.")
    else:
        direction = "improved" if score_change > 0 else "got worse"
        changes.append(
            f"Score: {score_before}/100 -> {score_after}/100 "
            f"({score_change:+d}, {direction}).")
    for port in new_ports:
        service, severity, _d, _f = port_risk(port)
        changes.append(f"NEW open port: {port} ({service}, {severity}).")
    for port in removed_ports:
        changes.append(f"Port closed since last scan: {port}.")
    if not new_ports and not removed_ports:
        changes.append("Open ports: no change.")
    for device in new_devices:
        changes.append(
            f"NEW device: {device.get('ip', '?')} "
            f"({device.get('mac', 'Unknown')}, "
            f"{device.get('vendor', 'Unknown')}).")
    for device in gone_devices:
        changes.append(
            f"Device gone: {device.get('ip', '?')} "
            f"({device.get('mac', 'Unknown')}, "
            f"{device.get('vendor', 'Unknown')}).")
    if not new_devices and not gone_devices:
        changes.append("Devices: no change.")
    for label, key in (("Router brand", "router_brand"),
                       ("WiFi security", "wpa_type"),
                       ("Router IP", "router_ip")):
        if before.get(key) != after.get(key):
            changes.append(f"{label}: {before.get(key) or 'unknown'} "
                           f"-> {after.get(key) or 'unknown'}.")
    if print_func is not None:
        print_func("Scan comparison (old -> new):")
        for line in changes:
            print_func(f"  - {line}")
    return {
        "score_before": score_before,
        "score_after": score_after,
        "score_change": score_change,
        "new_ports": new_ports,
        "removed_ports": removed_ports,
        "new_devices": new_devices,
        "gone_devices": gone_devices,
        "changes": changes,
    }


# ==========================================================
#  FULL SCAN ORCHESTRATION
# ==========================================================
def run_full_scan(
    router_ip: Optional[str] = None,
    authorized: bool = False,
    sweep: bool = False,
    known_file: Path = DEFAULT_KNOWN_FILE,
    input_func: Callable[[str], str] = input,
    print_func: Callable[[str], None] = print,
    probe_funcs: Optional[dict] = None,
) -> Optional[Report]:
    """Full defensive check. Authorization runs before ANY probe;
    answering 'n' returns None with zero probes sent. Each probe is
    isolated: if one fails, a warning is shown, that step uses a
    safe default, and the report is still produced."""
    probes = {
        "detect_gateway": detect_gateway,
        "reachable": check_router_reachable,
        "scan_ports": scan_ports,
        "fetch_http": fetch_router_http,
        "arp_devices": read_arp_devices,
        "sweep": ping_sweep,
        "https_admin": check_https_admin,
        "subnet_prefixlen": detect_subnet_prefixlen,
        "dns": check_dns,
        "wpa": detect_wpa_type,
    }
    if probe_funcs:
        probes.update(probe_funcs)

    def warn(step: str, exc: Exception) -> None:
        print_func(paint(
            f"Warning: {step} check failed ({exc}); continuing "
            "with no result for that step.", YELLOW))

    if not require_authorization(authorized, input_func, print_func):
        return None

    if router_ip:
        router_ip = validate_router_ip(router_ip)
    else:
        try:
            detected = probes["detect_gateway"]()
            router_ip = validate_router_ip(detected) if detected else None
        except Exception as exc:
            warn("gateway detection", exc)
            router_ip = None
        if not router_ip:
            router_ip = ask_router_ip(input_func, print_func)
            if not router_ip:
                print_func("No router IP given. Stopping - nothing was probed "
                           "beyond local gateway detection.")
                return None

    report = Report(router_ip=router_ip,
                    generated_at=datetime.now(timezone.utc).isoformat())
    print_func(f"Router IP: {router_ip}")
    try:
        reachable, latency = probes["reachable"](router_ip)
        reachable = bool(reachable)
    except Exception as exc:
        warn("router reachable", exc)
        reachable, latency = False, None
    report.router_reachable = reachable
    report.router_latency_ms = latency
    print_func(f"Router answers: {'yes' if reachable else 'no'}"
               + (f" ({latency} ms)" if latency is not None else ""))

    if reachable:
        try:
            report.open_ports = list(probes["scan_ports"](router_ip) or [])
        except Exception as exc:
            warn("port scan", exc)
            report.open_ports = []
        try:
            http_info = probes["fetch_http"](router_ip) or {}
            if not isinstance(http_info, dict):
                raise TypeError("fetch_http did not return a dict")
        except Exception as exc:
            warn("router web page", exc)
            http_info = {}
        brand, evidence = fingerprint_brand(
            title=http_info.get("title", ""),
            server=http_info.get("server", ""),
            headers=http_info.get("headers", {}),
            body=http_info.get("body", ""))
        report.router_brand = brand
        report.brand_evidence = evidence
        print_func(f"Router brand: {brand} ({evidence})")
        try:
            report.https_admin = probes["https_admin"](router_ip) or {}
            if not isinstance(report.https_admin, dict):
                raise TypeError("https_admin did not return a dict")
        except Exception as exc:
            warn("HTTPS admin check", exc)
            report.https_admin = {}

    try:
        arp_devices = list(probes["arp_devices"]() or [])
    except Exception as exc:
        warn("connected devices", exc)
        arp_devices = []
    sweep_ips = []
    # Android/Termux fallback: an empty ARP table usually means
    # the table is blocked, not that the network is empty, so the
    # ping sweep runs even when the user did not ask for it.
    if sweep or not arp_devices:
        try:
            report.subnet_prefixlen = int(
                probes["subnet_prefixlen"](router_ip))
        except Exception:
            report.subnet_prefixlen = 24
        total_hosts = max(0, 2 ** (32 - report.subnet_prefixlen) - 2)
        print_func(
            f"Ping-sweeping the home /{report.subnet_prefixlen} "
            "network (real netmask"
            + (f", safety limit {MAX_SWEEP_HOSTS} hosts"
               if total_hosts > MAX_SWEEP_HOSTS else "")
            + ")...")
        if not arp_devices:
            report.device_note = ANDROID_ARP_NOTE
            print_func(report.device_note)
        try:
            sweep_ips = list(probes["sweep"](router_ip) or [])
        except Exception as exc:
            warn("ping sweep", exc)
            sweep_ips = []
    report.devices = merge_devices(arp_devices, sweep_ips)

    known = load_known_devices(known_file)
    if known:
        report.new_devices, _missing = diff_known_devices(
            report.devices, known)

    try:
        resolvers, dns_ok = probes["dns"]()
        report.dns_resolvers = list(resolvers or [])
        report.dns_resolution_ok = dns_ok
    except Exception as exc:
        warn("DNS", exc)
        report.dns_resolvers = []
        report.dns_resolution_ok = None
    try:
        report.wpa_type = probes["wpa"]()
    except Exception as exc:
        warn("WiFi security type", exc)
        report.wpa_type = None

    report.findings = build_findings(report)
    report.score = compute_score(report.findings)
    return report


def print_devices(devices: list, print_func: Callable = print) -> None:
    if not devices:
        print_func("No devices seen. On Android/Termux the ARP table "
                   "is often blocked and sleeping devices are missed; "
                   "wake devices and try again.")
        return
    print_func(f"{'IP':<16}{'MAC':<19}{'Vendor':<34}Source")
    print_func("-" * 76)
    for device in devices:
        print_func(f"{device.ip:<16}{device.mac:<19}"
                   f"{device.vendor[:33]:<34}{device.source}")
    print_func("Vendor is a hint only - MACs can be spoofed or randomized.")


# ==========================================================
#  INTERACTIVE ACTIONS
# ==========================================================
def action_password_check(input_func=input, print_func=print,
                          getpass_func=getpass.getpass) -> tuple:
    print_func("The password is checked on this device only.")
    print_func("It is never stored, logged, sent, or put in a report.")
    try:
        password = getpass_func("Enter WiFi password (hidden): ")
    except (EOFError, KeyboardInterrupt):
        print_func("\nCancelled.")
        return None, None
    score, label, tips = password_strength(password)
    password = ""  # drop the reference immediately
    print_func(f"Strength: {label} ({score}/100)")
    for tip in tips:
        print_func(f"  - {tip}")
    return score, label


def action_speed_test(authorized: bool = False, input_func=input,
                      print_func=print) -> Optional[dict]:
    """Speed test with a data-use warning. --authorize (authorized)
    skips the Continue prompt; the warning is always shown."""
    print_func("This downloads up to about 5 MB of test data and")
    print_func("contacts a public speed-test server. It uses your")
    print_func("internet data. The result is approximate.")
    if not authorized:
        try:
            answer = input_func("Continue? (y/n): ")
        except (EOFError, KeyboardInterrupt):
            print_func("\nCancelled. Nothing was downloaded.")
            return None
        if str(answer).strip().lower() not in ("y", "yes"):
            print_func("Cancelled. Nothing was downloaded.")
            return None
    ping = internet_ping_ms()
    print_func(f"Internet ping (approx): "
               f"{ping if ping is not None else 'no answer'}"
               + (" ms" if ping is not None else ""))
    result = download_speed_mbps()
    if result is None:
        print_func("Speed test failed - no result is claimed. "
                   "Check the internet connection and try again.")
        return None
    print_func(f"Download speed (approx): {result['mbps']} Mbps")
    print_func(result["note"])
    return result


def action_known_devices(router_ip=None, authorized=False, sweep=False,
                         known_file=DEFAULT_KNOWN_FILE,
                         input_func=input, print_func=print) -> None:
    if not require_authorization(authorized, input_func, print_func):
        return
    target = router_ip or detect_gateway()
    devices, note, _used = discover_devices(
        router_ip=target, sweep=sweep)
    if note:
        print_func(note)
    print_devices(devices, print_func)
    known = load_known_devices(known_file)
    if known:
        new_devices, missing = diff_known_devices(devices, known)
        if new_devices:
            print_func(paint(
                f"ALERT: {len(new_devices)} new/unknown device(s) "
                "since the saved list:", RED, bold=True))
            print_devices(new_devices, print_func)
        else:
            print_func("No new devices compared with the saved list.")
        if missing:
            print_func(f"{len(missing)} saved device(s) not seen now "
                       "(may be off or asleep).")
    else:
        print_func("No saved known-device list yet.")
    try:
        answer = input_func(
            "Save the current device MAC list as known? (y/n): ")
    except (EOFError, KeyboardInterrupt):
        print_func("\nNot saved.")
        return
    if str(answer).strip().lower() in ("y", "yes"):
        macs = save_known_devices(devices, known_file)
        print_func(f"Saved {len(macs)} MAC address(es) to {known_file}")
        print_func("Only MAC addresses are saved - no IPs or names.")
    else:
        print_func("Not saved.")


def action_watch(router_ip=None, authorized=False, sweep=False,
                 interval=DEFAULT_WATCH_INTERVAL,
                 log_path=DEFAULT_WATCH_LOG, iterations=None,
                 input_func=input, print_func=print) -> list:
    """Watch mode with the authorization gate first."""
    if not require_authorization(authorized, input_func, print_func):
        return []
    target = router_ip or detect_gateway()
    if sweep and not target:
        target = ask_router_ip(input_func, print_func)
    print_func(f"Watch mode: checking every {int(interval)} seconds. "
               f"Alerts (time, MAC, IP only) go to {log_path}.")
    try:
        return watch_devices(router_ip=target, interval=interval,
                             log_path=Path(log_path),
                             iterations=iterations, sweep=sweep,
                             print_func=print_func)
    except KeyboardInterrupt:
        print_func("\nWatch mode stopped.")
        return []


def action_ipv6(print_func=print) -> dict:
    result = check_ipv6_exposure()
    finding = result["finding"]
    print_func(f"[{finding.severity}] {finding.title}")
    print_func(finding.detail)
    print_func(f"Fix: {finding.remediation}")
    print_func(result["note"])
    return result


def action_mdns(authorized=False, timeout=3.0, input_func=input,
                print_func=print) -> list:
    """Passive mDNS listening. Authorization gate first, even
    though nothing is sent - it is still your network's data."""
    if not require_authorization(authorized, input_func, print_func):
        return []
    print_func("Listening passively for mDNS announcements "
               f"({timeout:.0f} seconds, nothing is sent)...")
    devices = list_mdns_devices(timeout=timeout)
    if not devices:
        print_func("No mDNS announcements heard. That means "
                   "'nothing heard', not 'no devices': many devices "
                   "announce rarely, and Android may block multicast "
                   "listening. Try again while a printer/TV is awake.")
        return devices
    for entry in devices:
        address = entry["ip"] or entry["host"] or "address unknown"
        port = f":{entry['port']}" if entry.get("port") else ""
        print_func(f"  - {entry['kind']}: {entry['name']} "
                   f"({address}{port}) [{entry['service']}]")
    return devices


def action_compare(input_func=input, print_func=print):
    try:
        file_a = input_func("Old JSON report path: ").strip()
        file_b = input_func("New JSON report path: ").strip()
    except (EOFError, KeyboardInterrupt):
        print_func("\nCancelled.")
        return None
    if not file_a or not file_b:
        print_func("Both report paths are needed. Cancelled.")
        return None
    try:
        return compare_scans(file_a, file_b, print_func=print_func)
    except ValueError as exc:
        print_func(str(exc))
        return None


# ==========================================================
#  CONFIG FILE (--config, JSON)
# ==========================================================
CONFIG_KEYS = ("known_file", "interval", "watch_interval",
               "output_dir", "router", "sweep", "watch_log")


def load_config(path) -> dict:
    """Load a JSON config file. Known keys: known_file, interval
    (watch seconds), output_dir, router, sweep, watch_log.
    Unknown keys are ignored. Bad values raise ValueError with a
    plain explanation. Command-line options always win over the
    config file. Example: wifi-homeguard.example.json"""
    config_path = Path(path)
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"Cannot read config file {config_path}: {exc}")
    except ValueError:
        raise ValueError(f"{config_path} is not valid JSON. "
                         "See wifi-homeguard.example.json.")
    if not isinstance(data, dict):
        raise ValueError("Config file must contain a JSON object, "
                         "for example {\"interval\": 60}.")
    config = {}
    for key in CONFIG_KEYS:
        if key not in data:
            continue
        value = data[key]
        if key in ("interval", "watch_interval"):
            try:
                value = float(value)
            except (TypeError, ValueError):
                raise ValueError(f"Config '{key}' must be a number "
                                 "of seconds.")
            if value < 1:
                raise ValueError(f"Config '{key}' must be at least "
                                 "1 second.")
            config["interval"] = value
        elif key == "sweep":
            if not isinstance(value, bool):
                raise ValueError("Config 'sweep' must be true or false.")
            config[key] = value
        elif key == "router":
            config[key] = validate_router_ip(str(value))
        else:
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Config '{key}' must be a path string.")
            config[key] = str(Path(value).expanduser())
    return config


def interactive_menu(authorized: bool = False,
                     known_file: Path = DEFAULT_KNOWN_FILE,
                     interval: float = DEFAULT_WATCH_INTERVAL,
                     output_dir: Path = Path("."),
                     watch_log: Path = DEFAULT_WATCH_LOG) -> int:
    print(banner())
    last_report: Optional[Report] = None
    while True:
        print()
        print(menu())
        try:
            choice = input("Select option (00-12): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye. Stay safe.")
            return EXIT_OK
        choice = choice.zfill(2) if choice.isdigit() else choice
        try:
            if choice == "00":
                print("Goodbye. Stay safe.")
                return EXIT_OK
            elif choice == "01":
                sweep_answer = input(
                    "Also ping-sweep for devices? Slower. (y/n): ")
                report = run_full_scan(
                    authorized=authorized,
                    sweep=sweep_answer.strip().lower() in ("y", "yes"),
                    known_file=known_file)
                if report is not None:
                    last_report = report
                    print()
                    print(render_report_text(report))
                    save = input(
                        "Save report? (txt/json/md/both/all/no): "
                    ).strip().lower()
                    if save in ("txt", "json", "md", "both", "all"):
                        for path in export_report(report, save,
                                                  Path(output_dir)):
                            print(f"Saved: {path}")
            elif choice == "02":
                if require_authorization(authorized):
                    sweep_answer = input(
                        "Also ping-sweep for devices? Slower. (y/n): ")
                    gateway = detect_gateway()
                    if sweep_answer.strip().lower() in ("y", "yes") \
                            and not gateway:
                        gateway = ask_router_ip()
                    devices, note, _used = discover_devices(
                        router_ip=gateway,
                        sweep=sweep_answer.strip().lower() in ("y", "yes"))
                    if note:
                        print(note)
                    print_devices(devices)
            elif choice == "03":
                sweep_answer = input(
                    "Also ping-sweep for devices? Slower. (y/n): ")
                action_known_devices(
                    authorized=authorized,
                    sweep=sweep_answer.strip().lower() in ("y", "yes"),
                    known_file=known_file)
            elif choice == "04":
                action_password_check()
            elif choice == "05":
                resolvers, ok = check_dns()
                print("DNS resolvers: "
                      + (", ".join(
                          f"{r} ({classify_resolver(r)})" for r in resolvers)
                         or "none listed"))
                print(f"DNS resolution works: {'yes' if ok else 'no'}")
                if not ok:
                    print("This is not proof of hijacking. Check the "
                          "internet link and router DNS settings.")
            elif choice == "06":
                action_speed_test(authorized=authorized)
            elif choice == "07":
                print(wps_remote_guide())
            elif choice == "08":
                print(firmware_guide())
            elif choice == "09":
                sweep_answer = input(
                    "Also ping-sweep each watch scan? Slower. (y/n): ")
                action_watch(
                    authorized=authorized,
                    sweep=sweep_answer.strip().lower() in ("y", "yes"),
                    interval=interval, log_path=watch_log)
            elif choice == "10":
                action_ipv6()
            elif choice == "11":
                action_mdns(authorized=authorized)
            elif choice == "12":
                action_compare()
            else:
                print("Invalid option. Choose 00-12.")
        except KeyboardInterrupt:
            print("\nInterrupted. Back to menu.")
        except ValueError as exc:
            print(str(exc))


# ==========================================================
#  CLI
# ==========================================================
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wifi_homeguard.py",
        description="WiFi-HomeGuard - defensive home router checker "
                    "by DARK IBRAHIM. Only for your own home network.")
    parser.add_argument("--version", action="version",
                        version=f"WiFi-HomeGuard v{VERSION}")
    parser.add_argument("--router", metavar="IP",
                        help="router IP (private RFC1918 only)")
    parser.add_argument("--authorize", action="store_true",
                        help="confirm this is your own home network "
                             "(skips the y/n prompt)")
    parser.add_argument("--full", action="store_true",
                        help="run the full router check")
    parser.add_argument("--devices", action="store_true",
                        help="list connected devices")
    parser.add_argument("--sweep", action="store_true",
                        help="also ping-sweep the home subnet using "
                             "the real netmask, safety-capped (with "
                             "--full, --devices, --known or --watch)")
    parser.add_argument("--known", action="store_true",
                        help="known-device save/compare")
    parser.add_argument("--known-file", default=None,
                        help="known-device MAC list file")
    parser.add_argument("--dns", action="store_true", help="DNS check")
    parser.add_argument("--password-check", action="store_true",
                        help="check WiFi password strength (hidden "
                             "prompt, never stored)")
    parser.add_argument("--speed", action="store_true",
                        help="internet ping + approximate speed test "
                             "(downloads ~5 MB; asks first unless "
                             "--authorize is given)")
    parser.add_argument("--guide", choices=["wps", "firmware"],
                        help="print a hardening guide")
    parser.add_argument("--report",
                        choices=["txt", "json", "md", "both", "all"],
                        help="export the full-check report "
                             "(md = Markdown for GitHub issues, "
                             "both = txt+json, all = txt+json+md)")
    parser.add_argument("--output-dir", default=None,
                        help="report output directory")
    parser.add_argument("--watch", action="store_true",
                        help="watch mode: log devices that join or "
                             "leave (time, MAC, IP only)")
    parser.add_argument("--watch-interval", type=float, default=None,
                        metavar="SECONDS",
                        help="seconds between watch scans "
                             f"(default {DEFAULT_WATCH_INTERVAL})")
    parser.add_argument("--watch-log", default=None, metavar="FILE",
                        help="watch-mode alert log file")
    parser.add_argument("--watch-count", type=int, default=None,
                        metavar="N",
                        help="stop watch mode after N scans "
                             "(default: until Ctrl-C)")
    parser.add_argument("--ipv6", action="store_true",
                        help="check this device's IPv6 exposure "
                             "(no other device is probed)")
    parser.add_argument("--mdns", action="store_true",
                        help="passively listen for mDNS IoT devices "
                             "(printer, camera, TV); sends nothing")
    parser.add_argument("--compare", nargs=2, metavar=("OLD", "NEW"),
                        help="compare two saved JSON reports")
    parser.add_argument("--https-admin", action="store_true",
                        help="check whether the router admin page "
                             "offers HTTPS and HTTP redirects to it")
    parser.add_argument("--config", metavar="FILE",
                        help="JSON config file (known_file, interval, "
                             "output_dir, router, sweep, watch_log); "
                             "command-line options win")
    parser.add_argument("--json", action="store_true",
                        help="print the full-check report as JSON")
    parser.add_argument("--no-color", action="store_true",
                        help="disable colours")
    return parser


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    init_color(force_off=args.no_color)
    config = {}
    if args.config:
        try:
            config = load_config(args.config)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return EXIT_ERROR
    # Command line wins over config; config wins over defaults.
    known_file = Path(args.known_file or config.get("known_file")
                      or DEFAULT_KNOWN_FILE)
    output_dir = Path(args.output_dir or config.get("output_dir") or ".")
    watch_interval = (args.watch_interval
                      if args.watch_interval is not None
                      else config.get("interval",
                                      DEFAULT_WATCH_INTERVAL))
    watch_log = Path(args.watch_log or config.get("watch_log")
                     or DEFAULT_WATCH_LOG)
    if not args.router and config.get("router"):
        args.router = config["router"]
    if config.get("sweep"):
        args.sweep = True

    try:
        if args.router:
            validate_router_ip(args.router)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_ERROR

    try:
        if args.guide == "wps":
            print(wps_remote_guide())
            return EXIT_OK
        if args.guide == "firmware":
            print(firmware_guide())
            return EXIT_OK
        if args.password_check:
            print(banner())
            action_password_check()
            return EXIT_OK
        if args.dns and not args.full:
            print(banner())
            resolvers, ok = check_dns()
            print("DNS resolvers: "
                  + (", ".join(
                      f"{r} ({classify_resolver(r)})" for r in resolvers)
                     or "none listed"))
            print(f"DNS resolution works: {'yes' if ok else 'no'}")
            return EXIT_OK
        if args.speed:
            print(banner())
            action_speed_test(authorized=args.authorize)
            return EXIT_OK
        if args.compare:
            print(banner())
            try:
                compare_scans(args.compare[0], args.compare[1])
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return EXIT_ERROR
            return EXIT_OK
        if args.ipv6:
            print(banner())
            action_ipv6()
            return EXIT_OK
        if args.mdns:
            print(banner())
            action_mdns(authorized=args.authorize)
            return EXIT_OK
        if args.https_admin:
            print(banner())
            if not require_authorization(args.authorize):
                return EXIT_OK
            gateway = args.router or detect_gateway() or ask_router_ip()
            if not gateway:
                print("No router IP given. Stopping.")
                return EXIT_OK
            result = check_https_admin(validate_router_ip(gateway))
            finding = result["finding"]
            print(f"[{finding.severity}] {finding.title}")
            print(finding.detail)
            print(f"Fix: {finding.remediation}")
            return EXIT_OK
        if args.watch:
            print(banner())
            action_watch(router_ip=args.router,
                         authorized=args.authorize, sweep=args.sweep,
                         interval=watch_interval, log_path=watch_log,
                         iterations=args.watch_count)
            return EXIT_OK
        if args.known:
            print(banner())
            action_known_devices(router_ip=args.router,
                                 authorized=args.authorize,
                                 sweep=args.sweep,
                                 known_file=known_file)
            return EXIT_OK
        if args.devices:
            print(banner())
            if not require_authorization(args.authorize):
                return EXIT_OK
            gateway = args.router or detect_gateway()
            if args.sweep and not gateway:
                gateway = ask_router_ip()
            devices, note, _used = discover_devices(
                router_ip=gateway, sweep=args.sweep)
            if note:
                print(note)
            print_devices(devices)
            return EXIT_OK
        if args.full or args.report or args.json:
            print(banner())
            report = run_full_scan(router_ip=args.router,
                                   authorized=args.authorize,
                                   sweep=args.sweep,
                                   known_file=known_file)
            if report is None:
                return EXIT_OK
            if args.json:
                print(json.dumps(report_to_dict(report), indent=2))
            else:
                print()
                print(render_report_text(report))
            if args.report:
                for path in export_report(report, args.report,
                                          output_dir):
                    print(f"Saved: {path}")
            return EXIT_OK
        return interactive_menu(authorized=args.authorize,
                                known_file=known_file,
                                interval=watch_interval,
                                output_dir=output_dir,
                                watch_log=watch_log)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return EXIT_INTERRUPTED


if __name__ == "__main__":
    sys.exit(main())
