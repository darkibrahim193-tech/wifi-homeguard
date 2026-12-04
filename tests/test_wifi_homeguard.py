#!/usr/bin/env python3
"""Tests for WiFi-HomeGuard. All network access is mocked.
Run: python3 -m unittest discover -s tests -v"""
import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import wifi_homeguard as wh

ROOT = Path(__file__).resolve().parent.parent
BENGALI_RE = re.compile(r"[\u0980-\u09FF]")


class TestVersionAndBanner(unittest.TestCase):
    def test_version_is_3_0_0(self):
        self.assertEqual(wh.VERSION, "3.0.0")
        self.assertEqual(wh.__version__, "3.0.0")

    def test_banner_has_ascii_and_header(self):
        text = wh.banner()
        self.assertIn("DARK IBRAHIM", text)
        self.assertIn("v3.0.0", text)
        self.assertIn("github.com/darkibrahim193-tech", text)
        self.assertIn("https://t.me/Hunter_1B4H14", text)
        self.assertIn("Home Router Security Checker", text)

    def test_menu_numbers(self):
        text = wh.menu()
        for number in ("01", "02", "03", "04", "05", "06", "07", "08", "00"):
            self.assertIn(f"[{number}]", text)

    def test_no_ansi_when_not_tty(self):
        wh.USE_COLOR = False
        self.assertNotIn("\033[", wh.banner())
        self.assertNotIn("\033[", wh.menu())


class TestEnglishOnly(unittest.TestCase):
    def test_no_bengali_in_tool_source(self):
        for name in ("wifi_homeguard.py", "README.md", "CHANGELOG.md",
                     "SECURITY.md"):
            path = ROOT / name
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(BENGALI_RE.search(text),
                              f"Bengali character found in {name}")

    def test_no_facebook_link(self):
        text = (ROOT / "wifi_homeguard.py").read_text(encoding="utf-8")
        self.assertNotIn("facebook", text.lower())


class TestPrivateIp(unittest.TestCase):
    def test_rfc1918_accepted(self):
        for ip in ("192.168.0.1", "192.168.1.1", "10.0.0.1",
                   "172.16.0.1", "172.31.255.1"):
            self.assertTrue(wh.is_private_rfc1918(ip), ip)
            self.assertEqual(wh.validate_router_ip(ip), ip)

    def test_public_refused(self):
        for ip in ("8.8.8.8", "1.1.1.1", "172.32.0.1", "203.0.113.5"):
            self.assertFalse(wh.is_private_rfc1918(ip), ip)
            with self.assertRaises(ValueError):
                wh.validate_router_ip(ip)

    def test_loopback_and_garbage_refused(self):
        for ip in ("127.0.0.1", "not-an-ip", "", "999.1.1.1", "::1"):
            with self.assertRaises(ValueError):
                wh.validate_router_ip(ip)

    def test_scan_ports_refuses_public(self):
        with self.assertRaises(ValueError):
            wh.scan_ports("8.8.8.8", connector=lambda *a: True)


class TestAuthorizationGate(unittest.TestCase):
    def test_n_stops(self):
        self.assertFalse(wh.require_authorization(
            False, input_func=lambda prompt: "n",
            print_func=lambda *a: None))

    def test_y_allows(self):
        self.assertTrue(wh.require_authorization(
            False, input_func=lambda prompt: "y",
            print_func=lambda *a: None))

    def test_authorize_flag_skips_prompt(self):
        def boom(prompt):
            raise AssertionError("prompt must not run")
        self.assertTrue(wh.require_authorization(True, input_func=boom))

    def test_full_scan_n_sends_no_probes(self):
        probe = mock.Mock(side_effect=AssertionError("probe called"))
        probes = {name: probe for name in (
            "detect_gateway", "reachable", "scan_ports", "fetch_http",
            "arp_devices", "sweep", "dns", "wpa")}
        result = wh.run_full_scan(
            authorized=False, input_func=lambda prompt: "n",
            print_func=lambda *a: None, probe_funcs=probes)
        self.assertIsNone(result)
        probe.assert_not_called()


class TestGatewayParsing(unittest.TestCase):
    def test_proc_net_route(self):
        text = ("Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
                "wlan0 00000000 0100A8C0 0003 0 0 0 00000000\n"
                "wlan0 0000A8C0 00000000 0001 0 0 0 00FFFFFF\n")
        self.assertEqual(wh.parse_proc_net_route(text), "192.168.0.1")

    def test_ip_route(self):
        text = "default via 192.168.1.1 dev wlan0 proto dhcp\n"
        self.assertEqual(wh.parse_ip_route(text), "192.168.1.1")

    def test_no_gateway_is_none_not_guess(self):
        self.assertIsNone(wh.parse_proc_net_route(""))
        self.assertIsNone(wh.parse_ip_route("192.168.1.0/24 dev wlan0"))


class TestPorts(unittest.TestCase):
    def test_telnet_critical(self):
        service, severity, deduction, _fix = wh.port_risk(23)
        self.assertEqual(service, "Telnet")
        self.assertEqual(severity, "CRITICAL")
        self.assertGreaterEqual(deduction, 20)

    def test_https_info_no_deduction(self):
        _s, severity, deduction, _f = wh.port_risk(443)
        self.assertEqual(severity, "INFO")
        self.assertEqual(deduction, 0)

    def test_unknown_port_classified(self):
        _s, severity, deduction, _f = wh.port_risk(12345)
        self.assertEqual(severity, "MEDIUM")
        self.assertGreater(deduction, 0)

    def test_scan_ports_with_mock_connector(self):
        open_set = {23, 80}
        result = wh.scan_ports(
            "192.168.0.1",
            connector=lambda ip, port, timeout: port in open_set)
        self.assertEqual([p["port"] for p in result], [23, 80])
        self.assertEqual(result[0]["severity"], "CRITICAL")

    def test_reachable_with_mock(self):
        ok, latency = wh.check_router_reachable(
            "192.168.0.1", connector=lambda ip, port, timeout: port == 80)
        self.assertTrue(ok)
        self.assertIsNotNone(latency)

    def test_unreachable_with_mock(self):
        ok, latency = wh.check_router_reachable(
            "192.168.0.1", connector=lambda ip, port, timeout: False)
        self.assertFalse(ok)
        self.assertIsNone(latency)


class TestBrandFingerprint(unittest.TestCase):
    def test_tp_link_title(self):
        brand, evidence = wh.fingerprint_brand(title="TP-Link Archer C6")
        self.assertEqual(brand, "TP-Link")
        self.assertIn("title", evidence)

    def test_mikrotik_server(self):
        brand, _e = wh.fingerprint_brand(server="MikroTik HttpProxy")
        self.assertEqual(brand, "MikroTik")

    def test_huawei_body(self):
        brand, _e = wh.fingerprint_brand(body="<div>Huawei EchoLife</div>")
        self.assertEqual(brand, "Huawei")

    def test_tenda_header(self):
        brand, _e = wh.fingerprint_brand(headers={"Server": "Tenda"})
        self.assertEqual(brand, "Tenda")

    def test_unknown_never_guessed(self):
        brand, evidence = wh.fingerprint_brand(
            title="Router Login", server="lighttpd", body="Welcome")
        self.assertEqual(brand, "Unknown")
        self.assertIn("No brand evidence", evidence)


class TestDevices(unittest.TestCase):
    def test_mac_vendor_known(self):
        self.assertEqual(wh.mac_vendor("B8:27:EB:11:22:33"), "Raspberry Pi")
        self.assertIn("Espressif", wh.mac_vendor("24:0A:C4:AA:BB:CC"))

    def test_mac_vendor_unknown(self):
        self.assertEqual(wh.mac_vendor("00:11:22:33:44:55"), "Unknown")

    def test_randomized_mac(self):
        self.assertTrue(wh.is_randomized_mac("02:11:22:33:44:55"))
        self.assertIn("randomized", wh.mac_vendor("DA:A1:19:00:11:22"))

    def test_normalize_mac(self):
        self.assertEqual(wh.normalize_mac("b8-27-eb-11-22-33"),
                         "B8:27:EB:11:22:33")

    def test_parse_arp(self):
        text = ("IP address HW type Flags HW address Mask Device\n"
                "192.168.0.1 0x1 0x2 50:c7:bf:11:22:33 * wlan0\n"
                "192.168.0.9 0x1 0x0 00:00:00:00:00:00 * wlan0\n")
        devices = wh.parse_proc_net_arp(text)
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].vendor, "TP-Link")

    def test_parse_ip_neigh(self):
        text = "192.168.0.5 dev wlan0 lladdr b8:27:eb:11:22:33 REACHABLE\n"
        devices = wh.parse_ip_neigh(text)
        self.assertEqual(devices[0].vendor, "Raspberry Pi")

    def test_merge_devices(self):
        arp = [wh.Device("192.168.0.5", "B8:27:EB:11:22:33", "Raspberry Pi")]
        merged = wh.merge_devices(arp, ["192.168.0.5", "192.168.0.7"])
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0].source, "arp+sweep")
        self.assertEqual(merged[1].mac, "Unknown")

    def test_subnet_hosts(self):
        hosts = wh.subnet_hosts("192.168.0.1")
        self.assertEqual(len(hosts), 254)
        self.assertIn("192.168.0.1", hosts)

    def test_ping_sweep_mocked(self):
        alive = wh.ping_sweep("192.168.0.1",
                              ping_func=lambda ip: ip.endswith(".1"))
        self.assertEqual(alive, ["192.168.0.1"])


class TestKnownDevices(unittest.TestCase):
    def test_save_load_diff(self):
        devices = [
            wh.Device("192.168.0.5", "B8:27:EB:11:22:33", "Raspberry Pi"),
            wh.Device("192.168.0.6", "24:0A:C4:AA:BB:CC", "Espressif"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "known.json"
            saved = wh.save_known_devices(devices, path)
            self.assertEqual(len(saved), 2)
            loaded = wh.load_known_devices(path)
            self.assertEqual(loaded, saved)
            # Only MACs are stored, no IPs.
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("192.168", raw)
            current = devices + [wh.Device(
                "192.168.0.9", "00:11:22:33:44:55", "Unknown")]
            new, missing = wh.diff_known_devices(current, loaded)
            self.assertEqual(len(new), 1)
            self.assertEqual(new[0].ip, "192.168.0.9")
            self.assertEqual(missing, [])

    def test_load_missing_file(self):
        self.assertEqual(
            wh.load_known_devices(Path("/nonexistent/known.json")), [])


class TestDns(unittest.TestCase):
    def test_parse_resolv_conf(self):
        text = "# comment\nnameserver 192.168.0.1\nnameserver 8.8.8.8\n"
        self.assertEqual(wh.parse_resolv_conf(text),
                         ["192.168.0.1", "8.8.8.8"])

    def test_classify_resolver(self):
        self.assertIn("private", wh.classify_resolver("192.168.0.1"))
        self.assertIn("public", wh.classify_resolver("8.8.8.8"))
        self.assertIn("loopback", wh.classify_resolver("127.0.0.1"))

    def test_check_dns_mocked_ok(self):
        resolvers, ok = wh.check_dns(
            resolvers=["192.168.0.1"],
            resolver_func=lambda host, port: [("x",)])
        self.assertTrue(ok)
        self.assertEqual(resolvers, ["192.168.0.1"])

    def test_check_dns_mocked_fail_no_hijack_claim(self):
        def fail(host, port):
            raise OSError("nope")
        _r, ok = wh.check_dns(resolvers=[], resolver_func=fail)
        self.assertFalse(ok)
        report = wh.Report(router_ip="192.168.0.1", dns_resolution_ok=False)
        findings = wh.build_findings(report)
        text = " ".join(f.detail for f in findings)
        self.assertIn("not, by itself, proof of DNS hijacking", text)


class TestPassword(unittest.TestCase):
    def test_common_password_weak(self):
        score, label, _tips = wh.password_strength("12345678")
        self.assertEqual(label, "Weak")
        self.assertLess(score, 20)

    def test_short_weak(self):
        _s, label, _t = wh.password_strength("abc123")
        self.assertEqual(label, "Weak")

    def test_strong_password(self):
        score, label, _t = wh.password_strength("Xk9!mQ2#vR7$pL4&")
        self.assertIn(label, ("Strong", "Very strong"))
        self.assertGreaterEqual(score, 65)

    def test_sequence_penalised(self):
        plain, _l1, _t1 = wh.password_strength("Xk9!mQ2#vR7$pL4&")
        seq, _l2, _t2 = wh.password_strength("Abcd1234!xyzQ9")
        self.assertLess(seq, plain)

    def test_password_deduction(self):
        self.assertEqual(wh.password_deduction("Weak"), 20)
        self.assertEqual(wh.password_deduction("Fair"), 10)
        self.assertEqual(wh.password_deduction("Strong"), 0)
        self.assertEqual(wh.password_deduction(None), 0)

    def test_password_never_in_report(self):
        secret = "Xk9!mQ2#vR7$pL4&"
        score, label, _t = wh.password_strength(secret)
        report = wh.Report(router_ip="192.168.0.1",
                           password_label=label, password_score=score)
        report.findings = wh.build_findings(report)
        report.score = wh.compute_score(report.findings)
        self.assertNotIn(secret, wh.render_report_text(report))
        self.assertNotIn(secret, json.dumps(wh.report_to_dict(report)))


class TestScoring(unittest.TestCase):
    def test_clean_report_high_score(self):
        report = wh.Report(router_ip="192.168.0.1", router_reachable=True,
                           dns_resolution_ok=True,
                           dns_resolvers=["192.168.0.1"], wpa_type="WPA3")
        report.findings = wh.build_findings(report)
        self.assertEqual(wh.compute_score(report.findings), 100)

    def test_telnet_and_wep_deductions(self):
        report = wh.Report(
            router_ip="192.168.0.1", router_reachable=True,
            open_ports=[{"port": 23, "service": "Telnet",
                         "severity": "CRITICAL", "deduction": 20,
                         "remediation": "Disable Telnet."}],
            dns_resolution_ok=True, wpa_type="WEP",
            password_label="Weak", password_score=5)
        report.findings = wh.build_findings(report)
        score = wh.compute_score(report.findings)
        self.assertEqual(score, 100 - 20 - 25 - 20)
        self.assertTrue(all(f.remediation for f in report.findings))

    def test_unknown_wpa_no_deduction_but_guide(self):
        report = wh.Report(router_ip="192.168.0.1", router_reachable=True,
                           dns_resolution_ok=True, wpa_type=None)
        report.findings = wh.build_findings(report)
        wpa = [f for f in report.findings if "not detected" in f.title]
        self.assertEqual(len(wpa), 1)
        self.assertEqual(wpa[0].deduction, 0)
        self.assertIn("NOT guessed", wpa[0].detail)

    def test_new_device_finding(self):
        report = wh.Report(
            router_ip="192.168.0.1", router_reachable=True,
            dns_resolution_ok=True, wpa_type="WPA3",
            new_devices=[wh.Device("192.168.0.9", "00:11:22:33:44:55")])
        report.findings = wh.build_findings(report)
        self.assertEqual(wh.compute_score(report.findings), 90)

    def test_score_floor_zero(self):
        findings = [wh.Finding("CRITICAL", "x", "y", "z", 80),
                    wh.Finding("CRITICAL", "x", "y", "z", 80)]
        self.assertEqual(wh.compute_score(findings), 0)


class TestWpaParsing(unittest.TestCase):
    def test_parse_wpa3(self):
        self.assertEqual(wh.parse_wpa_output("yes:WPA3"), "WPA3")

    def test_parse_wpa2(self):
        self.assertEqual(wh.parse_wpa_output("yes:WPA2"), "WPA2")

    def test_parse_unknown(self):
        self.assertIsNone(wh.parse_wpa_output("nothing useful"))

    def test_detect_wpa_mocked_unavailable(self):
        def runner(cmd):
            raise OSError("no nmcli")
        self.assertIsNone(wh.detect_wpa_type(runner=runner))


class TestSpeedAndGuides(unittest.TestCase):
    def test_internet_ping_mocked(self):
        ms = wh.internet_ping_ms(connector=lambda h, p, t: True)
        self.assertIsNotNone(ms)
        self.assertIsNone(wh.internet_ping_ms(connector=lambda h, p, t: False))

    def test_download_speed_mocked(self):
        class FakeResponse:
            def __init__(self):
                self.remaining = 1_000_000
            def read(self, size):
                if self.remaining <= 0:
                    return b""
                chunk = min(size, self.remaining)
                self.remaining -= chunk
                return b"x" * chunk
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
        result = wh.download_speed_mbps(
            opener=lambda req, timeout: FakeResponse())
        self.assertEqual(result["downloaded_bytes"], 1_000_000)
        self.assertGreater(result["mbps"], 0)
        self.assertIn("Approximate", result["note"])

    def test_speed_cancel_downloads_nothing(self):
        with mock.patch.object(wh, "download_speed_mbps") as dl:
            result = wh.action_speed_test(
                input_func=lambda prompt: "n",
                print_func=lambda *a: None)
        self.assertIsNone(result)
        dl.assert_not_called()

    def test_guides_content(self):
        wps = wh.wps_remote_guide()
        self.assertIn("WPS", wps)
        self.assertIn("TP-Link", wps)
        fw = wh.firmware_guide()
        self.assertIn("official", fw.lower())
        self.assertIn("Back up", fw)
        self.assertIn("never updates firmware", fw)


class TestReportExport(unittest.TestCase):
    def sample_report(self):
        report = wh.Report(
            router_ip="192.168.0.1", router_reachable=True,
            router_latency_ms=3.2, router_brand="TP-Link",
            brand_evidence="'tp-link' found in page title",
            open_ports=[{"port": 80, "service": "HTTP admin panel",
                         "severity": "MEDIUM", "deduction": 5,
                         "remediation": "Change the admin password."}],
            devices=[wh.Device("192.168.0.5", "B8:27:EB:11:22:33",
                               "Raspberry Pi")],
            dns_resolvers=["192.168.0.1"], dns_resolution_ok=True,
            wpa_type="WPA2", generated_at="2026-12-04T00:00:00+00:00")
        report.findings = wh.build_findings(report)
        report.score = wh.compute_score(report.findings)
        return report

    def test_render_text(self):
        text = wh.render_report_text(self.sample_report())
        self.assertIn("SECURITY SCORE", text)
        self.assertIn("TP-Link", text)
        self.assertIn("v3.0.0", text)
        self.assertIsNone(BENGALI_RE.search(text))

    def test_export_both(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = wh.export_report(self.sample_report(), "both",
                                       Path(tmp))
            self.assertEqual(len(written), 2)
            for path in written:
                self.assertTrue(path.exists())
            data = json.loads(written[1].read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "3.0.0")
            self.assertEqual(data["router_brand"], "TP-Link")


class TestFullScanMocked(unittest.TestCase):
    def test_full_scan_with_mock_probes(self):
        probes = {
            "detect_gateway": lambda: "192.168.0.1",
            "reachable": lambda ip: (True, 2.5),
            "scan_ports": lambda ip: [
                {"port": 23, "service": "Telnet", "severity": "CRITICAL",
                 "deduction": 20, "remediation": "Disable Telnet."}],
            "fetch_http": lambda ip: {"title": "TP-Link", "server": "",
                                      "headers": {}, "body": ""},
            "arp_devices": lambda: [
                wh.Device("192.168.0.5", "B8:27:EB:11:22:33",
                          "Raspberry Pi")],
            "sweep": lambda ip: [],
            "dns": lambda: (["192.168.0.1"], True),
            "wpa": lambda: None,
        }
        with tempfile.TemporaryDirectory() as tmp:
            report = wh.run_full_scan(
                authorized=True, print_func=lambda *a: None,
                known_file=Path(tmp) / "known.json", probe_funcs=probes)
        self.assertIsNotNone(report)
        self.assertEqual(report.router_brand, "TP-Link")
        self.assertEqual(report.score, 80)
        self.assertEqual(len(report.devices), 1)


class TestCli(unittest.TestCase):
    def test_version_flag(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                wh.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("3.0.0", out.getvalue())

    def test_public_router_refused_cli(self):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            code = wh.main(["--full", "--router", "8.8.8.8", "--authorize"])
        self.assertEqual(code, wh.EXIT_ERROR)
        self.assertIn("refused", err.getvalue())

    def test_guide_cli(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = wh.main(["--guide", "wps", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("WPS", out.getvalue())


if __name__ == "__main__":
    unittest.main()
