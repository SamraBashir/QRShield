"""Run:  python -m unittest discover tests"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import qrcode
import numpy as np

from qrshield import config, qr_decoder, scan_log, threat_intel, url_analyzer
from qrshield.risk_scoring import assess


def level(text):
    return assess(text, online=False)["risk_level"]


class TestRisk(unittest.TestCase):
    def test_safe_sites(self):
        for url in ["https://www.google.com", "https://au.edu.pk", "https://en.wikipedia.org/wiki/QR_code",
                    "https://www.daraz.pk", "https://finance.yahoo.com", "https://pineapple.com"]:
            self.assertEqual(level(url), "Low", url)

    def test_scams_are_high(self):
        for url in ["http://paypa1-secure-login.xyz/verify", "https://easypaisa-account-verify.top/update",
                    "http://192.168.4.20/login", "https://rnicrosoft.com/login", "javascript:alert(1)",
                    "https://www.hbl.com@203.0.113.9/login", "https://paypal.com.secure-check.info/signin"]:
            self.assertEqual(level(url), "High", url)

    def test_medium(self):
        self.assertEqual(level("https://bit.ly/abc"), "Medium")
        self.assertEqual(level("WIFI:T:nopass;S:Free WiFi;;"), "Medium")

    def test_payload_types(self):
        self.assertEqual(qr_decoder.classify_payload("tel:+923001234567")["type"], "phone")
        self.assertEqual(qr_decoder.classify_payload("www.github.com")["type"], "url")
        self.assertEqual(qr_decoder.classify_payload("hello there")["type"], "text")


    def test_new_checks(self):
        self.assertEqual(level("https://hbl-secure.web.app/login"), "High")
        self.assertEqual(level("https://https-meezanbank-secure.com/login"), "High")
        for url in ["https://httpbin.org/get", "https://telegram.org", "https://www.mcb.com.pk", "https://strengths.com"]:
            self.assertEqual(level(url), "Low", url)

    def test_friendly_card_fields(self):
        wifi = qr_decoder.classify_payload("WIFI:T:WPA;S:Home\\;Net;P:secret;;")
        self.assertEqual((wifi["ssid"], wifi["security"], wifi["has_password"]), ("Home;Net", "WPA", True))
        card = qr_decoder.classify_payload("BEGIN:VCARD\nFN:Ali Khan\nTEL:+923001112222\nEND:VCARD")
        self.assertEqual((card["name"], card["phone"]), ("Ali Khan", "+923001112222"))
        mail = qr_decoder.classify_payload("mailto:help@au.edu.pk?subject=Hi")
        self.assertEqual((mail["to"], mail["subject"]), ("help@au.edu.pk", "Hi"))


class TestVisualHelpers(unittest.TestCase):
    def test_xray_shows_real_site(self):
        x = url_analyzer.url_xray("https://paypal.com.secure-check.info/signin")
        self.assertEqual(x["real"], "secure-check.info")
        self.assertEqual([p["role"] for p in x["parts"]], ["scheme-ok", "sub", "real", "path"])
        self.assertEqual(url_analyzer.url_xray("https://www.hbl.com@203.0.113.9/")["parts"][1]["role"], "decoy")

    def test_lookalike_diff(self):
        self.assertEqual(url_analyzer.lookalike_diff("paypa1", "paypal")["changes"], ["'1' instead of 'l'"])
        self.assertEqual(url_analyzer.lookalike_diff("rnicrosoft", "microsoft")["changes"], ["'rn' instead of 'm'"])


class TestThreatIntelOffline(unittest.TestCase):
    def test_feed_match(self):
        threat_intel._cache["openphish"] = {"urls": {"https://evil.example/login"}, "domains": {"evil.example"}}
        threat_intel._cache["phishdb"] = {"urls": set(), "domains": {"sites.google.com", "bad-site.top"}}
        try:
            with patch.object(Path, "exists", return_value=True):
                rows, f = threat_intel.check("https://evil.example/login", "evil.example", "evil.example", False, online=False)
                self.assertEqual(rows[0]["status"], "flagged")
                rows, f = threat_intel.check("https://bad-site.top/", "bad-site.top", "bad-site.top", False, online=False)
                self.assertEqual(rows[1]["status"], "flagged")
                # shared official service listed in a feed must not be flagged by domain alone
                rows, f = threat_intel.check("https://sites.google.com/x", "sites.google.com", "google.com", False, online=False)
                self.assertEqual(rows[1]["status"], "clean")
        finally:
            threat_intel._cache.clear()


class TestDecoder(unittest.TestCase):
    def test_decode_generated_qr(self):
        img = qrcode.make("https://au.edu.pk").convert("RGB")
        arr = np.array(img)[:, :, ::-1].copy()
        self.assertEqual(qr_decoder.decode_image(arr), ["https://au.edu.pk"])

    def test_box_and_annotation(self):
        img = np.array(qrcode.make("hello").convert("RGB"))[:, :, ::-1].copy()
        res = qr_decoder.decode_detailed(img)
        self.assertEqual(len(res["boxes"]), 1)
        self.assertTrue(qr_decoder.annotate(res).startswith(b"\xff\xd8"))  # JPEG


class TestHashChain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old = config.DB_PATH
        config.DB_PATH = Path(self.tmp.name) / "t.db"
        scan_log.init_db()

    def tearDown(self):
        config.DB_PATH = self.old
        self.tmp.cleanup()

    def test_chain_detects_tampering(self):
        for t in ["https://au.edu.pk", "http://paypa1.xyz/login", "https://bit.ly/x"]:
            scan_log.add_scan("test", assess(t, online=False))
        self.assertTrue(scan_log.verify_chain()["ok"])
        with scan_log._conn() as c:
            c.execute("UPDATE scans SET risk_level='Low' WHERE id=2")
        result = scan_log.verify_chain()
        self.assertFalse(result["ok"])
        self.assertEqual(result["broken_at"], 2)

    def test_chain_detects_deletion(self):
        for t in ["a", "b", "c"]:
            scan_log.add_scan("test", assess(t, online=False))
        with scan_log._conn() as c:
            c.execute("DELETE FROM scans WHERE id=2")
        self.assertEqual(scan_log.verify_chain()["broken_at"], 3)

    def test_chain_blocks_status(self):
        for t in ["a", "b", "c", "d"]:
            scan_log.add_scan("test", assess(t, online=False))
        with scan_log._conn() as c:
            c.execute("UPDATE scans SET content='changed' WHERE id=2")
        self.assertEqual([b["status"] for b in scan_log.chain_blocks()], ["ok", "modified", "untrusted", "untrusted"])

    def test_extra_data_is_protected(self):
        scan_log.add_scan("test", assess("WIFI:T:nopass;S:Cafe;;", online=False))
        self.assertEqual(scan_log.get_scan(1)["details"]["ssid"], "Cafe")
        with scan_log._conn() as c:
            c.execute("UPDATE scans SET extra=replace(extra, 'Cafe', 'Evil') WHERE id=1")
        self.assertFalse(scan_log.verify_chain()["ok"])


if __name__ == "__main__":
    unittest.main()
