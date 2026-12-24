"""Independent checks on the two offline configuration/email triage tools."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from PhishLens import phishlens as phish
from WiFiShield import wifishield as wifi


def email(body, content_type="text/plain"):
    return (f"From: analyst@example.test\nContent-Type: {content_type}\n\n" + body).encode()


def indicators(report):
    return {finding["indicator"] for finding in report["indicators"]}


class PhishLensIndependentRegression(unittest.TestCase):
    def test_message_body_and_attachment_content_remain_private(self):
        raw = (
            b"From: synthetic-local-part-secret@example.test\n"
            b"Subject: synthetic-subject-secret\n"
            b"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n"
            b"--b\nContent-Type: text/plain\n\nsynthetic-body-secret\n"
            b"--b\nContent-Type: application/octet-stream\n"
            b"Content-Disposition: attachment; filename=sample.zip\n\n"
            b"synthetic-attachment-secret\n--b--\n"
        )
        result = phish.analyze(raw)
        report = json.dumps(result)
        for marker in ("synthetic-local-part-secret", "synthetic-subject-secret",
                       "synthetic-body-secret", "synthetic-attachment-secret"):
            self.assertNotIn(marker, report)
        self.assertEqual(result["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertIn("archive_attachment_not_inspected", indicators(result))

    def test_unknown_charset_fallback_still_scans_links(self):
        report = phish.analyze(email(
            "https://192.0.2.5/", "text/plain; charset=synthetic-unrecognized-codec"
        ))
        self.assertTrue({"unknown_charset", "ip_literal_url"} <= indicators(report))

    def test_html_visible_url_not_in_anchor_is_detected(self):
        report = phish.analyze(email(
            "<p>https://192.0.2.5/example</p>", "text/html"
        ))
        self.assertIn("ip_literal_url", indicators(report))

    def test_html_duplicate_href_is_not_silently_discarded(self):
        report = phish.analyze(email(
            '<a href="https://192.0.2.5/" href="https://example.test/">link</a>',
            "text/html"
        ))
        self.assertTrue({"ip_literal_url", "html_parse_issue", "ambiguous_html_link"}
                        & indicators(report))

    def test_embedded_nul_charset_fallback(self):
        report = phish.analyze(email("https://192.0.2.5/", 'text/plain; charset="\x00"'))
        self.assertTrue({"unknown_charset", "ip_literal_url"} <= indicators(report))

    def test_script_and_style_text_are_not_visible_links(self):
        body = (
            '<script>let demo = "https://192.0.2.5/";</script>'
            '<style>div {background-image:url(https://192.0.2.6/);}</style>'
            '<p>https://example.test/</p>'
        )
        report = phish.analyze(email(body, "text/html"))
        self.assertNotIn("ip_literal_url", indicators(report))
        self.assertEqual({item["domain"] for item in report["urls"]}, {"example.test"})

    def test_alternate_stream_filename_detected_by_base_extension(self):
        raw = (
            b'From: a@example.test\nContent-Disposition: attachment; filename="report.pdf.exe:stream"\n'
            b'\nSYNTHETIC FIXTURE'
        )
        report = phish.analyze(raw)
        self.assertTrue({"risky_attachment_extension", "double_extension_attachment"} <= indicators(report))
        self.assertNotIn("SYNTHETIC FIXTURE", json.dumps(report))

    def test_defanging_controls(self):
        result = phish.defang("HTTPS://example.test/a\n\x00\x1b")
        self.assertTrue(result.startswith("hxxps://example[.]test/"))
        self.assertTrue(all(c.isprintable() for c in result))

    def test_nested_forwarded_attachment_not_scanned(self):
        report = phish.analyze(
            b"From: a@example.test\nContent-Type: multipart/mixed; boundary=b\n\n"
            b"--b\nContent-Type: message/rfc822\n"
            b"Content-Disposition: attachment; filename=sample.eml\n\n"
            b"From: synthetic@example.test\n\nhttps://192.0.2.5/\n--b--\n"
        )
        self.assertNotIn("ip_literal_url", indicators(report))
        self.assertEqual(len(report["attachments_metadata_only"]), 1)
        self.assertEqual(report["attachments_metadata_only"][0]["filename"], "sample.eml")


class WiFiShieldIndependentRegression(unittest.TestCase):
    def test_duplicate_and_invalid_field_names_never_echo_secret(self):
        payloads = [
            b'{"synthetic-secret-marker":true}',
            b'{"wps_enabled":"synthetic-secret-marker"}',
            b'{"synthetic-secret-marker":null,"synthetic-secret-marker":true}',
            b'{"wps_enabled":false,"passphrase_length":NaN,"junk":"synthetic-secret-marker"}',
            b'{"wps_enabled": "synthetic-secret-marker" invalid}',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.json"
            for raw in payloads:
                with self.subTest(raw=raw):
                    p.write_bytes(raw)
                    with self.assertRaises(wifi.ConfigError) as exc:
                        wifi.read_config(p)
                    self.assertNotIn("synthetic-secret-marker", str(exc.exception))

    def test_utf8_bom_and_input_order_do_not_change_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.json"
            cfg = {"passphrase_length": 20, "security_mode": "WPA3-Personal"}
            p.write_bytes(("\ufeff" + json.dumps(cfg)).encode())
            report = wifi.assess(wifi.read_config(p))
            self.assertEqual(report, wifi.assess(cfg))

    def test_severity_and_recommendation_are_conservative(self):
        report = wifi.assess({"security_mode": "WPA2-TKIP",
                              "remote_admin_enabled": True,
                              "firmware_up_to_date": False,
                              "auto_updates_enabled": False,
                              "guest_network_enabled": True,
                              "guest_isolation_enabled": False,
                              "passphrase_length": 20,
                              "passphrase_unique": False})
        by_id = {x["id"]: x for x in report["findings"]}
        for key, expected_fragment in [
            ("ENC", "WPA3-Personal"), ("REMOTE", "Disable"),
            ("FIRMWARE", "security updates"), ("UNIQUE", "unique"),
        ]:
            with self.subTest(key=key):
                self.assertEqual(by_id[key]["severity"], "HIGH")
                self.assertIn(expected_fragment, by_id[key]["recommendation"])
        self.assertEqual(by_id["GUEST"]["severity"], "MEDIUM")
        self.assertIn("isolation", by_id["GUEST"]["recommendation"])
        self.assertEqual(by_id["AUTOUPDATE"]["severity"], "LOW")
        self.assertIn("update", by_id["AUTOUPDATE"]["recommendation"])
        self.assertTrue(any("No clean assessment proves" in text for text in report["limitations"]))


if __name__ == "__main__":
    unittest.main()
