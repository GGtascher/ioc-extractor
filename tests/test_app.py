import io
import json
import unittest

from app import create_app, extract_iocs


SAMPLE = """
Connect 192.168.1.10 and 999.4.3.2, then 2001:0db8::1.
Visit https://Example.com/path?q=1 or contact Analyst@Example.org.
Standalone evil.example.net was also observed.
MD5 d41d8cd98f00b204e9800998ecf8427e
SHA1 da39a3ee5e6b4b0d3255bfef95601890afd80709
SHA256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
"""


class ExtractorTests(unittest.TestCase):
    def test_extracts_and_normalizes_all_ioc_types(self):
        findings = extract_iocs(SAMPLE)

        self.assertEqual(findings["IPv4"], ["192.168.1.10"])
        self.assertEqual(findings["IPv6"], ["2001:db8::1"])
        self.assertIn("https://Example.com/path?q=1", findings["URLs"])
        self.assertIn("example.com", findings["Domains"])
        self.assertIn("evil.example.net", findings["Domains"])
        self.assertEqual(findings["Email addresses"], ["analyst@example.org"])
        self.assertEqual(len(findings["MD5"]), 1)
        self.assertEqual(len(findings["SHA1"]), 1)
        self.assertEqual(len(findings["SHA256"]), 1)

    def test_deduplicates_findings(self):
        findings = extract_iocs("8.8.8.8 8.8.8.8 DUP@example.com dup@example.com")
        self.assertEqual(findings["IPv4"], ["8.8.8.8"])
        self.assertEqual(findings["Email addresses"], ["dup@example.com"])


class RouteTests(unittest.TestCase):
    def setUp(self):
        app = create_app({"TESTING": True})
        self.client = app.test_client()

    def test_home_page(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"IOC Extractor", response.data)

    def test_upload_and_export(self):
        response = self.client.post(
            "/extract",
            data={"file": (io.BytesIO(SAMPLE.encode()), "sample.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Analysis complete", response.data)
        self.assertIn(b"192.168.1.10", response.data)

        payload = {"IPv4": ["8.8.8.8"]}
        exported = self.client.post("/export", data={"findings": json.dumps(payload)})
        data = exported.get_json()
        self.assertEqual(exported.status_code, 200)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["findings"]["IPv4"], ["8.8.8.8"])

    def test_rejects_unsupported_extension(self):
        response = self.client.post(
            "/extract",
            data={"file": (io.BytesIO(b"test"), "sample.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
