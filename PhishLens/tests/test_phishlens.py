import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

import phishlens as p

ROOT = Path(__file__).resolve().parents[1]

class TestPhishLens(unittest.TestCase):
    def codes(self, raw):
        return {x['indicator'] for x in p.analyze(raw)['indicators']}

    def test_synthetic_suspicious(self):
        result = p.analyze((ROOT/'samples/suspicious.eml').read_bytes())
        codes = {x['indicator'] for x in result['indicators']}
        self.assertTrue({'display_name_email_mismatch','reply_to_domain_mismatch',
                         'return_path_domain_mismatch','unverified_auth_failure',
                         'displayed_link_domain_mismatch','ip_literal_url','punycode_domain',
                         'risky_attachment_extension','double_extension_attachment'} <= codes)
        self.assertEqual(len(result['attachments_metadata_only']), 1)
        self.assertNotIn('SYNTHETIC TEST DATA', json.dumps(result))
        self.assertTrue(all('http://' not in x['url_defanged'] and 'https://' not in x['url_defanged'] for x in result['urls']))

    def test_benign(self):
        result = p.analyze((ROOT/'samples/benign.eml').read_bytes())
        self.assertEqual(result['indicators'], [])
        self.assertIn('not a phishing', result['analysis_type'])
        self.assertEqual(len(result['authentication_header_claims_unverified']), 3)

    def test_missing_sender_is_not_safe(self):
        self.assertIn('missing_or_ambiguous_from', self.codes(b'Subject: test\n\nHello'))

    def test_no_auth_claim(self):
        self.assertIn('no_authentication_claims', self.codes(b'From: a@example.test\n\nHello'))

    def test_numeric_and_userinfo(self):
        self.assertIn('numeric_host_url', p.url_features('https://12345/path'))
        self.assertIn('userinfo_url', p.url_features('https://good.example@bad.example/path'))

    def test_mixed_case_defanging(self):
        self.assertEqual(p.defang('HtTpS://example.test/a'), 'hxxps://example[.]test/a')

    def test_ipv6(self):
        self.assertIn('ip_literal_url', p.url_features('https://[2001:db8::1]/'))

    def test_header_case_normalization(self):
        self.assertNotIn('reply_to_domain_mismatch', self.codes(b'From: a@EXAMPLE.test\nReply-To: b@example.TEST\n\nHi'))

    def test_oversized_data(self):
        with self.assertRaises(ValueError):
            p.analyze(b'x'*(p.MAX_BYTES+1))

    def test_text_limit(self):
        self.assertIn('body_limit', self.codes(b'From: a@example.test\n\n'+b'x'*(p.MAX_TEXT+1)))

    def test_attachment_not_decoded(self):
        raw = b'From: a@example.test\nMIME-Version: 1.0\nContent-Type: text/plain\nContent-Disposition: attachment; filename="x.txt"\n\nhttps://192.0.2.5/'
        self.assertNotIn('ip_literal_url', self.codes(raw))

    def test_same_domain_multiple_senders(self):
        self.assertIn('missing_or_ambiguous_from', self.codes(
            b'From: a@example.test, b@example.test\n\nHi'))

    def test_malformed_sender_header(self):
        codes = self.codes(b'From: "\n\nHello')
        self.assertIn('header_parse_issue', codes)
        self.assertIn('missing_or_ambiguous_from', codes)

    def test_invalid_multipart_boundary(self):
        self.assertIn('mime_parse_issue', self.codes(
            b'From: a@example.test\nContent-Type: multipart/mixed; boundary=missing\n\nHi'))

    def test_invalid_base64(self):
        self.assertIn('mime_parse_issue', self.codes(
            b'From: a@example.test\nContent-Transfer-Encoding: base64\n\nabc!'))

    def test_html_repeated_anchors_do_not_hide_late_link(self):
        body = '<a href="https://example.test/">here</a>' * (p.MAX_URLS + 1)
        body += '<a href="https://192.0.2.5/">https://example.test/</a>'
        raw = ('From: a@example.test\nContent-Type: text/html\n\n' + body).encode()
        self.assertTrue({'ip_literal_url', 'displayed_link_domain_mismatch'} <= self.codes(raw))

    def test_html_unique_url_limit_is_reported(self):
        body = ''.join(f'<a href="https://example.test/{i}">here</a>'
                       for i in range(p.MAX_URLS + 1))
        result = p.analyze(('From: a@example.test\nContent-Type: text/html\n\n' + body).encode())
        self.assertEqual(len(result['urls']), p.MAX_URLS)
        self.assertIn('url_limit', {x['indicator'] for x in result['indicators']})

    def test_html_entity_decoded_once_and_punctuation_preserved(self):
        raw = b'From: a@example.test\nContent-Type: text/html\n\n<a href="https://example.test/a;?x=1&amp;amp;b=2;">link</a>'
        self.assertEqual(p.analyze(raw)['urls'][0]['url_defanged'],
                         'hxxps://example[.]test/a;?x=1&amp;b=2;')

    def test_unicode_domain(self):
        self.assertEqual(p.host('https://bücher.example/'), 'xn--bcher-kva.example')
        self.assertIn('punycode_domain', p.url_features('https://bücher.example/'))

    def test_malformed_port(self):
        self.assertIn('malformed_url', p.url_features('https://example.test:99999/'))

    def test_long_and_trailing_attachment_extension(self):
        for filename in ('a' * 260 + '.exe', 'invoice.pdf.exe .'):
            raw = ('From: a@example.test\nContent-Disposition: attachment; filename="' +
                   filename + '"\n\nSYNTHETIC').encode()
            self.assertIn('risky_attachment_extension', self.codes(raw))

    def test_mime_part_limit(self):
        raw = b'From: a@example.test\nContent-Type: multipart/mixed; boundary=b\n\n'
        raw += b'--b\nContent-Type: text/plain\n\nHello\n' * p.MAX_PARTS + b'--b--\n'
        with self.assertRaisesRegex(ValueError, 'MIME part limit'):
            p.analyze(raw)

    def test_wrong_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp)/'bad.txt'
            file.write_text('data')
            with self.assertRaises(ValueError):
                p.read_local_eml(file)

    def test_cli(self):
        result = subprocess.run([sys.executable, str(ROOT/'phishlens.py'), str(ROOT/'samples/suspicious.eml')], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(json.loads(result.stdout)['sha256']), 64)

    def test_cli_invalid(self):
        result = subprocess.run([sys.executable, str(ROOT/'phishlens.py'), 'missing.eml'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)

if __name__ == '__main__':
    unittest.main()
