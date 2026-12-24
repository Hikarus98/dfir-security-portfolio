#!/usr/bin/env python3
"""Offline, explainable email triage; never follows links or extracts attachments."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import stat
import sys
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 10 * 1024 * 1024
MAX_PARTS = 200
MAX_TEXT = 256 * 1024
MAX_URLS = 200
WEB_URL = re.compile(r'https?://[^\s<>"\']+', re.I)
ADDR = re.compile(r'[\w.+%-]+@([\w.-]+\.[A-Za-z0-9-]+)')
RISKY = {'.exe','.scr','.com','.bat','.cmd','.msi','.msp','.dll','.ps1','.vbs','.vbe','.js','.jse','.wsf','.hta','.lnk','.iso','.img','.jar','.chm','.docm','.xlsm','.pptm','.html','.htm','.svg'}
ARCHIVE = {'.zip','.7z','.rar','.gz','.tar'}

def clean(value: object, limit: int = 500) -> str:
    return ''.join(c if c.isprintable() else ' ' for c in str(value))[:limit]

def defang(url: str) -> str:
    return re.sub(r'^https?://', lambda m: m.group(0).lower().replace('http', 'hxxp'), clean(url, 1000), flags=re.I).replace('.', '[.]')

def canonical_domain(value: str) -> str:
    domain = value.strip().strip('.').lower()
    if not domain:
        return ''
    try:
        return domain.encode('idna').decode('ascii')
    except UnicodeError:
        return domain

def distinct_domains(header_values: list[str]) -> set[str]:
    domains = set()
    for _, address in getaddresses(header_values):
        if '@' in address:
            domain = canonical_domain(address.rsplit('@', 1)[1])
            if domain:
                domains.add(domain)
    return domains

def host(url: str) -> str:
    try:
        p = urlsplit(url)
        # Accessing port validates malformed and out-of-range port values.
        _ = p.port
        return canonical_domain(p.hostname or '') if p.scheme.lower() in {'http','https'} else ''
    except ValueError:
        return ''

def url_features(url: str) -> list[str]:
    found = []
    domain = host(url)
    if not domain:
        return ['malformed_url']
    try:
        ipaddress.ip_address(domain)
        found.append('ip_literal_url')
    except ValueError:
        if re.fullmatch(r'[0-9]+', domain):
            found.append('numeric_host_url')
    if any(label.startswith('xn--') for label in domain.split('.')):
        found.append('punycode_domain')
    try:
        if urlsplit(url).username is not None:
            found.append('userinfo_url')
        if urlsplit(url).scheme.lower() == 'http':
            found.append('unencrypted_http')
    except ValueError:
        pass
    return found

class Anchors(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.hrefs: list[str] = []
        self.label: list[str] = []
        self.text_urls: list[str] = []
        self.hidden_tag = None

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in ('script', 'style'):
            self.hidden_tag = tag
        if tag == 'a':
            self.finish()
            # Preserve each href in ambiguous malformed HTML.
            self.hrefs = [value for name, value in attrs if name.lower() == 'href' and value]
            self.label = []

    def handle_data(self, data):
        if self.hidden_tag:
            return
        if self.hrefs:
            if len(self.label) < 100:
                self.label.append(data[:1000])
        else:
            self.text_urls.extend(WEB_URL.findall(data))

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == self.hidden_tag:
            self.hidden_tag = None
        if tag == 'a':
            self.finish()

    def finish(self):
        for href in self.hrefs:
            self.links.append((href, ''.join(self.label)))
        self.hrefs = []
        self.label = []

    def close(self):
        super().close()
        self.finish()

def walk_parts(message):
    stack = [message]
    count = 0
    while stack:
        item = stack.pop()
        count += 1
        if count > MAX_PARTS:
            raise ValueError('MIME part limit exceeded; analysis incomplete')
        yield item
        # Nested forwarded messages are not automatically scanned as top-level email.
        if (not item.get_filename() and item.get_content_disposition() != 'attachment'
                and item.get_content_maintype() == 'multipart' and item.is_multipart()):
            stack.extend(reversed(item.get_payload()))

def analyze(raw: bytes) -> dict:
    if len(raw) > MAX_BYTES:
        raise ValueError('Message exceeds 10 MiB analysis limit')
    m = BytesParser(policy=policy.default).parsebytes(raw)
    findings: list[dict] = []
    def flag(code, detail, severity='review'):
        record = {'indicator': code, 'severity': severity, 'detail': clean(detail)}
        if record not in findings:
            findings.append(record)

    def headers(part, name):
        try:
            values = part.get_all(name, [])
        except (IndexError, AttributeError, ValueError):
            # Some Python email header parser versions throw on malformed syntax.
            flag('header_parse_issue', name + ': unparseable header; analysis may be incomplete', 'info')
            return []
        for value in values:
            for defect in getattr(value, 'defects', ()):
                flag('header_parse_issue', name + ': ' + type(defect).__name__, 'info')
        return values

    from_values = [str(x) for x in headers(m, 'From')]
    from_domains = distinct_domains(from_values)
    reply_domains = distinct_domains([str(x) for x in headers(m, 'Reply-To')])
    return_domains = distinct_domains([str(x) for x in headers(m, 'Return-Path')])
    sender_addresses = [address for _, address in getaddresses(from_values) if address]
    if len(from_values) != 1 or len(sender_addresses) != 1 or len(from_domains) != 1:
        flag('missing_or_ambiguous_from', 'Expected one parseable sender domain')
    for name, domains in [('reply_to', reply_domains), ('return_path', return_domains)]:
        if from_domains and domains and from_domains != domains:
            flag(name + '_domain_mismatch', f'{name} uses {sorted(domains)}; From uses {sorted(from_domains)}')
    for display, address in getaddresses(from_values):
        declared = {canonical_domain(d) for d in ADDR.findall(display)}
        if declared and '@' in address and declared != {canonical_domain(address.rsplit('@', 1)[1])}:
            flag('display_name_email_mismatch', f'Display name contains a different email domain: {sorted(declared)}')
    auth_claims = []
    for value in headers(m, 'Authentication-Results'):
        # Header contents are attacker-controlled unless independently verified.
        # Only indicative claims, not DNS/DKIM verification or a trust decision.
        for mechanism, outcome in re.findall(r'\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z][\w-]*)', str(value), re.I):
            claim = {'mechanism':mechanism.lower(),'claimed_result':outcome.lower()}
            if claim not in auth_claims:
                auth_claims.append(claim)
            if outcome.lower() in {'fail','softfail','permerror','temperror'}:
                flag('unverified_auth_failure', mechanism.upper() + ' header claims ' + outcome.lower())
    if not auth_claims:
        flag('no_authentication_claims', 'No SPF, DKIM or DMARC claims parsed; not proof of failure', 'info')

    links = {}
    attachments = []
    total_text = 0

    def add_url(url, label=''):
        url = url.strip()
        domain = host(url)
        if not domain and not re.match(r'^https?://', url, re.I):
            return
        if url not in links and len(links) >= MAX_URLS:
            flag('url_limit', 'More than 200 unique URLs; report incomplete', 'info')
            return
        for feature in url_features(url):
            flag(feature, defang(url))
        for displayed in WEB_URL.findall(label):
            target_domain = host(displayed.rstrip('.,;)'))
            if target_domain and domain and target_domain != domain:
                flag('displayed_link_domain_mismatch', f'Displayed {defang(displayed)} points to {defang(url)}')
        links[url] = {'url_defanged':defang(url), 'domain':clean(domain, 255)}

    for part in walk_parts(m):
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == 'attachment':
            # Classify the original name, not the truncated report display.
            # Windows also ignores trailing dots and spaces on filenames.
            original_name = filename or ''
            # NTFS alternate stream names do not hide the underlying file extension.
            base_name = original_name.replace('\\','/').rsplit('/',1)[-1]
            if ':' in base_name:
                flag('ambiguous_attachment_filename', 'Filename contains a Windows stream separator')
                base_name = base_name.split(':',1)[0]
            suffixes = Path(base_name.rstrip(' .')).suffixes
            filename = clean(filename or '(unnamed)', 255)
            last = suffixes[-1].lower() if suffixes else ''
            attachments.append({'filename': filename, 'content_type': clean(part.get_content_type())})
            if last in RISKY:
                flag('risky_attachment_extension', filename, 'high-review')
                if len(suffixes) > 1:
                    flag('double_extension_attachment', filename)
            if last in ARCHIVE:
                flag('archive_attachment_not_inspected', filename, 'info')
            continue
        if part.get_content_type() not in {'text/plain','text/html'}:
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            payload = str(part.get_payload()).encode('utf-8','replace')
        remaining = MAX_TEXT - total_text
        if len(payload) > remaining:
            flag('body_limit', 'Decoded text limit reached; analysis incomplete', 'info')
        payload = payload[:max(0, remaining)]
        total_text += len(payload)
        try:
            body = payload.decode(part.get_content_charset() or 'utf-8', 'replace')
        except (LookupError, ValueError):
            body = payload.decode('utf-8', 'replace')
            flag('unknown_charset','Decoded as UTF-8 fallback','info')
        if part.get_content_type() == 'text/html':
            parser = Anchors()
            try:
                parser.feed(body)
                parser.close()
            except (ValueError, AssertionError):
                flag('html_parse_issue','Malformed HTML may hide indicators','info')
            for url,label in parser.links:
                add_url(url,label)
            for url in parser.text_urls:
                add_url(url.rstrip('.,;)'))
        else:
            for url in WEB_URL.findall(body):
                add_url(url.rstrip('.,;)'))

    for part in walk_parts(m):
        for defect in part.defects:
            flag('mime_parse_issue', type(defect).__name__ + '; analysis may be incomplete', 'info')
        for name in ('From', 'Reply-To', 'Return-Path', 'Content-Type', 'Content-Disposition'):
            headers(part, name)

    return {
        'analysis_type':'offline heuristic triage, not a phishing or malware verdict',
        'sha256':hashlib.sha256(raw).hexdigest(),
        'input_bytes':len(raw),
        'from_domains':sorted(from_domains),
        'reply_to_domains':sorted(reply_domains),
        'return_path_domains':sorted(return_domains),
        'authentication_header_claims_unverified':auth_claims,
        'urls':list(links.values()),
        'attachments_metadata_only':attachments,
        'indicators':findings,
        'limitations':['Header claims may be forged; no SPF/DKIM/DMARC verification.',
                       'Legitimate relays, vendors and aliases may cause domain mismatches.',
                       'No URL resolution, reputation lookup, attachment extraction or malware execution.',
                       'Missing indicators do not mean an email is safe.'],
    }

def read_local_eml(path: Path) -> bytes:
    if path.suffix.lower() != '.eml':
        raise ValueError('Expected a local .eml file')
    if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError('Expected a regular local file (no symlinks)')
    with path.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError('Message exceeds 10 MiB analysis limit')
    return raw

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('message', type=Path, help='Path to a saved .eml file')
    args = parser.parse_args()
    try:
        result = analyze(read_local_eml(args.message))
        print(json.dumps(result, indent=2, ensure_ascii=True))
        return 0
    except (OSError, ValueError, RecursionError) as error:
        print('PhishLens: ' + clean(error), file=sys.stderr)
        return 2

if __name__ == '__main__':
    raise SystemExit(main())
