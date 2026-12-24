# PhishLens

A small Python 3.10+ cybersecurity portfolio project for investigating suspicious
emails on a local computer. It reads a saved .eml file and returns structured JSON
evidence for a human analyst. It needs no dependencies, server, API key or
internet connection.

## Try it

From this directory (Windows: substitute `py -3` if `python` is not installed):

```bash
python phishlens.py samples/suspicious.eml
python phishlens.py samples/benign.eml
python -m unittest discover -s tests -v
```

To save your investigation (the output may contain private information):

```bash
python phishlens.py samples/suspicious.eml > report.json
```

Both practice messages are fictional and use reserved example domains and
documentation IP addresses. The file called invoice.pdf.exe is only encoded
synthetic text: nothing is extracted or executed.

## What it reports

- SHA-256 of the original input for correlation.
- From/Reply-To/Return-Path domain differences and sender display names containing a different email domain.
- SPF, DKIM and DMARC *claims* in Authentication-Results, clearly unverified.
- HTTP(S) links, defanged to avoid accidental clicking; literal IPs, numeric and punycode hosts, userinfo, and unencrypted HTTP.
- HTML anchors where visible URL text and link destination have different hostnames.
- Attachment filenames and content types; flags selected executable, script,
  macro document, potentially active document and archive types. No extraction.
- Malformed MIME and selected header parsing issues, including ambiguous senders.
- Limits and caveats. An unreadable or over-size file returns code 2, not a verdict.

## Safety and limitations

Run only against copies of messages you are authorized to inspect. PhishLens
never renders HTML, opens URLs, contacts servers, runs commands, or extracts
attachments. Keep reports private. It accepts one local regular .eml, caps raw
input at 10 MiB, MIME parts at 200, decoded body analysis at 256 KiB, and distinct
URLs at 200. Nested forwarded messages and archive contents are not scanned.

An indicator is a clue, not proof. Header text can be forged. Genuine mailing
lists, payment processors and support services often use different domains,
and internationalized domains may legitimately use punycode. No authentication,
DNS reputation, malware scanning, redirect resolution, or organization-domain
(public suffix) comparison is performed. Display-name and link tricks are
heuristic and incomplete. A report without indicators cannot establish safety.
The tool is for learning and initial triage, not forensic chain-of-custody
certification or autonomous blocking.

## Portfolio next steps

Be able to explain the email parser, the domain comparisons, why authentication
claims are untrusted, the unit tests, and how false positives are handled.
Add independently designed test cases and record solution notes before listing
the project in your résumé. Demonstrated software feature claims and tests are
valid; do not claim real investigation results or deployment.

HTML text URLs and all duplicate hrefs are considered; script/style text is skipped. URL query strings and user-info may contain secrets; keep reports private, redact sensitive URLs before sharing.
