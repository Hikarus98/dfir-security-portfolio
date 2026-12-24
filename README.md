# DFIR & Cybersecurity Portfolio

Four independent, offline Python utilities for authorized defensive analysis.
These are student research/demo prototypes, not certified forensic products.
The sample data is synthetic. No credential attacks, active network scans,
malware execution, URL fetching, or modification of source evidence.

## Tools

| Tool | What it demonstrates |
|---|---|
| EvidenceSeal | SHA-256/SHA-512 evidence manifests and integrity verification; changed, missing and newly added files |
| LogLens | Normalized UTC event timelines, failed-login bursts and follow-up successful-login triage |
| PhishLens | Offline email header, URL and attachment metadata risk indicators |
| WiFiShield | Owner-provided wireless router configuration review and prioritized hardening |

Each tool has its own README, sample inputs and unit tests. Python 3.10+
recommended; the tools use the standard library. Start in the individual
tool's directory and follow its README. Use only data you own or have explicit
permission to inspect.

## Demonstration for an interview

1. Hash synthetic evidence, verify it, then change a **copy** and demonstrate
   the changed-file alert.
2. Merge out-of-order synthetic logs and explain the authentication triage
   alerts. An alert is not proof of an intrusion.
3. Analyze a fictional suspicious email without opening links or executing
   attachments. Explain why authentication headers in an exported message
   cannot be independently trusted.
4. Explain why disabling WPS, using modern encryption and installing
   supported firmware can improve a router's defensive posture. The auditor
   uses supplied settings only and does not validate them against the router.

## Portfolio honesty

These are AI-assisted prototypes created for learning. Review and run each
tool yourself, understand the code and limitations, and document any
improvements you personally make before including them in your résumé.
Do not claim independent production experience, certification, or real
incident response based on demonstrations with synthetic data.

Suggested résumé wording after reviewing and running the suite:
"Developed and tested AI-assisted Python defensive security prototypes for
file-integrity verification, log normalization and authentication triage,
offline phishing analysis, and router configuration assessment. Documented
test coverage, evidence handling limitations, and remediation guidance."
## Validation (2026-12-24)

Eight AI-assisted review assignments analyzed the four tools and cross-tool
behavior. After fixes, 111 of 111 automated tests passed, and measured combined
line/branch coverage was 97% (EvidenceSeal 98%, LogLens 98%, PhishLens 94%,
WiFiShield 99%). See [AUDIT.md](AUDIT.md) for scope and limitations. Run the
regression suite with `python run_tests.py`. Coverage is not a guarantee of
bug-free software; native Windows runtime validation remains outstanding.
