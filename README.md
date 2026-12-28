# DFIR Room | Offline Investigation Workspace

One desktop workspace for four complementary defensive analysis modules.
The included tools are AI-assisted student research prototypes, not certified
forensic products. Use authorized static copies only.

## Launch the room

Python 3.10+ with Tkinter (included with standard Windows Python) is required.
From the repository root:

```bash
python dfir_room.py
```

Select a separate case output folder, choose a module on the left, select
source input, and run analysis. Each action saves a fresh timestamped report
directory in the selected case. The application is local-only and does not
require API keys, administrator privileges, or paid dependencies.

| Module | Purpose |
|---|---|
| Integrity | Create and verify SHA-256/SHA-512 evidence manifests |
| Event timeline | Normalize UTC events and highlight authentication patterns |
| Email triage | Offline header, defanged URL and attachment metadata review |
| Router review | Review owner-provided configuration metadata (no passwords) |

The original engine directories remain as implementation and regression test
modules. The supported user entry point is DFIR Room, not four separate apps.

Reports may include private information. Keep case folders private; do not
commit report folders or real evidence to GitHub. Input files are never
intentionally modified, though reading can update filesystem access times.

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
