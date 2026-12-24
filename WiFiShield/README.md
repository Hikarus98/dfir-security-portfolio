# WiFiShield

Offline defensive Wi-Fi settings self-assessment: prioritize owner-reported router hardening tasks without scanning networks or collecting credentials.

## Getting started

Python 3.9+; standard library only. No external packages, admin privileges, or network connectivity required.

```bash
python wifishield.py samples/legacy-router.json
python wifishield.py samples/hardened-router.json --json
python wifishield.py samples/incomplete-router.json
python -m unittest discover -s tests -v
```

The legacy fictional sample returns 7 HIGH, 1 MEDIUM, 1 LOW. The hardened fictional sample returns nine INFO findings; this does not prove security. Incomplete input returns UNKNOWN where settings cannot be evaluated. An Open security mode always returns HIGH for encryption and UNKNOWN for passphrase checks, even when passphrase metadata is supplied.

## Input

Only record basic metadata obtained by reviewing the administration panel of a router you own or have explicit authorization to audit. Do not export or paste a full router backup, Wi-Fi password, administrator password, or actual secret. Copy the fictional example, replace its settings with observed metadata, and use `null` for unverified settings.

| Field | Accepted values |
| --- | --- |
| security_mode | WPA3-Personal, WPA2-AES, WPA2/WPA3-Personal, WPA2-TKIP, WPA, WEP, Open, null |
| wps_enabled | true/false/null |
| firmware_up_to_date | true/false/null |
| guest_network_enabled | true/false/null |
| guest_isolation_enabled | true/false/null |
| admin_credentials_changed | true/false/null |
| passphrase_length | Integer 0–63 or null; characters only, not the password |
| passphrase_unique | true/false/null (self-reported, not compared) |
| remote_admin_enabled | true/false/null |
| auto_updates_enabled | true/false/null |

Input must be a regular local file; directories, symbolic links and special files (such as named pipes) are rejected. Missing fields become UNKNOWN; unrecognized fields, duplicates, wrong types, and oversized or malformed inputs are rejected. No secret text is echoed in errors. A locally written metadata file remains user-controlled; the tool writes only to stdout.

## Report interpretation

- HIGH: prioritize remediation with the network owner.
- MEDIUM: improve where practical.
- LOW: lower-priority improvement.
- UNKNOWN: verify settings manually; never treat as secure.
- INFO: self-reported setting aligns with a basic control.

The 12- and 16-character length thresholds are explicitly project-defined advisory targets, not compliance certification or a mathematical guessability measurement. WiFiShield is not a penetration test, exploit tool, or password checker; it does not determine actual password strength, connect to any network, scan devices, test isolation, capture traffic, assess firmware CVEs, or attempt password recovery. It cannot establish security posture beyond the metadata provided. Keep credentials secret and changes reversible; review your vendor's instructions before changing settings.

## Portfolio explanation

A standard-library Python CLI implementing strict JSON validation, rule-based hardening findings ranked by severity, explicit uncertainty, and human-readable/JSON reporting, with fictional samples and automated unit tests.
