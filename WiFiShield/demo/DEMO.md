# WiFiShield: before-and-after presentation

**Scenario:** A fictional home router has legacy encryption and insecure settings. The analyst wants to show how the owner can prioritize safer settings, then demonstrate an improved self-assessment. No real network or password is needed.

Run from the project root:

```bash
python wifishield.py samples/legacy-router.json
python wifishield.py samples/hardened-router.json
python wifishield.py samples/incomplete-router.json
```

Actual CLI output from these commands is preserved in `before-report.txt`, `after-report.txt` and `unknown-report.txt`.

## Side-by-side comparison

| Control | Before: fictional legacy settings | After: fictional hardened settings |
| --- | --- | --- |
| Encryption | WEP (HIGH) | WPA3-Personal (INFO) |
| WPS | Enabled (HIGH) | Disabled (INFO) |
| Firmware | Out of date (HIGH) | Reported current (INFO) |
| Router admin | Defaults unchanged (HIGH) | Custom credentials (INFO) |
| Remote admin | Enabled (HIGH) | Disabled (INFO) |
| Wi-Fi passphrase metadata | Length 8 (HIGH) | Length 20 (INFO) |
| Passphrase uniqueness | Reused (HIGH) | Reportedly unique (INFO) |
| Guest network | No isolation (MEDIUM) | Reported isolation (INFO) |
| Automatic updates | Disabled (LOW) | Enabled (INFO) |
| **Finding totals** | **7 HIGH, 1 MEDIUM, 1 LOW** | **9 INFO, 0 HIGH/MEDIUM/LOW** |

### 90-second demo narrative

1. "I built WiFiShield as an offline defensive Wi-Fi configuration assessment tool. I use a fictional router example, so no live network or credentials are involved."
2. "The first report finds seven high-priority risks: legacy encryption, WPS, firmware, default administrative credentials, short and reused passphrase metadata, and remote administration. The recommendations tell the router owner what to review and harden."
3. "In the second example, I update the fictional metadata to WPA3, disable WPS and remote administration, enable updates and guest isolation, and record a longer, unique passphrase. The report now has nine informational results."
4. "I intentionally leave information missing in the third configuration to show the tool does not confuse unknown settings with security. These are user-reported metadata and prioritized recommendations, not proof that a router is secure."

No password attempts, active probing, packet capture, password retrieval, or credential collection are performed. This is a controlled demonstration of the reporting rules, not a successful penetration test.
