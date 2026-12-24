#!/usr/bin/env python3
"""Offline self-assessment of owner-supplied Wi-Fi settings metadata."""
from __future__ import annotations
import argparse
import json
import os
import stat
import sys
from pathlib import Path

MAX_BYTES = 65_536
PROTOCOLS = {"WPA3-Personal", "WPA2-AES", "WPA2/WPA3-Personal", "WPA2-TKIP", "WPA", "WEP", "Open"}
FIELDS = {
    "security_mode", "wps_enabled", "firmware_up_to_date", "guest_network_enabled",
    "guest_isolation_enabled", "admin_credentials_changed", "passphrase_length",
    "passphrase_unique", "remote_admin_enabled", "auto_updates_enabled"
}
BOOLEAN_FIELDS = FIELDS - {"security_mode", "passphrase_length"}
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "UNKNOWN": 3, "INFO": 4}

class ConfigError(ValueError):
    pass

def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigError("Duplicate fields aren't allowed.")
        result[key] = value
    return result

def reject_constant(_constant):
    # Python's JSON decoder accepts NaN/Infinity unless explicitly disabled.
    raise ConfigError("Invalid JSON configuration.")

def validate(raw):
    if not isinstance(raw, dict):
        raise ConfigError("Configuration must be a JSON object.")
    if set(raw) - FIELDS:
        raise ConfigError("Unknown fields are not accepted; provide settings metadata only. Never include passwords.")
    cfg = {field: raw.get(field) for field in FIELDS}
    if cfg["security_mode"] is not None and (not isinstance(cfg["security_mode"], str) or cfg["security_mode"] not in PROTOCOLS):
        raise ConfigError("Unsupported security_mode; choose a documented mode or null.")
    for field in sorted(BOOLEAN_FIELDS):
        if cfg[field] is not None and type(cfg[field]) is not bool:
            raise ConfigError(f"{field} must be true, false, or null.")
    n = cfg["passphrase_length"]
    if n is not None and (type(n) is not int or not 0 <= n <= 63):
        raise ConfigError("passphrase_length must be an integer from 0 to 63, or null. Do not supply the password itself.")
    return cfg

def read_config(path: Path):
    # Reject nonregular inputs before opening; nonblocking/no-follow flags
    # prevent a swapped FIFO/symlink from blocking or being followed on POSIX.
    expected = path.lstat()
    if not stat.S_ISREG(expected.st_mode):
        raise ConfigError("Configuration must be a regular file, not a symlink or special file.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        actual = os.fstat(fd)
        # Some Windows filesystems do not supply usable file IDs.
        changed = expected.st_ino and actual.st_ino and not os.path.samestat(expected, actual)
        if not stat.S_ISREG(actual.st_mode) or changed:
            raise ConfigError("Configuration must be an unchanged regular file.")
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise ConfigError("Configuration exceeds the size limit.")
    try:
        return validate(json.loads(raw, object_pairs_hook=unique_keys, parse_constant=reject_constant))
    except ConfigError:
        raise
    except (ValueError, RecursionError):
        raise ConfigError("Invalid JSON configuration.") from None

def assess(raw):
    cfg = validate(raw)
    findings = []
    def add(id_, severity, msg, action):
        findings.append({"id": id_, "severity": severity, "finding": msg, "recommendation": action})

    mode = cfg["security_mode"]
    if mode is None:
        add("ENC", "UNKNOWN", "Wi-Fi encryption is not documented.", "Check the router's Wi-Fi security setting and record its mode.")
    elif mode in {"Open", "WEP", "WPA", "WPA2-TKIP"}:
        add("ENC", "HIGH", "Open or legacy wireless protection is selected.", "Use WPA3-Personal (preferred when supported) or WPA2-AES; update or replace unsupported equipment.")
    elif mode == "WPA2/WPA3-Personal":
        add("ENC", "MEDIUM", "Transition mode supports older WPA2 clients.", "Use WPA3-Personal-only when compatible; otherwise retain WPA2-AES fallback only as necessary.")
    elif mode == "WPA2-AES":
        add("ENC", "LOW", "WPA2-AES is documented.", "Consider WPA3-Personal if the router and clients support it.")
    else:
        add("ENC", "INFO", "WPA3-Personal is documented.", "Keep firmware updated and maintain a unique passphrase.")

    checks = [
        ("WPS", "wps_enabled", True, "HIGH", "WPS is enabled.", "Disable WPS unless there is a specific, temporary need."),
        ("FIRMWARE", "firmware_up_to_date", False, "HIGH", "Firmware is reported out of date.", "Install the router vendor's supported security updates; replace end-of-support devices."),
        ("ADMIN", "admin_credentials_changed", False, "HIGH", "Default administrator credentials have not been changed.", "Set a unique strong administrator credential, distinct from the Wi-Fi passphrase."),
        ("REMOTE", "remote_admin_enabled", True, "HIGH", "Remote administration is enabled.", "Disable internet-facing administration if unnecessary; use a vendor-supported secure management method if needed."),
        ("AUTOUPDATE", "auto_updates_enabled", False, "LOW", "Automatic firmware updates are disabled.", "Enable supported automatic updates or establish a regular manual update schedule."),
    ]
    for id_, field, bad_value, severity, msg, action in checks:
        value = cfg[field]
        if value is None:
            add(id_, "UNKNOWN", f"{field.replace('_', ' ').capitalize()} not verified.", "Review this setting in the router's own administration interface.")
        elif value is bad_value:
            add(id_, severity, msg, action)
        else:
            add(id_, "INFO", f"{field.replace('_', ' ').capitalize()} matches the basic recommended setting.", "Maintain the setting and periodically review it.")

    guest = cfg["guest_network_enabled"]
    isolation = cfg["guest_isolation_enabled"]
    if guest is None:
        add("GUEST", "UNKNOWN", "Guest network status is not documented.", "Review guest network status and isolation.")
    elif guest is False:
        add("GUEST", "INFO", "Guest network is reported disabled.", "If needed, create an isolated guest network without access to your main network.")
    elif isolation is False:
        add("GUEST", "MEDIUM", "Guest network is reported enabled without isolation.", "Enable isolation from your private LAN; verify guest access restrictions in the router.")
    elif isolation is None:
        add("GUEST", "UNKNOWN", "Guest network is enabled but isolation is undocumented.", "Check guest-to-LAN isolation.")
    else:
        add("GUEST", "INFO", "Guest isolation is reported enabled.", "Periodically verify guest access restrictions.")

    length = cfg["passphrase_length"]
    unique = cfg["passphrase_unique"]
    if mode == "Open":
        add("LENGTH", "UNKNOWN", "Wi-Fi passphrase length is not applicable to documented open protection.", "Enable supported WPA3-Personal or WPA2-AES before assessing a Wi-Fi passphrase.")
    elif length is None:
        add("LENGTH", "UNKNOWN", "Passphrase length is not documented.", "Review length privately. Only record its length, not the passphrase.")
    elif length < 12:
        add("LENGTH", "HIGH", "Documented passphrase is shorter than this tool's 12-character advisory threshold.", "Choose a long, randomly generated or randomly worded unique passphrase; aim for 16+ characters where supported.")
    elif length < 16:
        add("LENGTH", "MEDIUM", "Documented passphrase is under this tool's preferred 16-character target.", "Consider a longer randomly generated passphrase.")
    else:
        add("LENGTH", "INFO", "Documented length meets this tool's 16-character target.", "Length alone cannot establish password strength; ensure randomness and uniqueness.")
    if mode == "Open":
        add("UNIQUE", "UNKNOWN", "Wi-Fi passphrase uniqueness is not applicable to documented open protection.", "After enabling protected Wi-Fi, use a unique, randomly generated passphrase.")
    elif unique is None:
        add("UNIQUE", "UNKNOWN", "Passphrase uniqueness has not been confirmed.", "Avoid reusing Wi-Fi or administrator credentials across services.")
    elif unique is False:
        add("UNIQUE", "HIGH", "Passphrase is reportedly reused.", "Replace it with a unique, randomly generated passphrase.")
    else:
        add("UNIQUE", "INFO", "Passphrase uniqueness is self-reported.", "Avoid reuse; no credential comparison is performed.")

    findings.sort(key=lambda item: (SEVERITY_ORDER[item["severity"]], item["id"]))
    totals = {severity: sum(item["severity"] == severity for item in findings) for severity in SEVERITY_ORDER}
    return {
        "tool": "WiFiShield",
        "scope": "Offline self-assessment of user-reported metadata; not a penetration test.",
        "summary": totals,
        "findings": findings,
        "limitations": [
            "Inputs are unverified owner-provided settings; unknown settings are explicitly flagged.",
            "Length and self-reported uniqueness cannot prove actual passphrase randomness or resistance to guessing.",
            "No live network, firmware vulnerability database, devices, credentials, or guest isolation behavior were tested.",
            "No clean assessment proves a network is secure. Findings are prioritized hardening suggestions."
        ]
    }

def format_report(report):
    totals = report["summary"]
    lines = ["WiFiShield | Offline Wi-Fi security self-assessment",
             " | ".join(f"{k}: {v}" for k, v in totals.items()), ""]
    for item in report["findings"]:
        lines.extend([f"[{item['severity']}] {item['id']}: {item['finding']}",
                      f"    Recommendation: {item['recommendation']}"])
    lines.extend(["", "LIMITATIONS"] + [f"- {x}" for x in report["limitations"]])
    return "\n".join(lines)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="JSON containing metadata only (never passwords)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable report to stdout")
    args = parser.parse_args(argv)
    try:
        report = assess(read_config(args.config))
    except (ConfigError, OSError) as exc:
        # Never echo untrusted input or raw path/OS error details.
        msg = str(exc) if isinstance(exc, ConfigError) else "Cannot read configuration file."
        print(f"Error: {msg}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.json else format_report(report))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
