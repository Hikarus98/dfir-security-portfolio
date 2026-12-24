#!/usr/bin/env python3
"""LogLens: offline normalized log timeline and authentication triage."""
from __future__ import annotations
import argparse
import csv
from collections import deque
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import re
import sys
from pathlib import Path

FIELDS = ("timestamp", "host", "username", "src_ip", "event_type", "message")
REQUIRED = set(FIELDS) - {"message"}
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$")
AUTH_TYPES = {"login_failed", "login_success"}

def parse_time(value: str) -> datetime:
    if not isinstance(value, str) or not TIMESTAMP.fullmatch(value):
        raise ValueError("timestamp must be ISO 8601 with explicit timezone (Z or +/-HH:MM)")
    if not value.endswith("Z") and (int(value[-5:-3]) >= 24 or int(value[-2:]) >= 60):
        raise ValueError("timestamp timezone offset is out of range")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError("timestamp outside representable UTC range") from exc

def utc_iso(dt: datetime) -> str:
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")

def clean_field(value: object, name: str, required: bool = True) -> str:
    if not isinstance(value, str) or (required and not value.strip()):
        raise ValueError(f"{name} must be a {'nonempty ' if required else ''}string")
    if "\x00" in value or len(value) > 4096:
        raise ValueError(f"{name} exceeds field limit or contains NUL")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} contains invalid Unicode") from exc
    return value.strip() if name != "message" else value

@dataclass(frozen=True)
class Event:
    timestamp: str
    host: str
    username: str
    src_ip: str
    event_type: str
    message: str
    source: str
    line: int

    @property
    def dt(self):
        return parse_time(self.timestamp)

    @property
    def key(self):
        return (self.host, self.username, self.src_ip)

def parse_event(row: dict, source: str, line: int) -> Event:
    if not isinstance(row, dict) or not REQUIRED <= set(row):
        raise ValueError("missing required fields")
    if set(row) - set(FIELDS):
        raise ValueError("unsupported fields; use normalized schema")
    stamp = utc_iso(parse_time(row["timestamp"]))
    host = clean_field(row["host"], "host")
    username = clean_field(row["username"], "username")
    source_ip = str(ipaddress.ip_address(clean_field(row["src_ip"], "src_ip")))
    kind = clean_field(row["event_type"], "event_type").lower()
    if not re.fullmatch(r"[a-z0-9_]{1,64}", kind):
        raise ValueError("event_type must be lowercase letters, digits or underscores")
    message = clean_field(row.get("message", ""), "message", False)
    return Event(stamp, host, username, source_ip, kind, message, source, line)

def unique_pairs(pairs):
    row = {}
    for k, v in pairs:
        if k in row:
            raise ValueError("duplicate JSON key")
        row[k] = v
    return row

def load(path: Path):
    events, errors = [], []
    if not path.is_file():
        raise ValueError(f"not a regular file: {path}")
    source = path.name
    source.encode("utf-8")
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        def record(row, line):
            try:
                events.append(parse_event(row, source, line))
            except (ValueError, TypeError, KeyError) as exc:
                errors.append({"source": source, "line": line, "reason": str(exc)})
        if path.suffix.lower() == ".jsonl":
            for line, text in enumerate(fh, 1):
                if not text.strip():
                    continue
                try:
                    record(json.loads(text, object_pairs_hook=unique_pairs), line)
                except (ValueError, TypeError, KeyError, RecursionError) as exc:
                    errors.append({"source": source, "line": line, "reason": str(exc)})
        elif path.suffix.lower() == ".csv":
            reader = csv.DictReader(fh, strict=True)
            headers = reader.fieldnames or []
            if len(headers) != len(set(headers)) or not REQUIRED <= set(headers) or set(headers) - set(FIELDS):
                raise ValueError("invalid CSV header; duplicate/missing/unsupported column")
            while True:
                try:
                    row = next(reader)
                except StopIteration:
                    break
                except csv.Error as exc:
                    # A malformed quote can consume several physical lines; the
                    # reader's line number is where the parser detected it.
                    errors.append({"source": source, "line": reader.reader.line_num, "reason": str(exc)})
                    continue
                record(row, reader.line_num)
        else:
            raise ValueError("supported file extensions: .csv, .jsonl")
    return events, errors

def analyze(events, threshold=5, window_minutes=10, success_minutes=5):
    """Group solely by exact (host, account, source address); no attribution."""
    attempts, active = {}, {}
    alerts = []
    window = timedelta(minutes=window_minutes)
    success_window = timedelta(minutes=success_minutes)
    seen_rows = set()
    seen_counts = {}
    max_counts = {}
    # Equal-time failures precede successes for deterministic correlation,
    # rather than allowing arbitrary input filenames to decide chronology.
    for event in sorted(events, key=lambda e: (e.dt, e.event_type != "login_failed", e.source, e.line)):
        if event.event_type not in AUTH_TYPES:
            continue
        key, when = event.key, event.dt
        # Preserve all provenance in the timeline, but avoid inflating alerts
        # when overlapping exports contain identical normalized records.
        fingerprint = (event.timestamp, key, event.event_type, event.message)
        provenance = (fingerprint, event.source, event.line)
        if provenance in seen_rows:
            continue
        seen_rows.add(provenance)
        source_key = (fingerprint, event.source)
        occurrence = seen_counts.get(source_key, 0) + 1
        seen_counts[source_key] = occurrence
        if occurrence <= max_counts.get(fingerprint, 0):
            continue
        max_counts[fingerprint] = occurrence
        q = attempts.setdefault(key, deque())
        while q and when - q[0].dt > window:
            q.popleft()
        if key in active and when - active[key]["latest"].dt > success_window:
            active.pop(key)
        if event.event_type == "login_failed":
            q.append(event)
            if key in active:
                active[key]["latest"] = event
            elif len(q) >= threshold:
                alert = {"type": "failed_login_burst", "host": event.host, "username": event.username,
                         "src_ip": event.src_ip, "first_timestamp": q[0].timestamp,
                         "timestamp": event.timestamp, "count": len(q),
                         "evidence": [{"source": x.source, "line": x.line} for x in q],
                         "interpretation": "Triage signal, not proof of an attack."}
                alerts.append(alert)
                active[key] = {"latest": event, "alert": alert}
            continue
        if key in active:
            latest = active[key]["latest"]
            if timedelta(0) < when - latest.dt <= success_window:
                alerts.append({"type": "success_after_failed_burst", "host": event.host,
                               "username": event.username, "src_ip": event.src_ip,
                               "timestamp": event.timestamp, "first_timestamp": active[key]["alert"]["first_timestamp"],
                               "evidence": [{"source": latest.source, "line": latest.line},
                                            {"source": event.source, "line": event.line}],
                               "interpretation": "Triage signal; investigate legitimate retries and other context."})
        active.pop(key, None)
        q.clear()
    return alerts

def safe_csv(value):
    # Prevent formula execution when a CSV is opened in common spreadsheets.
    if isinstance(value, str) and (value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + value
    return value

def write_report(output: Path, events, errors, alerts, args):
    output.mkdir(parents=True, exist_ok=False)
    fields = list(FIELDS) + ["source", "line"]
    with (output / "timeline.csv").open("x", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for event in events:
            writer.writerow({k: safe_csv(v) for k, v in asdict(event).items()})
    with (output / "timeline.jsonl").open("x", encoding="utf-8") as fh:
        for event in events:
            fh.write(json.dumps(asdict(event), ensure_ascii=False, sort_keys=True) + "\n")
    for filename, content in (
        ("alerts.json", alerts),
        ("rejected.json", errors),
        ("summary.json", {"events": len(events), "rejected": len(errors),
                         "alerts": len(alerts), "failed_login_bursts": sum(a["type"] == "failed_login_burst" for a in alerts),
                         "success_after_failed_burst": sum(a["type"] == "success_after_failed_burst" for a in alerts),
                         "threshold": args.threshold, "window_minutes": args.window_minutes,
                         "success_minutes": args.success_minutes,
                         "timeline_start_utc": events[0].timestamp if events else None,
                         "timeline_end_utc": events[-1].timestamp if events else None,
                         "note": "Offline triage only; a signal does not establish compromise."}),
    ):
        with (output / filename).open("x", encoding="utf-8") as fh:
            json.dump(content, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")

def positive(value):
    x = int(value)
    if not 1 <= x <= 10080:
        raise argparse.ArgumentTypeError("value must be between 1 and 10080")
    return x

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("inputs", nargs="+", type=Path, help="normalized CSV/JSONL files")
    p.add_argument("--out", type=Path, required=True, help="new output directory; must not exist")
    p.add_argument("--threshold", type=positive, default=5)
    p.add_argument("--window-minutes", type=positive, default=10)
    p.add_argument("--success-minutes", type=positive, default=5)
    p.add_argument("--strict", action="store_true", help="abort without reports if a row is invalid")
    args = p.parse_args(argv)
    try:
        if args.out.exists() or args.out.is_symlink():
            raise ValueError("output directory already exists; no files overwritten")
        if len({p.resolve() for p in args.inputs}) != len(args.inputs):
            raise ValueError("duplicate input path")
        if len({p.name for p in args.inputs}) != len(args.inputs):
            raise ValueError("input filenames must be unique for clear provenance")
        events, errors = [], []
        for path in args.inputs:
            found, bad = load(path)
            events.extend(found)
            errors.extend(bad)
        if args.strict and errors:
            raise ValueError(f"{len(errors)} invalid rows; strict mode wrote no reports")
        events.sort(key=lambda e: (e.dt, e.source, e.line))
        alerts = analyze(events, args.threshold, args.window_minutes, args.success_minutes)
        write_report(args.out, events, errors, alerts, args)
        print(f"LogLens: {len(events)} events, {len(alerts)} triage alerts, {len(errors)} rejected rows")
        report_path = str(args.out)
        encoding = sys.stdout.encoding or "utf-8"
        print("Reports: " + report_path.encode(encoding, errors="backslashreplace").decode(encoding))
        return 2 if errors else 0
    except (OSError, UnicodeError, ValueError, csv.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
