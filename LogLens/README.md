# LogLens | Defensive Incident Timeline Analyzer

An offline, dependency-free Python command-line tool for the early triage phase
of digital forensics and incident response (DFIR). It normalizes exported CSV
and JSONL records, orders them in UTC, and highlights an authentication pattern
for analyst review. It never contacts a network, attempts logins, changes source
logs, or decides that an incident is confirmed.

## Quick demo

Python 3.10 or later (Windows: **python** or **py -3**).

```bash
python loglens.py samples/auth.jsonl samples/system.csv --out demo-report
python -m unittest -v
```

The output directory must be new. The included synthetic sample uses
documentation-only IP ranges, not actual network activity. Expect 9 events, 2
triage alerts and zero rejected rows. A second run may use a different output
directory. No administrator privileges or third-party Python packages are needed.

## Data contract

CSV header or JSONL keys: `timestamp,host,username,src_ip,event_type,message`.
All fields except `message` are mandatory; extra keys are rejected. Export or
normalize logs into this schema first. Timestamps are ISO 8601 with an explicit
UTC offset, e.g. `2026-01-02T09:05:00Z` or `2026-01-02T14:35:00+05:30`.
All timestamps are converted to UTC. Source addresses must be valid IPv4 or
IPv6. Use `login_failed` and `login_success` for authentication events; other
lowercase underscore-delimited labels are kept in the timeline.

## Detection logic

The default alert triggers at 5 failed login events within 10 minutes, grouped
by exact host, username and source IP. A subsequent success within 5 minutes of
the last failure emits a separate correlated alert. Same-time events do not
constitute evidence of a subsequent login. Units and thresholds can be changed
using `--threshold`, `--window-minutes`, and `--success-minutes`. The detection
is deterministic, simple and transparent; this is not ML or threat attribution.

## Outputs

- `timeline.csv`: chronological events for spreadsheet review, with formula
  prefixes escaped in potentially unsafe strings.
- `timeline.jsonl`: normalized records with unmodified text values plus
  provenance (input filename and row/line).
- `alerts.json`: alert groups, times and evidence references.
- `summary.json`: event, rejection and alert counts, time bounds and thresholds.
- `rejected.json`: source, row and reason for invalid records.

Malformed rows are reported, not silently ignored. Default exit codes: 0 clean,
2 partial output with rejected rows, 1 fatal error. `--strict` aborts on rejected
rows before writing reports. Existing output folders are rejected; no source
log is overwritten. Review reports securely: they may contain account names or IPs.

## Limitations

Only the normalized schema is currently supported, not raw EVTX, syslog, or
vendor formats. Host/account case differences are not automatically merged.
Logs are loaded into memory; very large inputs require a streaming design.
Missing events, unsynchronized clocks, NAT, shared accounts and legitimate
password retries can create false positives or missed detections. Input events
are assumed to be authentic; this tool does not acquire, hash or authenticate
source evidence. Maintain original logs and independent chain-of-custody records.
CSV escaping is defense-in-depth; spreadsheet application behavior varies.
Only inspect logs you are authorized to handle.
