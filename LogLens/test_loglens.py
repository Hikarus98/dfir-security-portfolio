import csv
import json
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from loglens import load, parse_time, safe_csv, parse_event, analyze

ROOT = Path(__file__).parent

class LogLensTests(unittest.TestCase):
    def run_cli(self,*args):
        return subprocess.run([sys.executable, str(ROOT/"loglens.py"), *map(str,args)], capture_output=True, text=True)
    def event(self, minute, kind, user="u", host="h", ip="192.0.2.5"):
        return parse_event({"timestamp":f"2026-01-01T12:{minute:02}:00Z","host":host,"username":user,"src_ip":ip,"event_type":kind}, "test.jsonl",minute)
    def test_timezone(self):
        self.assertEqual(parse_time("2026-01-01T17:30:00+05:30"),datetime(2026,1,1,12,tzinfo=timezone.utc))
        with self.assertRaises(ValueError): parse_time("2026-01-01T12:00:00")
    def test_demo_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"reports"
            p=self.run_cli(ROOT/"samples/auth.jsonl", ROOT/"samples/system.csv","--out",out)
            self.assertEqual(p.returncode,0,p.stderr)
            s=json.loads((out/"summary.json").read_text())
            self.assertEqual((s["events"],s["alerts"],s["rejected"]),(9,2,0))
            timeline=[json.loads(x) for x in (out/"timeline.jsonl").read_text().splitlines()]
            self.assertEqual([x["timestamp"] for x in timeline],sorted(x["timestamp"] for x in timeline))
            self.assertEqual(s["failed_login_bursts"],1)
            self.assertEqual(s["success_after_failed_burst"],1)
    def test_group_and_window(self):
        events=[self.event(i,"login_failed",str(i)) for i in range(5)]
        self.assertEqual(analyze(events),[])
        events=[self.event(i*11,"login_failed") for i in range(5)]
        self.assertEqual(analyze(events),[])
    def test_correlate_same_group(self):
        events=[self.event(i,"login_failed") for i in range(5)]
        events += [self.event(5,"login_success",host="different"), self.event(6,"login_success")]
        self.assertEqual([a["type"] for a in analyze(events)],["failed_login_burst","success_after_failed_burst"])
    def test_success_after_expiry(self):
        events=[self.event(i,"login_failed") for i in range(5)]+[self.event(10,"login_success")]
        self.assertEqual(len(analyze(events)),1)
    def test_formula_escape(self):
        for value in ("=1+1","+bad","  -12","@bad","\tformula"):
            self.assertEqual(safe_csv(value),"'" + value)
        self.assertEqual(safe_csv("normal"),"normal")
    def test_bad_rows_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"invalid.jsonl"
            f.write_text('{"timestamp":"bad"}\n')
            out=Path(tmp)/"reports"
            p=self.run_cli(f,"--out",out,"--strict")
            self.assertEqual(p.returncode,1)
            self.assertFalse(out.exists())
            p=self.run_cli(f,"--out",out)
            self.assertEqual(p.returncode,2)
            self.assertEqual(json.loads((out/"summary.json").read_text())["rejected"],1)
    def test_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"reports"; out.mkdir()
            marker=out/"marker"; marker.write_text("keep")
            p=self.run_cli(ROOT/"samples/auth.jsonl","--out",out)
            self.assertEqual(p.returncode,1)
            self.assertEqual(marker.read_text(),"keep")
    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            self.event(1,"login_failed",ip="not-an-ip")

if __name__ == "__main__":
    unittest.main()
