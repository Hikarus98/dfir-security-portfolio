import csv
import json
import os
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

    def test_invalid_offsets_and_overflow(self):
        for stamp in ("2026-01-01T12:00:00+00:99", "2026-01-01T12:00:00-05:60",
                      "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"):
            with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                parse_time(stamp)

    def test_duplicates_do_not_inflate_burst(self):
        e = self.event(0, "login_failed")
        events = [parse_event({k: getattr(e,k) for k in ("timestamp","host","username","src_ip","event_type","message")}, f"copy{i}.jsonl", i) for i in range(5)]
        self.assertEqual(analyze(events), [])
        self.assertEqual(analyze(events + [self.event(i, "login_failed") for i in range(1,5)])[0]["count"],5)

    def test_same_time_success_file_order_independent(self):
        failures = [self.event(i,"login_failed") for i in range(5)]
        row = {"timestamp":failures[-1].timestamp,"host":"h","username":"u","src_ip":"192.0.2.5","event_type":"login_success"}
        alerts_a = analyze(failures + [parse_event(row,"aaa.jsonl",1), self.event(5,"login_success")])
        alerts_z = analyze(failures + [parse_event(row,"zzz.jsonl",1), self.event(5,"login_success")])
        self.assertEqual(alerts_a,alerts_z)
        self.assertEqual([a["type"] for a in alerts_a], ["failed_login_burst"])

    def test_lone_surrogate_and_deep_json_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"bad.jsonl"; out=Path(tmp)/"out"
            row={"timestamp":"2026-01-01T00:00:00Z","host":"h","username":"u","src_ip":"192.0.2.5","event_type":"login_success","message":chr(0xD800)}
            f.write_text(json.dumps(row)+"\n"+"["*10000+"0"+"]"*10000+"\n"+json.dumps(dict(row,message="valid"))+"\n",encoding="utf-8")
            p=self.run_cli(f,"--out",out)
            self.assertEqual(p.returncode,2,p.stderr)
            self.assertNotIn("Traceback",p.stderr)
            summary=json.loads((out/"summary.json").read_text())
            self.assertEqual((summary["events"],summary["rejected"]),(1,2))

    def test_csv_parse_error_with_recoverable_next_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"bad.csv"; out=Path(tmp)/"out"
            f.write_text('timestamp,host,username,src_ip,event_type,message\n'
                         '2026-01-01T00:00:00Z,h,u,192.0.2.5,login_success,"bad"x\n'
                         '2026-01-01T00:01:00Z,h,u,192.0.2.5,login_success,ok\n',encoding="utf-8")
            p=self.run_cli(f,"--out",out)
            self.assertEqual(p.returncode,2,p.stderr)
            summary=json.loads((out/"summary.json").read_text())
            self.assertEqual((summary["events"],summary["rejected"]),(1,1))
            self.assertEqual(json.loads((out/"rejected.json").read_text())[0]["line"],2)

    def test_utf8_bom_and_invalid_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            f=Path(tmp)/"unicode.jsonl"; out=Path(tmp)/"out"
            row={"timestamp":"2026-01-01T00:00:00Z","host":"h","username":"తెలుగు","src_ip":"192.0.2.5","event_type":"login_success"}
            f.write_text(json.dumps(row,ensure_ascii=False)+"\n",encoding="utf-8-sig")
            p=self.run_cli(f,"--out",out)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertEqual(json.loads((out/"timeline.jsonl").read_text(encoding="utf-8"))["username"],"తెలుగు")
            bad=Path(tmp)/"encoding.jsonl"; bad.write_bytes(b"\xff")
            p=self.run_cli(bad,"--out",Path(tmp)/"bad-out")
            self.assertEqual(p.returncode,1)
            self.assertFalse((Path(tmp)/"bad-out").exists())
            self.assertNotIn("Traceback",p.stderr)

    def test_invalid_cli_limit(self):
        for invalid in ("0","10081","NaN"):
            p=self.run_cli(ROOT/"samples/auth.jsonl","--out","unused-output","--threshold",invalid)
            self.assertEqual(p.returncode,2)
            self.assertIn("error:",p.stderr)

    def test_cp1252_console_with_unicode_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/"తెలుగు reports"
            p=subprocess.run([sys.executable,str(ROOT/"loglens.py"),str(ROOT/"samples/auth.jsonl"),"--out",str(out)],
                             env=dict(os.environ,PYTHONIOENCODING="cp1252"),capture_output=True)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertTrue((out/"summary.json").is_file())
            self.assertIn(b"Reports:",p.stdout)

    def test_same_source_identical_rows_retained(self):
        row={"timestamp":"2026-01-01T12:00:00Z","host":"h","username":"u","src_ip":"192.0.2.5","event_type":"login_failed"}
        events=[parse_event(row,"source.jsonl",i) for i in range(1,6)]
        events+= [parse_event(row,"overlap.jsonl",i) for i in range(1,4)]
        self.assertEqual(analyze(events)[0]["count"],5)
        self.assertEqual(len(analyze(events)),1)

if __name__ == "__main__":
    unittest.main()
