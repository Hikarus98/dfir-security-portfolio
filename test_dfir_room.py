import json
from pathlib import Path
import tempfile
import unittest
from dfir_room import ROOT, run_analysis

class RoomTests(unittest.TestCase):
    def test_four_engines_in_one_case(self):
        with tempfile.TemporaryDirectory() as d:
            case = Path(d)
            evidence = ROOT / "EvidenceSeal/sample/evidence"
            summary, first, _, _ = run_analysis("Integrity · create", [evidence], case)
            self.assertEqual(summary["exit_code"], 0)
            summary, second, _, _ = run_analysis("Integrity · verify", [evidence], case, manifest=first/"manifest.json")
            self.assertEqual(summary["exit_code"], 0)
            summary, third, _, _ = run_analysis("Event timeline", [ROOT/"LogLens/samples/auth.jsonl",ROOT/"LogLens/samples/system.csv"],case)
            self.assertEqual(summary["exit_code"],0)
            self.assertTrue((third/"timeline/summary.json").is_file())
            for mode, path in [("Email triage","PhishLens/samples/suspicious.eml"),("Router review","WiFiShield/samples/legacy-router.json")]:
                summary,folder,output,_ = run_analysis(mode,[ROOT/path],case)
                self.assertEqual(summary["exit_code"],0)
                self.assertIsInstance(json.loads(output),dict)
                self.assertTrue((folder/"analysis.json").is_file())
            self.assertEqual(len(list(case.iterdir())),5)
    def test_case_cannot_be_inside_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            evidence=Path(d)/"evidence"
            evidence.mkdir()
            with self.assertRaises(ValueError):
                run_analysis("Integrity · create",[evidence],evidence)
            self.assertEqual(list(evidence.iterdir()),[])
    def test_missing_inputs_and_manifest_fail(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                run_analysis("Email triage",[],d)
            with self.assertRaises(ValueError):
                run_analysis("Integrity · verify",[d],str(Path(d).parent))
    def test_invalid_email_is_not_success(self):
        with tempfile.TemporaryDirectory() as d:
            source=Path(d)/"source"
            source.mkdir()
            summary,folder,_,_ = run_analysis("Email triage",[source],d)
            self.assertNotEqual(summary["exit_code"],0)
            self.assertEqual(summary["status"],"Failed or incomplete")

if __name__=="__main__":
    unittest.main()
