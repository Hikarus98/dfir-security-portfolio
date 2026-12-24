"""Run all offline portfolio test suites on the included synthetic fixtures."""
from pathlib import Path
import subprocess, sys
ROOT=Path(__file__).resolve().parent
suites={"EvidenceSeal": ["discover","-s","."], "LogLens":["discover","-s","."], "PhishLens":["discover","-s","tests"], "WiFiShield":["discover","-s","tests"]}
suites["Cross-tool integration"] = ["discover", "-s", ".", "-p", "test_*.py"]
failed=[]
for name,args in suites.items():
    print(f"\n== {name} ==",flush=True)
    if subprocess.run([sys.executable,"-m","unittest",*args,"-v"],cwd=ROOT if name=="Cross-tool integration" else ROOT/name).returncode:
        failed.append(name)
print("Failed suites: "+", ".join(failed) if failed else "All test suites passed.")
raise SystemExit(bool(failed))
