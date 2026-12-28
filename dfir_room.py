"""Offline desktop investigation workspace for the four portfolio analysis engines."""
from __future__ import annotations
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import uuid

ROOT = Path(__file__).resolve().parent
TOOLS = {
    "Integrity · create": ("EvidenceSeal", "evidence_seal.py"),
    "Integrity · verify": ("EvidenceSeal", "evidence_seal.py"),
    "Event timeline": ("LogLens", "loglens.py"),
    "Email triage": ("PhishLens", "phishlens.py"),
    "Router review": ("WiFiShield", "wifishield.py"),
}
DESCRIPTIONS = {
    "Integrity · create": "Hash an authorized evidence copy. The manifest is written in the case folder, not the evidence folder.",
    "Integrity · verify": "Compare an evidence copy against a trusted existing manifest. A match does not authenticate the manifest.",
    "Event timeline": "Normalize CSV/JSONL exports and identify authentication patterns for analyst review.",
    "Email triage": "Review a saved .eml without opening links or extracting attachments.",
    "Router review": "Review owner-supplied JSON metadata only. Never provide passwords or router backups.",
}


def run_analysis(tool, inputs, case_dir, *, manifest=None, timeout=300):
    """Run one audited engine in a fresh case result directory; retain partial/failure status."""
    if tool not in TOOLS:
        raise ValueError("Unknown analysis mode")
    inputs = [Path(p).absolute() for p in inputs]
    if not inputs or (tool != "Event timeline" and len(inputs) != 1):
        raise ValueError("Choose the required input files or evidence folder")
    if any(not p.exists() for p in inputs):
        raise ValueError("Input does not exist")
    case = Path(case_dir).resolve()
    if not case.is_dir():
        raise ValueError("Choose an existing case output folder")
    # Never write anywhere in the evidence input, including through a symlink.
    if tool.startswith("Integrity") and (not inputs[0].is_dir() or case.is_relative_to(inputs[0].resolve())):
        raise ValueError("Case output must be outside the evidence directory")
    if tool == "Integrity · verify" and (not manifest or not Path(manifest).is_file()):
        raise ValueError("Choose a trusted manifest file")
    result_dir = case / (dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:12])
    result_dir.mkdir(mode=0o700)
    engine, filename = TOOLS[tool]
    command = [sys.executable, str(ROOT / engine / filename)]
    if tool == "Integrity · create":
        command += ["create", str(inputs[0]), str(result_dir / "manifest.json")]
    elif tool == "Integrity · verify":
        command += ["verify", str(inputs[0]), str(Path(manifest).absolute())]
    elif tool == "Event timeline":
        command += [str(p) for p in inputs] + ["--out", str(result_dir / "timeline")]
    else:
        command += [str(inputs[0])]
        if tool == "Router review":
            command += ["--json"]
    try:
        proc = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=timeout, shell=False,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        code, output, error = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        code, output, error = -1, "", "Analysis timed out; any engine output may be incomplete."
    except OSError:
        code, output, error = -1, "", "Could not start the analysis engine."
    if code == 0:
        status = "Completed"
    elif tool == "Integrity · verify" and code == 1:
        status = "Differences detected"
    elif tool == "Event timeline" and code == 2 and (result_dir / "timeline" / "summary.json").exists():
        status = "Partial — rejected records; inspect report"
    else:
        status = "Failed or incomplete"
    summary = {"mode": tool, "status": status, "exit_code": code,
               "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
               "notice": "Offline triage only; not a certified forensic acquisition or chain-of-custody system."}
    (result_dir / "analysis.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if output:
        (result_dir / "output.txt").write_text(output, encoding="utf-8")
    if error:
        (result_dir / "error.txt").write_text(error, encoding="utf-8")
    return summary, result_dir, output, error


def main():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    root = tk.Tk()
    root.title("DFIR Room | Offline investigation workspace")
    root.geometry("1120x740")
    root.minsize(880, 600)
    root.configure(bg="#101827")
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TButton", padding=(12, 9), font=("Segoe UI", 10))
    style.configure("TCombobox", padding=6)
    style.configure("Run.TButton", background="#34d399", foreground="#071b16", font=("Segoe UI", 11, "bold"))
    style.map("Run.TButton", background=[("active", "#6ee7b7"), ("disabled", "#69788a")])
    header = tk.Frame(root, bg="#101827", padx=25, pady=20)
    header.pack(fill="x")
    tk.Label(header, text="DFIR ROOM", font=("Segoe UI", 26, "bold"), fg="#f1f5f9", bg="#101827").pack(anchor="w")
    tk.Label(header, text="CASE WORKSPACE   /   OFFLINE · READ-ONLY ANALYSIS · HUMAN REVIEW", font=("Segoe UI", 10),
             fg="#71e7c2", bg="#101827").pack(anchor="w")
    body = tk.Frame(root, bg="#101827", padx=25, pady=5)
    body.pack(fill="both", expand=True)
    side = tk.Frame(body, bg="#1c293a", padx=16, pady=20, width=210)
    side.pack(side="left", fill="y", padx=(0, 14))
    panel = tk.Frame(body, bg="#1c293a", padx=20, pady=16)
    panel.pack(side="left", fill="both", expand=True)
    mode = tk.StringVar(value=next(iter(TOOLS)))
    case_path = tk.StringVar(value="")
    chosen = tk.StringVar(value="No input selected")
    manifest_path = tk.StringVar(value="")
    desc = tk.StringVar()
    status = tk.StringVar(value="Ready. Choose a case folder and an analysis mode.")
    selected = []
    busy = False
    tk.Label(side, text="ANALYSIS MODULES", bg="#1c293a", fg="#a7b7ca", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 12))
    buttons = []
    def pick_mode(name):
        if busy:
            return
        mode.set(name)
        selected.clear()
        chosen.set("No input selected")
        manifest_path.set("")
        desc.set(DESCRIPTIONS[name])
        manifest_button.configure(state="normal" if name == "Integrity · verify" else "disabled")
        for n, b in buttons:
            b.configure(bg="#28504d" if n == name else "#23374c")
    for name in TOOLS:
        b = tk.Button(side, text=name, command=lambda n=name: pick_mode(n), bg="#23374c", fg="#e8f0f9",
                      activebackground="#28504d", activeforeground="white", relief="flat", anchor="w",
                      padx=12, pady=10, font=("Segoe UI", 11))
        b.pack(fill="x", pady=3)
        buttons.append((name,b))
    tk.Label(side, text="Private local reports\nNo cloud or network\nNo source-evidence writes", justify="left",
             bg="#1c293a", fg="#a7b7ca", font=("Segoe UI", 10), pady=18).pack(anchor="w", side="bottom")
    def label(text, variable=None, size=10, fg="#d9e3ee"):
        return tk.Label(panel, text=text, textvariable=variable, bg="#1c293a", fg=fg, font=("Segoe UI", size),
                        anchor="w", justify="left", wraplength=690)
    label("", mode, 20, "#f1f5f9").pack(fill="x")
    label("", desc).pack(fill="x", pady=(0, 15))
    def choose_case():
        p = filedialog.askdirectory(title="Choose a separate case output folder")
        if p:
            case_path.set(p)
    def choose_input():
        if mode.get().startswith("Integrity"):
            p = filedialog.askdirectory(title="Choose authorized evidence copy")
            files = [p] if p else []
        elif mode.get() == "Event timeline":
            files = list(filedialog.askopenfilenames(filetypes=[("Normalized logs", "*.csv *.jsonl"), ("All files", "*")]))
        else:
            ext = "*.eml" if mode.get() == "Email triage" else "*.json"
            p = filedialog.askopenfilename(filetypes=[("Input", ext)])
            files = [p] if p else []
        if files:
            selected[:] = files
            chosen.set("; ".join(files))
    def choose_manifest():
        p = filedialog.askopenfilename(filetypes=[("JSON manifest", "*.json")])
        if p:
            manifest_path.set(p)
    case_button = ttk.Button(panel, text="1  Choose case output folder", command=choose_case)
    case_button.pack(anchor="w")
    label("", case_path).pack(fill="x", pady=(0, 8))
    input_button = ttk.Button(panel, text="2  Choose source input", command=choose_input)
    input_button.pack(anchor="w")
    label("", chosen).pack(fill="x", pady=(0, 8))
    manifest_button = ttk.Button(panel, text="Choose trusted manifest (verify only)", command=choose_manifest)
    manifest_button.pack(anchor="w")
    label("", manifest_path).pack(fill="x")
    label("", status, 10, "#71e7c2").pack(fill="x", pady=(8, 4))
    result = tk.Text(panel, bg="#101827", fg="#e8f0f9", insertbackground="white", wrap="word",
                     font=("Consolas", 10), relief="flat", padx=12, pady=12, state="disabled")
    def show(text):
        result.configure(state="normal")
        result.delete("1.0", "end")
        result.insert("1.0", text)
        result.configure(state="disabled")
    def finish(summary=None, output_dir=None, output="", error=""):
        nonlocal busy
        busy = False
        for b in (case_button,input_button,run_button):
            b.configure(state="normal")
        manifest_button.configure(state="normal" if mode.get() == "Integrity · verify" else "disabled")
        status.set(summary["status"] if summary else "Input error")
        show((f"Report folder: {output_dir}\n\n" if output_dir else "") + output + ("\n" + error if error else ""))
    def run():
        nonlocal busy
        if not case_path.get() or not selected:
            messagebox.showwarning("Choose inputs", "Select a case folder and source input first.")
            return
        if not messagebox.askyesno("Authorization", "I have permission to inspect these inputs and will use static copies. Continue?"):
            return
        args = mode.get(), list(selected), case_path.get()
        manifest = manifest_path.get()
        busy = True
        for b in (case_button,input_button,manifest_button,run_button):
            b.configure(state="disabled")
        status.set("Analyzing… Please wait.")
        show("Running offline analysis. No network requests.")
        def worker():
            try:
                report = run_analysis(*args, manifest=manifest)
                root.after(0, lambda: finish(*report))
            except (ValueError,OSError) as exc:
                msg = str(exc)
                root.after(0, lambda: finish(error=msg))
        threading.Thread(target=worker, daemon=True).start()
    run_button = ttk.Button(panel, text="3  Run analysis", command=run, style="Run.TButton")
    run_button.pack(anchor="w", pady=8)
    result.pack(fill="both", expand=True)
    pick_mode(mode.get())
    root.mainloop()

if __name__ == "__main__":
    main()
