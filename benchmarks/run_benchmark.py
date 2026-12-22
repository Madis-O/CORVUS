#!/usr/bin/env python3
"""CORVUS ground-truth benchmark and head-to-head comparator.

Scores CORVUS across corpus/bad/ (real chains) and corpus/fine/ (hard false-positive traps)
using Recall (TPR), Precision, FPR, F1, Youden's J (TPR - FPR), exact chain match, and wall time.
Also supports head-to-head scoring against Trivy, Kubescape, and Checkov when installed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus"
WANT_RE = re.compile(r"^#want:\s*(.*?)\s*$", re.MULTILINE)
OLD_K8S_RE = re.compile(r"^#k8s:\s*34", re.MULTILINE)


def find_corvus() -> str:
    for name in ("corvus.exe", "corvus"):
        p = ROOT / name
        if p.exists():
            return str(p)
    found = shutil.which("corvus")
    if found:
        return found
    sys.exit("corvus binary not found. run `go build -o corvus .` first")


def load_cases() -> list[dict]:
    cases = []
    for label, folder in ((True, CORPUS / "bad"), (False, CORPUS / "fine")):
        for path in sorted(folder.glob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            m = WANT_RE.search(text)
            cases.append({
                "name": path.name,
                "path": str(path),
                "positive": label,
                "want": m.group(1) if m else "",
                "old_k8s": bool(OLD_K8S_RE.search(text)),
            })
    return cases


def score_metrics(tp: int, fn: int, fp: int, tn: int) -> dict:
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * prec * tpr / (prec + tpr)) if (prec + tpr) else 0.0
    youden = tpr - fpr
    return {
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
        "tpr": round(tpr * 100, 2),
        "precision": round(prec * 100, 2),
        "fpr": round(fpr * 100, 2),
        "f1": round(f1 * 100, 2),
        "youden": round(youden * 100, 2),
    }


def run_corvus(binary: str, cases: list[dict]) -> dict:
    tp = fn = fp = tn = exact = 0
    times_ms = []
    misses = []
    with tempfile.TemporaryDirectory() as td:
        out_json = Path(td) / "out.json"
        t_start = time.perf_counter()
        for c in cases:
            if out_json.exists():
                out_json.unlink()
            cmd = [binary, "run", c["path"], "--out", str(out_json)]
            if c["old_k8s"]:
                cmd.extend(["--k8s", "1.34"])
            t0 = time.perf_counter()
            proc = subprocess.run(cmd, capture_output=True, text=True)
            dt = (time.perf_counter() - t0) * 1000.0
            times_ms.append(dt)
            if proc.returncode != 0 or not out_json.exists():
                misses.append({"case": c["name"], "error": proc.stderr.strip()})
                if c["positive"]:
                    fn += 1
                else:
                    fp += 1
                continue
            data = json.loads(out_json.read_text(encoding="utf-8"))
            chains = data.get("chains") or []
            flagged = len(chains) > 0
            if c["positive"]:
                if flagged:
                    tp += 1
                else:
                    fn += 1
                    misses.append({"case": c["name"], "kind": "FN"})
            else:
                if flagged:
                    fp += 1
                    misses.append({"case": c["name"], "kind": "FP"})
                else:
                    tn += 1

            got = "nothing"
            if chains:
                ch = chains[0]
                hops = " ".join(h["trick"] for h in ch["hops"])
                got = f"{hops} > {ch['to']}"
            if got == c["want"]:
                exact += 1
            else:
                misses.append({"case": c["name"], "want": c["want"], "got": got})
        total_s = time.perf_counter() - t_start

    m = score_metrics(tp, fn, fp, tn)
    m.update({
        "tool": "CORVUS",
        "cases": len(cases),
        "exact_match": exact,
        "total_seconds": round(total_s, 3),
        "median_ms": round(statistics.median(times_ms), 2) if times_ms else 0.0,
        "p95_ms": round(sorted(times_ms)[int(len(times_ms) * 0.95)] if times_ms else 0.0, 2),
        "misses": misses,
    })
    return m


def run_trivy(binary: str, cases: list[dict]) -> dict:
    tp = fn = fp = tn = 0
    t_start = time.perf_counter()
    for c in cases:
        proc = subprocess.run(
            [binary, "config", "--format", "json", "--severity", "HIGH,CRITICAL", "--quiet", c["path"]],
            capture_output=True, text=True,
        )
        flagged = False
        if proc.stdout.strip():
            try:
                data = json.loads(proc.stdout)
                for res in data.get("Results") or []:
                    for mis in res.get("Misconfigurations") or []:
                        if mis.get("Status") == "FAIL":
                            flagged = True
            except json.JSONDecodeError:
                pass
        if c["positive"]:
            tp += int(flagged)
            fn += int(not flagged)
        else:
            fp += int(flagged)
            tn += int(not flagged)
    m = score_metrics(tp, fn, fp, tn)
    m.update({"tool": "Trivy (HIGH/CRIT)", "cases": len(cases), "total_seconds": round(time.perf_counter() - t_start, 3)})
    return m


def run_kubescape(binary: str, cases: list[dict]) -> dict:
    tp = fn = fp = tn = 0
    t_start = time.perf_counter()
    for c in cases:
        proc = subprocess.run(
            [binary, "scan", c["path"], "--format", "json", "--severity-threshold", "high", "--logger", "error"],
            capture_output=True, text=True,
        )
        flagged = False
        if proc.stdout.strip():
            try:
                data = json.loads(proc.stdout)
                for ctrl in (data.get("summaryDetails") or {}).get("controls", {}).values():
                    if ctrl.get("status") == "failed":
                        flagged = True
            except json.JSONDecodeError:
                pass
        if c["positive"]:
            tp += int(flagged)
            fn += int(not flagged)
        else:
            fp += int(flagged)
            tn += int(not flagged)
    m = score_metrics(tp, fn, fp, tn)
    m.update({"tool": "Kubescape (HIGH+)", "cases": len(cases), "total_seconds": round(time.perf_counter() - t_start, 3)})
    return m


def print_table(results: list[dict]) -> None:
    print(f"{'Tool':<22} {'Youden J':>9} {'Recall':>8} {'FPR':>7} {'F1':>8} {'TP/FN/FP/TN':>16} {'Time':>8}")
    print("-" * 84)
    for r in results:
        counts = f"{r['tp']}/{r['fn']}/{r['fp']}/{r['tn']}"
        print(f"{r['tool']:<22} {r['youden']:>8.1f}% {r['tpr']:>7.1f}% {r['fpr']:>6.1f}% {r['f1']:>7.1f}% {counts:>16} {r['total_seconds']:>7.2f}s")


def main() -> int:
    ap = argparse.ArgumentParser(description="CORVUS ground-truth benchmark runner")
    ap.add_argument("--json", help="write benchmark results to JSON")
    ap.add_argument("--compare-tools", action="store_true", help="also score installed competitors (trivy, kubescape)")
    ap.add_argument("--compare", help="compare against an older benchmark JSON and fail on regression")
    args = ap.parse_args()

    cases = load_cases()
    if not cases:
        sys.exit("no corpus cases found")

    results = [run_corvus(find_corvus(), cases)]
    if args.compare_tools:
        for name, fn in (("trivy", run_trivy), ("kubescape", run_kubescape)):
            if bin_path := shutil.which(name):
                results.append(fn(bin_path, cases))
            else:
                print(f"[skip] {name} not installed on PATH", file=sys.stderr)

    print_table(results)
    c_res = results[0]
    print(f"\nCORVUS exact chain match: {c_res['exact_match']}/{c_res['cases']}  (median {c_res['median_ms']}ms, p95 {c_res['p95_ms']}ms per CLI run)")
    if c_res["misses"]:
        print("Misses:", json.dumps(c_res["misses"], indent=2))

    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2), encoding="utf-8")

    if args.compare:
        old = json.loads(Path(args.compare).read_text(encoding="utf-8"))
        old_j = old[0]["youden"] if isinstance(old, list) else old["youden"]
        delta = round(c_res["youden"] - old_j, 2)
        print(f"Delta vs baseline Youden's J: {delta:+.2f}%")
        if delta < 0:
            return 1
    return 0 if not c_res["misses"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
