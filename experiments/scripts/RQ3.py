#!/usr/bin/env python3
"""RQ3 -- Pipeline-introduced false positives (evaluation.tex Table tab:rq3-artifact-crashes).

ACR = (FP + non-vuln records) / manually reviewed records
FPR = false-positive candidates / (confirmed + false-positive candidates)

The adjudication is a completed manual review; its per-record verdicts live in
data/rq3_review.json (traceable to 最终汇总.md / 分歧仲裁.md / evaluation.tex).
This script recomputes ACR/FPR and the FirmFuzz-vs-Decompiler-C comparison from
that ground truth.  The per-record list is re-tallied so the config-level
summary is verified against it, not just transcribed.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE / "data" / "rq3_review.json"
OUT_DIR = HERE.parent / "recomputed"


def _metrics(reviewed: int, confirmed: int, fp: int, non_vuln: int) -> dict:
    acr_den = reviewed
    acr = round(100.0 * (fp + non_vuln) / acr_den, 1) if acr_den else 0.0
    fpr_den = confirmed + fp
    fpr = round(100.0 * fp / fpr_den, 1) if fpr_den else 0.0
    manual_reject = round(100.0 * (fp + non_vuln) / reviewed, 1) if reviewed else 0.0
    return {"reviewed": reviewed, "confirmed": confirmed, "false_positive": fp,
            "non_vuln": non_vuln, "ACR_pct": acr, "FPR_pct": fpr,
            "manual_reject_pct": manual_reject}


def compute_rq3(data: dict) -> dict:
    # Re-tally the per-record ground truth to verify the FirmFuzz config totals.
    tally = Counter(r["verdict"] for r in data["records"])
    reviewed_records = len(data["records"])
    fp_causes = Counter(r.get("cause") for r in data["records"]
                        if r["verdict"] == "false_positive")

    configs = {}
    for name, cfg in data["configurations"].items():
        m = _metrics(cfg["reviewed"], cfg["confirmed"], cfg["false_positive"], cfg["non_vuln"])
        configs[name] = m

    verify = {
        "record_count": reviewed_records,
        "per_verdict": dict(tally),
        "fp_cause_breakdown": {k: v for k, v in fp_causes.items() if k},
        "matches_firmfuzz_config": (
            reviewed_records == data["configurations"]["FirmFuzz"]["reviewed"]
            and tally.get("confirmed", 0) == data["configurations"]["FirmFuzz"]["confirmed"]
            and tally.get("false_positive", 0) == data["configurations"]["FirmFuzz"]["false_positive"]
            and tally.get("non_vuln", 0) == data["configurations"]["FirmFuzz"]["non_vuln"]
        ),
    }
    return {"configurations": configs, "verification": verify,
            "fp_cause_breakdown_paper": data["configurations"]["FirmFuzz"].get("fp_cause_breakdown", {})}


def to_latex(result: dict) -> str:
    lines = [
        r"% RQ3 manual review of adjudicable crash records -- paper_experiments/RQ3.py",
        r"\begin{tabular}{p{0.31\columnwidth}rrrr}",
        r"\toprule",
        r"\textbf{Configuration} & \textbf{Reviewed} & \textbf{Confirmed} & "
        r"\textbf{FP} & \textbf{Non-vuln.} \\",
        r"\midrule",
    ]
    for name in ("FirmFuzz", "Decompiler-C"):
        m = result["configurations"][name]
        label = r"\system" if name == "FirmFuzz" else name
        lines.append(f"{label} & {m['reviewed']} & {m['confirmed']} & "
                     f"{m['false_positive']} & {m['non_vuln']} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Recompute RQ3 from the recorded review.")
    parser.add_argument("--out-dir", type=Path, default=OUT_DIR)
    out_dir = parser.parse_args(argv).out_dir

    data = json.loads(DATA.read_text(encoding="utf-8"))
    result = compute_rq3(data)
    result["provenance"] = data.get("_provenance", {})
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "RQ3_results.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out_dir / "RQ3_table.tex").write_text(to_latex(result), encoding="utf-8")

    print("RQ3 false positives introduced")
    for name, m in result["configurations"].items():
        print(f"  {name:<14s} reviewed={m['reviewed']} confirmed={m['confirmed']} "
              f"FP={m['false_positive']} non-vuln={m['non_vuln']}  "
              f"ACR={m['ACR_pct']}%  FPR={m['FPR_pct']}%  manual-reject={m['manual_reject_pct']}%")
    v = result["verification"]
    print(f"  per-record re-tally: {v['per_verdict']}  matches FirmFuzz config: {v['matches_firmfuzz_config']}")
    print(f"  FP cause (per-record): {v['fp_cause_breakdown']}  (paper: {result['fp_cause_breakdown_paper']})")
    print(f"saved: {out_dir/'RQ3_results.json'}  and  {out_dir/'RQ3_table.tex'}")


if __name__ == "__main__":
    main()
