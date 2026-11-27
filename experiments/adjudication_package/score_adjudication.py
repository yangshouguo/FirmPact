#!/usr/bin/env python3
"""Compute RQ3/RQ4 from the filled adjudication CSV. Usage: score_adjudication.py <csv>"""
import csv, sys
from collections import Counter
rows=list(csv.DictReader(open(sys.argv[1] if len(sys.argv)>1 else "adjudication_candidates.csv")))
done=[r for r in rows if (r.get("verdict") or "").strip()]
v=Counter(r["verdict"].strip() for r in done)
conf=v.get("confirmed",0); fp=v.get("false_positive",0); nv=v.get("non_vuln",0); reviewed=len(done)
print(f"adjudicated {reviewed}/{len(rows)} candidates")
print("== RQ3 (pipeline false positives) ==")
if reviewed:
    acr=100*(fp+nv)/reviewed; fpr=100*fp/(conf+fp) if (conf+fp) else 0
    print(f"  confirmed={conf} FP={fp} non_vuln={nv}  ACR={acr:.1f}%  FPR={fpr:.1f}%")
    print("  FP cause:",dict(Counter((r.get("fp_cause") or "").strip() for r in done if r["verdict"].strip()=="false_positive")))
print("== RQ4 (discovery) ==")
cf=[r for r in done if r["verdict"].strip()=="confirmed"]
print(f"  confirmed findings={len(cf)}")
print("  class split:",dict(Counter((r.get("finding_class") or "?").strip() for r in cf)))
has=lambda r:bool((r.get("cve_id") or "").strip())
print("  public status: exact_cve=%d  0day(blank cve)=%d"%(sum(has(r) for r in cf),sum(not has(r) for r in cf)))
print("  images with >=1 confirmed:",len({r["firmware"] for r in cf}))
tte=sorted(float(r["elapsed_seconds_TTE"]) for r in cf if (r.get("elapsed_seconds_TTE") or "").strip())
if tte: print("  TTE median(s):",tte[len(tte)//2])
