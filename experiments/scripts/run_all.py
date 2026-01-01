#!/usr/bin/env python3
"""Run every RQ experiment and (re)build the shared ledger.

Usage:
    python3 run_all.py [--run-root DIR ...]

Order: build ledger -> RQ1 (drift) -> RQ2 (reconstruction) -> RQ3 (false
positives) -> RQ4 (discovery).  All outputs land in
/root/usenix-firmfuzz-paper/experiment_SP.  Each firmware is parsed once (the
ledger); RQ scripts consume it or the recorded ground-truth data files.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import common_execution as ce
import RQ1, RQ2, RQ3, RQ4


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-root", action="append", default=None)
    args = ap.parse_args()
    roots = [Path(p) for p in args.run_root] if args.run_root else ce.DEFAULT_RUN_ROOTS

    print("=" * 70)
    print("[ledger] parsing run tree(s):", [str(r) for r in roots])
    records = ce.build_ledger(roots)
    ce.save_ledger(records)
    print(f"[ledger] {len(records)} contracts across "
          f"{len({r.firmware for r in records})} firmware -> experiment_SP/ledger.json")

    for mod in (RQ1, RQ2, RQ3, RQ4):
        print("=" * 70)
        # RQ2 reparses the same roots; others read ground-truth data files.
        if mod is RQ2:
            import sys
            sys.argv = ["RQ2.py", "--from-ledger"]
        mod.main()
    print("=" * 70)
    print("done -> /root/usenix-firmfuzz-paper/experiment_SP")


if __name__ == "__main__":
    main()
