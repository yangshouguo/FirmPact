#!/usr/bin/env python3
"""Recompute the four RQ summaries from recorded data."""
from __future__ import annotations

import argparse
from pathlib import Path

import common_execution as ce
import RQ1, RQ2, RQ3, RQ4


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", type=Path, default=RQ2.OUT_DIR)
    ap.add_argument("--run-root", type=Path, action="append",
                    help="Build the RQ2 ledger from archived run trees (repeatable).")
    args = ap.parse_args()
    output_args = ["--out-dir", str(args.out_dir)]
    ledger_args = []
    if args.run_root:
        records = ce.build_ledger(args.run_root)
        ce.save_ledger(records, args.out_dir)
        ledger_args = ["--ledger-dir", str(args.out_dir)]

    RQ1.main(output_args)
    RQ2.main(output_args + ledger_args)
    RQ3.main(output_args)
    RQ4.main(output_args + ["--summary-only"])


if __name__ == "__main__":
    main()
