#!/usr/bin/env python3
"""Resumable paper-scale pipeline campaign driver.

For every firmware in the manifest it (1) produces an IDA-NO-MCP export if one is
missing, (2) runs the full FirmFuzz pipeline into an isolated output directory,
and (3) checkpoints per-firmware status.  A killed or crashed campaign is
resumed by re-invoking with the same ``--state`` file: firmware already marked
``done`` are skipped, ``failed``/``pending`` are retried.

Each firmware is one unit of work with its own output dir, so a single failure
never aborts the campaign.  Nothing here fabricates results -- it only invokes
the exporter and the pipeline and records what happened.

Layout::

    <out>/fresh_runs/<label>/            pipeline output for one firmware
    <out>/campaign_state.json            resumable checkpoint
    <exports>/<label>_export_for_ai/     IDA export (reused across resumes)

Usage::

    python3 campaign_runner.py build-manifest        # scan staged binaries
    python3 campaign_runner.py run --pilot           # 1 firmware, quick params
    python3 campaign_runner.py run                    # paper-scale, all pending
    python3 campaign_runner.py status                 # print checkpoint
"""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT = Path("/root/FirmFuzz-io-dedup")
PAPER = Path("/root/usenix-firmfuzz-paper")
RQ1_EXPORT = PAPER / "experiment/rq1_semantic_drift/FZ-2026-08-21-v1/ida_no_mcp_export"
RQ1_MANIFEST = RQ1_EXPORT / "ida_no_mcp_export_manifest.csv"
DATASET_CSV = PAPER / "dataset/firmware_vulnerability_metadata.csv"

EXPORTS_DIR = PROJECT / "fuzz_outputs/ida_no_mcp_exports"
OUT_ROOT = PAPER / "experiment_SP"
FRESH_RUNS = OUT_ROOT / "fresh_runs"
MANIFEST_PATH = OUT_ROOT / "campaign_manifest.json"
STATE_PATH = OUT_ROOT / "campaign_state.json"

EXPORT_SCRIPT = PROJECT / "start_ida_no_mcp_export.sh"
PIPELINE = PROJECT / "pipeline_runner.py"

# Paper-scale defaults (evaluation.tex batches: 30-60 contracts, 3-6 h fuzz).
PAPER_MAX_CONTRACTS = 30
PAPER_FUZZ_TIME = 10800          # 3 h per firmware
PILOT_MAX_CONTRACTS = 2
PILOT_FUZZ_TIME = 120

# Per-firmware wall-clock ceiling so a stuck export/pipeline cannot hang forever.
# The ceiling scales with contract count: reconstruction (~15-20 min/contract,
# LLM-heavy) dominates, not fuzzing, so a flat margin truncates a 60-contract
# firmware at ~11 contracts.  Budget generously per contract plus a fuzz
# allowance, so a healthy run finishes well inside the cap and only a genuine
# hang is killed.
EXPORT_TIMEOUT = 3600
PER_CONTRACT_BUDGET = 1500       # 25 min/contract wall-clock ceiling
FUZZ_ALLOWANCE_CONTRACTS = 4     # up to this many contracts reach fuzzing
PIPELINE_BASE_MARGIN = 1800


def _pipeline_timeout(max_contracts: int, fuzz_time: int) -> int:
    return (max_contracts * PER_CONTRACT_BUDGET
            + fuzz_time * FUZZ_ALLOWANCE_CONTRACTS
            + PIPELINE_BASE_MARGIN)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _slug(text: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in text).strip("_").lower()


# --------------------------------------------------------------------------- #
# Manifest
# --------------------------------------------------------------------------- #
def build_manifest() -> List[Dict[str, Any]]:
    """Scan the staged IDA-NO-MCP binaries into a campaign manifest."""
    entries: List[Dict[str, Any]] = []
    if RQ1_MANIFEST.is_file():
        for row in csv.DictReader(RQ1_MANIFEST.open()):
            tb = RQ1_EXPORT.parent.parent.parent.parent / row.get("export_binary", "") \
                if row.get("export_binary") else None
            # export_binary is repo-relative to /root/usenix-firmfuzz-paper
            eb = row.get("export_binary") or ""
            binary = (PAPER / eb) if eb else None
            if not binary or not binary.is_file():
                continue
            label = _slug(f"{row.get('benchmark_item_id','')}_{row.get('basename','')}")
            entries.append({
                "id": row.get("image_id") or label,
                "label": label,
                "benchmark_item_id": row.get("benchmark_item_id", ""),
                "target_binary": str(binary),
                "export_dir": str(EXPORTS_DIR / f"{label}_export_for_ai"),
                "source": "rq1_staged",
            })
    # Merge expansion-staged firmware (download -> extract -> stage).
    exp_manifest = OUT_ROOT / "expansion_manifest.json"
    if exp_manifest.is_file():
        for label, rec in json.loads(exp_manifest.read_text()).items():
            if not rec.get("staged"):
                continue
            entries.append({
                "id": label,
                "label": label,
                "benchmark_item_id": "",
                "target_binary": rec["target_binary"],
                "export_dir": str(EXPORTS_DIR / f"{label}_export_for_ai"),
                "source": "expansion",
                "pool": rec.get("pool", "additional"),
                "model": rec.get("model", ""),
            })

    # De-dup by label
    seen = set()
    uniq = []
    for e in entries:
        if e["label"] in seen:
            continue
        seen.add(e["label"])
        uniq.append(e)
    return uniq


def load_manifest() -> List[Dict[str, Any]]:
    if MANIFEST_PATH.is_file():
        return json.loads(MANIFEST_PATH.read_text())
    return []


def save_manifest(entries: List[Dict[str, Any]]) -> None:
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(entries, indent=2))


# --------------------------------------------------------------------------- #
# State (resumable checkpoint)
# --------------------------------------------------------------------------- #
def load_state() -> Dict[str, Any]:
    if STATE_PATH.is_file():
        return json.loads(STATE_PATH.read_text())
    return {"firmware": {}, "started": _now()}


def save_state(state: Dict[str, Any]) -> None:
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    state["updated"] = _now()
    tmp = STATE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(STATE_PATH)


def _set(state: Dict[str, Any], label: str, **fields: Any) -> None:
    rec = state["firmware"].setdefault(label, {})
    rec.update(fields)
    rec["updated"] = _now()
    save_state(state)


# --------------------------------------------------------------------------- #
# Steps
# --------------------------------------------------------------------------- #
def export_ready(export_dir: Path) -> bool:
    return (export_dir / "decompile").is_dir() and any((export_dir / "decompile").iterdir())


def run_export(entry: Dict[str, Any], log: Path) -> bool:
    export_dir = Path(entry["export_dir"])
    if export_ready(export_dir):
        return True
    export_dir.parent.mkdir(parents=True, exist_ok=True)
    with log.open("a") as fh:
        fh.write(f"\n=== IDA export {entry['label']} @ {_now()} ===\n")
        try:
            proc = subprocess.run(
                ["bash", str(EXPORT_SCRIPT), entry["target_binary"], str(export_dir)],
                cwd=str(PROJECT), stdout=fh, stderr=subprocess.STDOUT,
                timeout=EXPORT_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            fh.write("export timeout\n")
            return False
    return proc.returncode == 0 and export_ready(export_dir)


def _run_produced_contracts(out_dir: Path) -> int:
    """A pipeline run is successful for data collection when it produced
    per-contract artifacts, regardless of the process exit code: the pipeline
    exits non-zero whenever contracts are rejected at a gate (the common case --
    ~96% gate-fail in the paper), which is expected data, not a driver failure.
    Only a run that produced no parseable contract is a real failure (export or
    discovery/slicing broke)."""
    cdir = out_dir / "contracts"
    if not cdir.is_dir():
        return 0
    return sum(1 for c in cdir.iterdir()
               if c.is_dir() and c.name.startswith("contract_")
               and (c / "pipeline_state.json").is_file())


def run_pipeline(entry: Dict[str, Any], out_dir: Path, max_contracts: int,
                 fuzz_time: int, log: Path) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "python3", str(PIPELINE),
        "--ida-export-dir", entry["export_dir"],
        "--output-dir", str(out_dir),
        "--max-contracts", str(max_contracts),
        "--fuzz-time", str(fuzz_time),
        "--no-export",
        entry["target_binary"],
    ]
    rc: Optional[int] = None
    timed_out = False
    ceiling = _pipeline_timeout(max_contracts, fuzz_time)
    with log.open("a") as fh:
        fh.write(f"\n=== pipeline {entry['label']} contracts={max_contracts} "
                 f"fuzz={fuzz_time}s ceiling={ceiling}s @ {_now()} ===\n")
        fh.write("cmd: " + " ".join(cmd) + "\n")
        try:
            proc = subprocess.run(
                cmd, cwd=str(PROJECT), stdout=fh, stderr=subprocess.STDOUT,
                timeout=ceiling,
            )
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            fh.write("pipeline timeout\n")
            timed_out = True
    contracts = _run_produced_contracts(out_dir)
    # Success = artifacts produced. A non-zero rc from gate rejections is normal.
    ok = contracts > 0 and not timed_out
    return {"ok": ok, "returncode": rc, "timed_out": timed_out, "contracts": contracts}


def run_campaign(pilot: bool, max_contracts: int, fuzz_time: int,
                 only: Optional[List[str]], retry_failed: bool) -> None:
    manifest = load_manifest()
    if not manifest:
        manifest = build_manifest()
        save_manifest(manifest)
    state = load_state()
    FRESH_RUNS.mkdir(parents=True, exist_ok=True)

    pending = []
    for entry in manifest:
        label = entry["label"]
        if only and label not in only and entry["id"] not in only:
            continue
        st = state["firmware"].get(label, {}).get("status")
        if st == "done":
            continue
        if st == "failed" and not retry_failed and not pilot:
            continue
        pending.append(entry)

    if pilot:
        pending = pending[:1]

    print(f"campaign: {len(pending)} firmware to run "
          f"(contracts={max_contracts}, fuzz={fuzz_time}s, pilot={pilot})")
    for i, entry in enumerate(pending, 1):
        label = entry["label"]
        out_dir = FRESH_RUNS / label
        log = FRESH_RUNS / f"{label}.log"
        print(f"[{i}/{len(pending)}] {label} -> exporting")
        _set(state, label, status="exporting", output_dir=str(out_dir),
             export_dir=entry["export_dir"])
        t0 = time.time()
        if not run_export(entry, log):
            _set(state, label, status="failed", stage="export",
                 seconds=round(time.time() - t0, 1))
            print(f"[{i}/{len(pending)}] {label}: export FAILED (see {log})")
            continue
        print(f"[{i}/{len(pending)}] {label} -> pipeline")
        _set(state, label, status="running", stage="pipeline")
        res = run_pipeline(entry, out_dir, max_contracts, fuzz_time, log)
        dt = round(time.time() - t0, 1)
        _set(state, label, status="done" if res["ok"] else "failed",
             stage="pipeline", seconds=dt, ok=res["ok"],
             returncode=res["returncode"], contracts=res["contracts"],
             timed_out=res["timed_out"])
        print(f"[{i}/{len(pending)}] {label}: {'DONE' if res['ok'] else 'FAILED'} "
              f"in {dt}s (contracts={res['contracts']}, rc={res['returncode']})")
    print_status(state)


def print_status(state: Optional[Dict[str, Any]] = None) -> None:
    state = state or load_state()
    fw = state.get("firmware", {})
    by_status: Dict[str, int] = {}
    for label, rec in fw.items():
        by_status[rec.get("status", "?")] = by_status.get(rec.get("status", "?"), 0) + 1
    print("campaign status:", dict(sorted(by_status.items())))
    for label, rec in sorted(fw.items()):
        print(f"  {label:<28s} {rec.get('status','?'):<10s} "
              f"{rec.get('seconds','')}s  {rec.get('stage','')}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    ap_bm = sub.add_parser("build-manifest")
    ap_bm.add_argument("--print", action="store_true")

    ap_run = sub.add_parser("run")
    ap_run.add_argument("--pilot", action="store_true")
    ap_run.add_argument("--max-contracts", type=int, default=None)
    ap_run.add_argument("--fuzz-time", type=int, default=None)
    ap_run.add_argument("--only", action="append", default=None,
                        help="Run only these labels/ids (repeatable).")
    ap_run.add_argument("--retry-failed", action="store_true")
    ap_run.add_argument("--state", default=None,
                        help="Checkpoint file for this lane (default: campaign_state.json). "
                             "Give each parallel lane its own file to avoid write races.")

    ap_status = sub.add_parser("status")
    ap_status.add_argument("--state", default=None)

    args = ap.parse_args()
    if getattr(args, "state", None):
        global STATE_PATH
        STATE_PATH = Path(args.state)
    if args.cmd == "build-manifest":
        entries = build_manifest()
        save_manifest(entries)
        print(f"manifest: {len(entries)} firmware -> {MANIFEST_PATH}")
        if args.print:
            for e in entries:
                print(f"  {e['label']:<28s} {e['target_binary']}")
    elif args.cmd == "run":
        pilot = args.pilot
        mc = args.max_contracts or (PILOT_MAX_CONTRACTS if pilot else PAPER_MAX_CONTRACTS)
        ft = args.fuzz_time if args.fuzz_time is not None else (PILOT_FUZZ_TIME if pilot else PAPER_FUZZ_TIME)
        run_campaign(pilot, mc, ft, args.only, args.retry_failed)
    elif args.cmd == "status":
        print_status()


if __name__ == "__main__":
    main()
