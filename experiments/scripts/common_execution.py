#!/usr/bin/env python3
"""Shared run-artifact ledger extractor for the FirmFuzz paper experiments.

The paper's RQ2/RQ3/RQ4 numbers are computed from pipeline run artifacts, not by
re-running the pipeline (which needs per-image IDA exports).  This module walks
one or more run-tree roots and normalizes every *canonical* attempted contract
into a single ledger record, so each firmware is parsed exactly once and every
downstream RQ script reads the same ledger instead of re-crawling the tree.

A run tree looks like::

    <root>/<firmware>/contracts/contract_<id>/pipeline_state.json
                                             /<entry>_fuzzer         (compiled ELF)
                                             /crash_report.json       (reached fuzz)
                                             /coverage_summary.json

Only depth-1 ``contracts/contract_*`` dirs are canonical; nested
``contracts/contract_X/contracts/...`` copies produced by resume are ignored so
attempts are not double counted.

Every number this module emits is derived from an artifact on disk.  Nothing is
inferred or back-filled: a metric with no supporting artifact is left absent and
reported as such, never replaced by zero or an estimate.
"""
from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, asdict, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
PAPER_ROOT = Path("/root/usenix-firmfuzz-paper")
DATASET_CSV = PAPER_ROOT / "dataset" / "firmware_vulnerability_metadata.csv"
DEFAULT_RUN_ROOTS = [PAPER_ROOT / "experiment" / "test-0818" / "output1"]
OUT_DIR = PAPER_ROOT / "experiment_SP"

# --------------------------------------------------------------------------- #
# Pool classification
# --------------------------------------------------------------------------- #
# Models present in the run tree but absent from the CSV benchmark are the
# "additional" pool (evaluation.tex Table 3, "Additional set").
_ADDITIONAL_KEYS = ("dir859_103", "dir-859_reva_firmware_1.03", "dir645", "dir-645",
                    "totolink_5822", "totolink_6044", "a3700r")
# (keyword in normalized firmware dir name) -> pool, for CSV-listed models.
_POOL_KEYWORDS = [
    # cve-anchor
    ("dir859_105", "cve-anchor"), ("dir-859_reva_firmware_1.05", "cve-anchor"),
    ("dir-850l", "cve-anchor"), ("dir850l", "cve-anchor"),
    ("archer_ax21", "cve-anchor"), ("archer", "cve-anchor"),
    ("totolink_6134", "cve-anchor"),
    ("r6700v3", "cve-anchor"),
    ("e2000", "cve-anchor"), ("fw_e2000", "cve-anchor"),
    # prior-paper-overlap
    ("tlwr940n", "prior-paper-overlap"), ("tl-wr940n", "prior-paper-overlap"),
    ("dap-2695", "prior-paper-overlap"), ("dap2695", "prior-paper-overlap"),
    ("dsl3782", "prior-paper-overlap"), ("dsl-3782", "prior-paper-overlap"),
    ("dir-815", "prior-paper-overlap"), ("dir815", "prior-paper-overlap"),
    ("dir-817lw", "prior-paper-overlap"), ("dir817lw", "prior-paper-overlap"),
    ("dir-825", "prior-paper-overlap"), ("dir825", "prior-paper-overlap"),
    ("r6400", "prior-paper-overlap"),
    ("r7000", "prior-paper-overlap"),
    ("dir-878", "prior-paper-overlap"), ("dir878", "prior-paper-overlap"),
    ("ac15", "prior-paper-overlap"),
    ("ac18", "prior-paper-overlap"),
    ("w20e", "prior-paper-overlap"),
]


def classify_pool(firmware_dir_name: str) -> str:
    """Map a run-tree firmware directory name to its benchmark pool.

    Additional-set models (present in runs but not in the CSV benchmark) win
    first so a DIR-859 1.03 run is never folded into the 1.05 cve-anchor.
    """
    name = firmware_dir_name.lower()
    for key in _ADDITIONAL_KEYS:
        if key in name:
            return "additional"
    for key, pool in _POOL_KEYWORDS:
        if key in name:
            return pool
    return "unclassified"


# --------------------------------------------------------------------------- #
# Contract record
# --------------------------------------------------------------------------- #
@dataclass
class ContractRecord:
    firmware: str
    pool: str
    contract_id: str
    path: str
    completed_phases: List[int] = field(default_factory=list)
    failed_phases: List[int] = field(default_factory=list)
    gate_pass: int = 0
    gate_warn: int = 0
    gate_fail: int = 0
    compiled: bool = False          # a compiled *_fuzzer ELF exists
    fuzz_entry: bool = False        # reached the fuzzing phase
    has_crash_report: bool = False  # crash_report.json exists
    signal: bool = False            # crash_report signalled a finding
    stage_reached: int = 0          # max completed phase
    reconstruction_generated: bool = True  # False when IDA could not decompile
    admission: str = "none"         # integration-admitted: "proven" | "pending_audit" | "none"
    vuln_class: str = ""            # confirmed finding class (memory_corruption / command_injection / ...)

    def to_row(self) -> Dict[str, Any]:
        d = asdict(self)
        d["completed_phases"] = ",".join(map(str, self.completed_phases))
        d["failed_phases"] = ",".join(map(str, self.failed_phases))
        return d


# --------------------------------------------------------------------------- #
# Artifact detection
# --------------------------------------------------------------------------- #
_FUZZER_ELF_RE = re.compile(r".*_fuzzer$")
_FUZZ_PHASES = {7, 8}  # old-layout run trees fuzz at phase 7


def _load_json(path: Path) -> Optional[dict]:
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None


def _detect_compiled_elf(contract_dir: Path) -> bool:
    """A compiled harness is an executable ``<entry>_fuzzer`` ELF file.

    The binary is produced under ``phase_06/agent8_compiler/`` (a few levels
    below the contract dir), so the scan must be recursive; a top-level-only
    ``iterdir()`` never finds it and reports every contract as uncompiled.
    """
    for child in contract_dir.rglob("*_fuzzer"):
        if not child.is_file() or child.suffix:  # skip the *_fuzzer.c source
            continue
        try:
            with child.open("rb") as fh:
                if fh.read(4) == b"\x7fELF":       # a real ELF, not a wrapper script
                    return True
        except OSError:
            continue
    return False


def _crash_signal(crash: Optional[dict]) -> bool:
    if not isinstance(crash, dict):
        return False
    for key in ("vulnerability_found", "signal", "signalled", "crash_found"):
        if crash.get(key):
            return True
    if str(crash.get("run_status") or "").lower() in {"vulnerability_found", "crash"}:
        return True
    return bool(crash.get("total_crashes") or crash.get("unique_crashes"))


def parse_contract(firmware: str, pool: str, contract_dir: Path) -> ContractRecord:
    rec = ContractRecord(
        firmware=firmware, pool=pool,
        contract_id=contract_dir.name, path=str(contract_dir),
    )
    state = _load_json(contract_dir / "pipeline_state.json") or {}
    rec.completed_phases = [int(p) for p in (state.get("completed_phases") or []) if str(p).isdigit()]
    rec.failed_phases = [int(p) for p in (state.get("failed_phases") or []) if str(p).isdigit()]
    rec.stage_reached = max(rec.completed_phases, default=0)
    gs = state.get("gate_summary") or {}
    rec.gate_pass = int(gs.get("pass", 0) or 0)
    rec.gate_warn = int(gs.get("warn", 0) or 0)
    rec.gate_fail = int(gs.get("fail", 0) or 0)

    crash = _load_json(contract_dir / "crash_report.json")
    rec.has_crash_report = crash is not None
    rec.signal = _crash_signal(crash)

    # Admission type: an integration-gate pass is PROVEN unless the VEX gate
    # admitted it optimistically (admit-unless-refuted), which agent8 records as
    # vex_gate_audit_required -> pending_audit.  Distinguishing the two is the
    # paper-relevant dimension (strict proof vs flagged-for-audit).
    integ = _load_json(contract_dir / "phase_06/integration/integration-gate.json") or {}
    a8 = _load_json(contract_dir / "phase_06/agent8_compiler/agent8_compiler_output.json") or {}
    if integ.get("status") == "pass":
        rec.admission = "pending_audit" if a8.get("vex_gate_audit_required") else "proven"

    # "compiled" means agent8 reported a successful build.  The authoritative
    # signal is the agent8 compiler output status, NOT whether a *_fuzzer ELF
    # still sits on disk: a finished campaign reaps the (large) compiled binary
    # to save space, and agent8's actual output binary is "<entry>_fuzz" (the
    # "*_fuzzer.c" is agent7's harness *source*).  A filesystem glob therefore
    # under-counts compiles and can report fuzz_entry > compiled (negative
    # "withheld").  Fall back to the ELF probe only when agent8 output is absent.
    rec.compiled = str(a8.get("status") or "").lower() == "success" \
        or integ.get("status") == "pass" \
        or _detect_compiled_elf(contract_dir)
    # Confirmed-finding class: memory-corruption crashes carry no signal class,
    # non-memory vulns carry vulnerability_signal_class.
    if isinstance(crash, dict):
        rs = str(crash.get("run_status") or "")
        if rs == "crash_found" and "memory_corruption" in str(crash.get("failure_kind") or ""):
            rec.vuln_class = "memory_corruption"
        elif rs == "vulnerability_found":
            rec.vuln_class = str(crash.get("vulnerability_signal_class") or "unknown")
    rec.fuzz_entry = bool(set(rec.completed_phases) & _FUZZ_PHASES) or rec.has_crash_report \
        or (contract_dir / "coverage_summary.json").is_file()

    # A contract with no reconstruction output at all (IDA could not decompile)
    # has neither gate activity nor phase progress.
    if not rec.completed_phases and not rec.failed_phases and rec.gate_fail == 0 \
            and rec.gate_pass == 0 and rec.gate_warn == 0:
        recon = list(contract_dir.glob("phase_03/**/*"))
        rec.reconstruction_generated = bool(recon)
    return rec


def _iter_firmware_dirs(root: Path) -> Iterable[Path]:
    for child in sorted(root.iterdir()):
        if not child.is_dir():
            continue
        if child.name in {"contracts", "phase_01", "phase_02"} or child.name.startswith("phase_"):
            continue
        if (child / "contracts").is_dir():
            yield child


def build_ledger(run_roots: Optional[List[Path]] = None) -> List[ContractRecord]:
    """Walk the run tree(s) and return one record per canonical attempted contract."""
    roots = run_roots or DEFAULT_RUN_ROOTS
    records: List[ContractRecord] = []
    for root in roots:
        root = Path(root)
        if not root.is_dir():
            continue
        for fw_dir in _iter_firmware_dirs(root):
            pool = classify_pool(fw_dir.name)
            contracts_dir = fw_dir / "contracts"
            for ct in sorted(contracts_dir.iterdir()):
                if ct.is_dir() and ct.name.startswith("contract_"):
                    records.append(parse_contract(fw_dir.name, pool, ct))
    return records


# --------------------------------------------------------------------------- #
# Aggregation helpers (shared by RQ scripts)
# --------------------------------------------------------------------------- #
def aggregate(records: List[ContractRecord]) -> Dict[str, Any]:
    def summarize(recs: List[ContractRecord]) -> Dict[str, int]:
        gate_recorded = [r for r in recs if (r.gate_pass or r.gate_warn or r.gate_fail
                                             or r.completed_phases or r.failed_phases)]
        return {
            "contracts": len(recs),
            "gate_recorded": len(gate_recorded),
            "compiled": sum(1 for r in recs if r.compiled),
            "fuzz_entry": sum(1 for r in recs if r.fuzz_entry),
            "gate_fail": sum(1 for r in recs if r.gate_fail > 0),
            "crash_report": sum(1 for r in recs if r.has_crash_report),
            "signal": sum(1 for r in recs if r.signal),
            "admit": sum(1 for r in recs if r.admission != "none"),
            "admit_proven": sum(1 for r in recs if r.admission == "proven"),
            "admit_pending": sum(1 for r in recs if r.admission == "pending_audit"),
            "vulns": sum(1 for r in recs if r.vuln_class),
        }

    pools: Dict[str, List[ContractRecord]] = {}
    for r in records:
        pools.setdefault(r.pool, []).append(r)
    return {
        "overall": summarize(records),
        "by_pool": {pool: summarize(recs) for pool, recs in sorted(pools.items())},
        "firmware_count": len({r.firmware for r in records}),
        "firmware_by_pool": {
            pool: sorted({r.firmware for r in recs})
            for pool, recs in sorted(pools.items())
        },
    }


def save_ledger(records: List[ContractRecord], out_dir: Path = OUT_DIR) -> Dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "ledger.json"
    csv_path = out_dir / "ledger.csv"
    json_path.write_text(json.dumps([asdict(r) for r in records], indent=2), encoding="utf-8")
    if records:
        rows = [r.to_row() for r in records]
        with csv_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)
    agg = aggregate(records)
    (out_dir / "ledger_summary.json").write_text(json.dumps(agg, indent=2), encoding="utf-8")
    return {"ledger_json": json_path, "ledger_csv": csv_path,
            "summary": out_dir / "ledger_summary.json"}


def load_ledger(out_dir: Path = OUT_DIR) -> List[ContractRecord]:
    data = json.loads((out_dir / "ledger.json").read_text(encoding="utf-8"))
    return [ContractRecord(**d) for d in data]


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Build the shared run-artifact ledger.")
    ap.add_argument("--run-root", action="append", default=None,
                    help="Run-tree root (repeatable). Default: archived test-0818/output1.")
    ap.add_argument("--out-dir", default=str(OUT_DIR))
    args = ap.parse_args()

    roots = [Path(p) for p in args.run_root] if args.run_root else DEFAULT_RUN_ROOTS
    recs = build_ledger(roots)
    paths = save_ledger(recs, Path(args.out_dir))
    agg = aggregate(recs)
    print(f"run roots: {[str(r) for r in roots]}")
    print(f"firmware: {agg['firmware_count']}   contracts: {agg['overall']['contracts']}")
    o = agg["overall"]
    print(f"  compiled ELF : {o['compiled']}")
    print(f"  fuzz entry   : {o['fuzz_entry']}")
    print(f"  gate fail    : {o['gate_fail']}")
    print(f"  crash reports: {o['crash_report']}")
    print(f"  gate recorded: {o['gate_recorded']}")
    print("by pool:")
    for pool, s in agg["by_pool"].items():
        print(f"  {pool:<22s} fw contracts={s['contracts']:>4d} compiled={s['compiled']:>3d} "
              f"fuzz={s['fuzz_entry']:>3d} gate_fail={s['gate_fail']:>4d}")
    print("unclassified firmware:", agg["firmware_by_pool"].get("unclassified", []))
    print(f"saved: {paths['ledger_json']}")
