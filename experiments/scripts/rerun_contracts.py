#!/usr/bin/env python3
"""Targeted per-contract rerun from Agent7 (phase 5) for named contracts.

Why this exists: the pipeline resumes at firmware level, so a rerun would retry
every non-successful contract of the firmware (66% are deterministic VEX-gate
rejections) and a contract whose Agent7 artifacts still exist would reuse the OLD
harness, never exercising an updated Agent7 prompt.  This driver instead, for each
named contract only:

  1. moves its phase_05/06/07 artifacts into ``_pre_rerun_<ts>/`` (reversible),
  2. lets the orchestrator's own checkpoint logic pick the resume phase,
  3. proceeds only if that phase is 5 (Agent7); otherwise restores and skips,
  4. runs the contract's phases with the real per-contract runner.

The parent firmware state (phase 1-2 selection) is read, never rewritten, so the
contract set of an already-collected firmware does not reshuffle.

Usage:
  python3 rerun_contracts.py --targets targets.json --dry        # no LLM calls
  python3 rerun_contracts.py --targets targets.json [--limit N] [--fuzz-time S]

Provider: honours exported ANTHROPIC_BASE_URL / ANTHROPIC_API_KEY / CLAUDE_MODEL /
ANTHROPIC_MODEL (they win over proj.conf), so no plaintext key needs to be written
to a tracked file.  The resolved endpoint and model are printed (key redacted).
"""
import argparse, json, logging, os, shutil, sys, time
from pathlib import Path

logging.getLogger("angr").setLevel(logging.CRITICAL)
logging.getLogger("cle").setLevel(logging.CRITICAL)
sys.path.insert(0, "/root/FirmFuzz-io-dedup")

ap = argparse.ArgumentParser()
ap.add_argument("--targets", required=True, help="JSON list of {firmware, contract}")
ap.add_argument("--runs-root", default="/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs")
ap.add_argument("--dry", action="store_true", help="resolve resume phase, restore, make no LLM calls")
ap.add_argument("--limit", type=int, default=None)
ap.add_argument("--fuzz-time", type=int, default=None, help="override libFuzzer max_total_time (s)")
ap.add_argument("--agent-timeout", type=int, default=600)
ap.add_argument("--log", default=None, help="JSONL result log (default: <runs-root>/../rerun_results.jsonl)")
args = ap.parse_args()

import pipeline_runner as pr                      # wires services on import
import firmfuzz.pipeline.inputs                    # noqa: F401  (configures ranking services)
from firmfuzz.pipeline.orchestrator import select_campaign_contracts

RUNS = Path(args.runs_root)
LOG = Path(args.log) if args.log else RUNS.parent / "rerun_results.jsonl"
STAMP = time.strftime("%Y%m%d_%H%M%S")
# Agent 7 (Fuzzer Driver Generator) = phase 5.  requested_start_agent must be > 5 for the
# orchestrator to pick the first invalid phase among 4..7 (see load_or_initialize_campaign_target).
START_AGENT = 7
MOVE = ("phase_05", "phase_06", "phase_07", "crash_report.json", "coverage_summary.json",
        "campaign_summary.json")

targets = json.loads(Path(args.targets).read_text())
if args.limit:
    targets = targets[: args.limit]

print("provider  base_url:", os.environ.get("ANTHROPIC_BASE_URL") or "(proj.conf)")
print("          model   :", os.environ.get("CLAUDE_MODEL") or os.environ.get("ANTHROPIC_MODEL") or "(proj.conf)")
print("          api_key :", "(env, redacted)" if os.environ.get("ANTHROPIC_API_KEY") else "(proj.conf)")
print(f"targets: {len(targets)}   mode: {'DRY (no LLM)' if args.dry else 'LIVE'}\n")

pipeline = pr.load_pipeline_config()
_parent_cache = {}


def parent_for(fw):
    if fw not in _parent_cache:
        _parent_cache[fw] = json.loads((RUNS / fw / "pipeline_state.json").read_text())
    return _parent_cache[fw]


def ranked_for(parent):
    a3 = (parent.get("agent_outputs", {}).get("agent3_call_graph_slicer") or {}).get("output") or {}
    slices = [s for s in a3.get("slices", []) if isinstance(s, dict)]
    contracts = [c for c in parent.get("semantic_contracts", []) if isinstance(c, dict)]
    if "spsc_selected_contract_ids" in parent:
        sel = {str(i) for i in parent.get("spsc_selected_contract_ids") or [] if str(i)}
        contracts = [c for c in contracts if str(c.get("contract_id") or "") in sel]
    return select_campaign_contracts(slices, contracts, max(1, int(parent.get("max_reconstruction_contracts", 1))))


def log(rec):
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    with LOG.open("a") as fh:
        fh.write(json.dumps(rec) + "\n")
    print("   ->", {k: v for k, v in rec.items() if k not in ("ts",)})


def restore(bak, target_dir, state_copy, p3copy=None):
    # Loading the checkpoint can rewrite phase_03 (freeze_agent4_core_sources re-freezes
    # the core-source snapshot, changing core_source_sha256).  Undo that on skip/dry.
    if p3copy is not None and p3copy.exists():
        shutil.rmtree(target_dir / "phase_03", ignore_errors=True)
        shutil.move(str(p3copy), str(target_dir / "phase_03"))
    for item in list(bak.iterdir()):
        dst = target_dir / item.name
        if dst.exists():
            shutil.rmtree(dst) if dst.is_dir() else dst.unlink()
        shutil.move(str(item), str(dst))
    if state_copy and state_copy.exists():
        shutil.copy2(state_copy, target_dir / "pipeline_state.json")
    shutil.rmtree(bak, ignore_errors=True)


for n, t in enumerate(targets, 1):
    fw, cid = t["firmware"], t["contract"]
    print(f"[{n}/{len(targets)}] {fw}/{cid}")
    target_dir = RUNS / fw / "contracts" / cid
    if not target_dir.is_dir():
        log({"firmware": fw, "contract": cid, "result": "skipped", "reason": "contract dir missing"}); continue
    parent = parent_for(fw)
    rt = next((r for r in ranked_for(parent) if str(r["contract_id"]) == cid), None)
    if rt is None:
        log({"firmware": fw, "contract": cid, "result": "skipped",
             "reason": "not in the firmware's current ranked set (selection changed since this contract ran)"}); continue

    state_path = target_dir / "pipeline_state.json"
    bak = target_dir / f"_pre_rerun_{STAMP}"
    bak.mkdir()
    state_copy = bak.parent / f".state_before_{STAMP}.json"
    shutil.copy2(state_path, state_copy)
    p3copy = target_dir / f".phase_03_before_{STAMP}"
    shutil.copytree(target_dir / "phase_03", p3copy, copy_function=shutil.copy2)
    for name in MOVE:
        p = target_dir / name
        if p.exists():
            shutil.move(str(p), str(bak / name))

    try:
        target_state, eff = pr.load_or_initialize_campaign_target(
            parent, pipeline, rt, target_dir, state_path, 3, requested_start_agent=START_AGENT)
    except Exception as exc:                      # restore on any failure to resolve the checkpoint
        restore(bak, target_dir, state_copy, p3copy); state_copy.unlink(missing_ok=True)
        log({"firmware": fw, "contract": cid, "result": "skipped", "reason": f"checkpoint error {type(exc).__name__}: {exc}"}); continue

    if eff != 5 or args.dry:
        restore(bak, target_dir, state_copy, p3copy); state_copy.unlink(missing_ok=True)
        log({"firmware": fw, "contract": cid, "resume_phase": eff,
             "result": "dry_ok" if (args.dry and eff == 5) else ("dry_unexpected_phase" if args.dry else "skipped"),
             "reason": "" if eff == 5 else f"resume phase {eff} != 5; restored, nothing changed"})
        continue

    shutil.rmtree(p3copy, ignore_errors=True)   # live run proceeds: the re-frozen phase_03 is intended
    if args.fuzz_time:
        target_state["fuzz_max_total_time"] = int(args.fuzz_time)
        pr.write_json_if_changed(state_path, target_state) if hasattr(pr, "write_json_if_changed") else None
    t0 = time.time()
    try:
        status = pr.run_campaign_target_phases(
            target_state, pipeline, target_dir, state_path, eff, args.agent_timeout, False,
            stop_after_phase=None, start_agent=START_AGENT, end_agent=None)
    except Exception as exc:
        log({"firmware": fw, "contract": cid, "result": "error", "error": f"{type(exc).__name__}: {exc}",
             "backup": str(bak)}); continue

    a8p = target_dir / "phase_06/agent8_compiler/agent8_compiler_output.json"
    smoke = gate = None
    if a8p.is_file():
        a8 = json.loads(a8p.read_text())
        smoke = (a8.get("runtime_smoke_check") or {}).get("status")
    igp = target_dir / "phase_06/integration/integration-gate.json"
    if igp.is_file():
        gate = json.loads(igp.read_text()).get("status")
    log({"firmware": fw, "contract": cid, "result": "ran", "campaign_status": status,
         "smoke": smoke, "integration_gate": gate, "seconds": round(time.time() - t0),
         "backup": str(bak)})
    state_copy.unlink(missing_ok=True)

print("\ndone. results:", LOG)
