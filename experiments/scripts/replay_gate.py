#!/usr/bin/env python3
"""Incremental replay: rebuild the original-VEX index (IDA callee name table)
and re-run ONLY the VEX gate + integration gate on already-reconstructed,
already-compiled contracts.  Reuses phase_03/05/06 build products; does not
re-run reconstruction, harness, compilation, or fuzzing.

Usage: python3 replay_gate.py <replay_run_dir> <pre_fix_run_dir_for_ab>
"""
import sys, json, logging, copy
from pathlib import Path
logging.getLogger("angr").setLevel(logging.CRITICAL)
logging.getLogger("cle").setLevel(logging.CRITICAL)
sys.path.insert(0, "/root/FirmFuzz-io-dedup")

from firmfuzz.verifier.api import prepare_original_vex_index, run_vex_relational_gate
from semantic_contracts import run_integration_gate
from firmfuzz.verification_build import build_verification_binary
from firmfuzz.verifier.symbols import canonical_symbol as cs
import firmfuzz.pipeline.inputs  # noqa: F401  (import configures ranking services)
from firmfuzz.pipeline.orchestrator import select_campaign_contracts

RPL = Path(sys.argv[1])
PREFIX = Path(sys.argv[2]) if len(sys.argv) > 2 else None

def load(p):
    try: return json.loads(Path(p).read_text())
    except Exception: return None

parent = load(RPL / "pipeline_state.json") or {}
# Reconstruct ranked targets the same way the orchestrator does: from the
# agent3 slices + semantic_contracts in the parent state via
# select_campaign_contracts.  The persisted campaign_manifest uses a flattened
# target shape that collect_contract_function_requirements does not read, so
# feeding it produces an empty index.
_ao = (parent.get("agent_outputs", {}).get("agent3_call_graph_slicer") or {}).get("output") or {}
_slices = [s for s in _ao.get("slices", []) if isinstance(s, dict)]
_contracts = [c for c in parent.get("semantic_contracts", []) if isinstance(c, dict)]
_maxc = max(1, int(parent.get("max_reconstruction_contracts", 30)))
ranked = select_campaign_contracts(_slices, _contracts, _maxc)

print(f"[1] Rebuilding original-VEX index (callee name table) for {len(ranked)} ranked targets ...")
idx = prepare_original_vex_index(
    binary_path=str(parent.get("target_binary") or ""),
    ranked_targets=ranked,
    ida_export_dir=str(parent.get("ida_export_dir") or ""),
    output_dir=RPL / "phase_02" / "original_vex_index_v2",   # fresh dir => forced rebuild
    timeout_seconds=int((parent.get("vex_bounds") or {}).get("total_timeout_seconds") or 900),
)
index_ref = idx.get("index_ref") or {}
views = idx.get("contract_views") or {}
print(f"    index status: {index_ref.get('status')}, contract_views: {len(views)}")

def internal_missing(state):
    """(caller,callee) required edges missing from original side, split internal/lib."""
    # read the freshly-written relational-spec-v3 scope
    return None  # replaced below by reading spec after gate

results = []
for c in sorted((RPL/"contracts").glob("contract_*")):
    cid = c.name
    state = load(c/"pipeline_state.json")
    out = load(c/"phase_06/agent8_compiler/agent8_compiler_output.json")
    if state is None or out is None:
        continue
    state = copy.deepcopy(state)
    state["output_dir"] = str(c)
    state["original_vex_index_ref"] = index_ref
    view = views.get(cid) or views.get(state.get("selected_contract_id") or "")
    # views keyed by contract_id from ranked; match by cid suffix if needed
    if not view:
        for k, v in views.items():
            if cs(str(k)) == cs(cid) or str(k) in cid:
                view = v; break
    if view:
        state["original_vex_contract_view_ref"] = {"path": str(view)}
    out = copy.deepcopy(out)
    try:
        build_verification_binary(state, out)
        vex = run_vex_relational_gate(state, out, output_base=c)
        integ = run_integration_gate(out, state)
    except Exception as e:
        results.append({"cid": cid, "error": f"{type(e).__name__}:{e}"}); continue
    # read residual edges from the freshly written spec
    spec = load(c/"phase_06/vex_gate/relational-spec-v3.json") or {}
    resid = (spec.get("scope") or {}).get("residual_obligations") or []
    miss = [(cs(r.get("caller")), cs(r.get("callee"))) for r in resid
            if r.get("kind") == "required_edge_missing_original"]
    results.append({
        "cid": cid,
        "vex_status": vex.get("status"),
        "vex_verdict": vex.get("verdict"),
        "audit": bool(out.get("vex_gate_audit_required")),
        "integ_status": integ.get("status"),
        "integ_code": integ.get("primary_failure_code") or "PASS",
        "missing_edges": miss,
    })
    print(f"    {cid}: vex={vex.get('status')} integ={integ.get('status')}/{integ.get('primary_failure_code') or 'PASS'} "
          f"audit={bool(out.get('vex_gate_audit_required'))} missing={len(miss)}")

Path(RPL/"replay_results.json").write_text(json.dumps(results, indent=2))

# ---- aggregate ----
admitted = sum(1 for r in results if r.get("integ_status") == "pass")
proven = sum(1 for r in results if r.get("integ_status") == "pass" and not r.get("audit"))
pending = sum(1 for r in results if r.get("integ_status") == "pass" and r.get("audit"))
allmiss = [e for r in results for e in r.get("missing_edges", [])]
print("\n===== REPLAY AGGREGATE =====")
print(f"contracts replayed        : {len(results)}")
print(f"integration admitted      : {admitted}")
print(f"  proven-admitted         : {proven}")
print(f"  admitted_pending_audit  : {pending}")
print(f"required_edge_missing (all): {len(allmiss)} unique {len(set(allmiss))}")
from collections import Counter
print("missing callee dist       :", dict(Counter(cee for _, cee in allmiss)))

if PREFIX and PREFIX.is_dir():
    pre = []
    for c in sorted((PREFIX/"contracts").glob("contract_*")):
        spec = load(c/"phase_06/vex_gate/relational-spec-v3.json") or {}
        for r in (spec.get("scope") or {}).get("residual_obligations") or []:
            if r.get("kind") == "required_edge_missing_original":
                pre.append((cs(r.get("caller")), cs(r.get("callee"))))
    print(f"\n[pre-fix] required_edge_missing unique: {len(set(pre))}")
    print("[pre-fix] callee dist     :", dict(Counter(cee for _, cee in pre)))
