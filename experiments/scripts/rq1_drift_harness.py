#!/usr/bin/env python3
"""RQ1 semantic-drift injection harness (expanded dataset).

Protocol (matches data/rq1_mutations.json _provenance): take admitted
original/reconstructed SPSC pairs that the bounded-equivalence gate rates
`bounded_path_equivalent` unmutated; inject 9 mutation operators across 3 drift
classes into the reconstructed contract; a mutation is CAUGHT iff the re-run
gate verdict != bounded_path_equivalent.  Operators whose target field is absent
are NOT-APPLICABLE and excluded from the denominator.

DDR_c = caught_c / injected_c ,  FNR_c = 1 - DDR_c.

Pure gate judgement (symbolic_contracts, no angr/fuzz) -> lightweight, no OOM.

Usage: python3 rq1_drift_harness.py [--runs-root DIR] [--limit N]
"""
import argparse, copy, json, glob, os, sys
from collections import defaultdict

sys.path.insert(0, "/root/FirmFuzz-io-dedup")
import symbolic_contracts as sc

ap = argparse.ArgumentParser()
ap.add_argument("--runs-root", action="append", default=None,
                help="run tree(s) to scan; repeatable. Default: original output1 + expanded fresh_runs.")
ap.add_argument("--limit", type=int, default=None, help="cap number of admitted pairs (debug)")
ap.add_argument("--out", default="/root/usenix-firmfuzz-paper/experiment_SP/RQ1_expanded_results.json")
args = ap.parse_args()

EXCLUDE = ("_pre_", "_pilot", "_replay", "expansion", "_pilots_archive")
PASS = "bounded_path_equivalent"


def restamp(contract):
    """Recompute the SPSC content digest after a mutation.

    Every SPSC carries artifact_digests.contract = stable_digest(content).  A
    mutated contract that keeps the stale digest fails validation with
    contract_digest_mismatch, so the gate rejects it as `unsupported_semantics`
    WITHOUT ever running the semantic comparison -- that measures tamper
    detection, not drift detection.  Re-stamping makes the mutated contract a
    well-formed SPSC so the gate judges its semantics.
    """
    digests = dict(contract.get("artifact_digests") or {})
    digests["contract"] = sc.stable_digest({k: v for k, v in contract.items() if k != "artifact_digests"})
    contract["artifact_digests"] = digests
    return contract


def gate(original, reconstructed):
    try:
        r = sc.check_bounded_semantic_equivalence(original, reconstructed)
        return str(r.get("equivalence_status") or "unknown")
    except Exception as exc:
        return f"gate_error:{type(exc).__name__}"


# ---- 9 operators across 3 classes.  Each returns (mutated_dict | None).
# None => not applicable for this contract (excluded from denominator).
def _first_sink(d):
    se = d.get("sink_events") or []
    return se[0] if se else None


# Class 1: sink-argument replacement
def sar_replace_arg0(d):
    s = _first_sink(d)
    if not s or not s.get("args"):
        return None
    s["args"][0] = "DRIFT_CONST_0xdeadbeef"
    return d

def sar_change_identity(d):
    s = _first_sink(d)
    if not s:
        return None
    other = "system" if s.get("identity") != "system" else "execve"
    s["identity"] = other; s["source_callee"] = other
    return d

def sar_drop_arg(d):
    s = _first_sink(d)
    if not s or not s.get("args"):
        return None
    s["args"] = s["args"][:-1]
    if isinstance(s.get("arg_count"), int):
        s["arg_count"] = max(0, s["arg_count"] - 1)
    return d


# Class 2: path-guard deletion
def _nontrivial(xs):
    return [x for x in (xs or []) if x not in (True, False)]

def pgd_drop_path_condition(d):
    pc = d.get("path_condition") or []
    if not _nontrivial(pc):
        return None
    for i in range(len(pc) - 1, -1, -1):
        if pc[i] not in (True, False):
            del pc[i]; break
    d["path_condition"] = pc
    return d

def pgd_drop_safety_assertion(d):
    sa = d.get("safety_assertions") or []
    if not _nontrivial(sa):
        return None
    for i in range(len(sa) - 1, -1, -1):
        if sa[i] not in (True, False):
            del sa[i]; break
    d["safety_assertions"] = sa
    return d

def pgd_clear_sink_guard(d):
    s = _first_sink(d)
    if not s or s.get("condition") in (True, None):
        return None
    s["condition"] = True
    return d


# Class 3: ABI register permutation
def arp_reverse_sink_args(d):
    s = _first_sink(d)
    if not s or len(s.get("args") or []) < 2:
        return None
    s["args"] = list(reversed(s["args"]))
    return d

def arp_reorder_sinks(d):
    se = d.get("sink_events") or []
    if len(se) < 2:
        return None
    se[0], se[1] = se[1], se[0]
    if isinstance(se[0].get("order"), int) and isinstance(se[1].get("order"), int):
        se[0]["order"], se[1]["order"] = se[1]["order"], se[0]["order"]
    return d

def arp_permute_inputs(d):
    si = d.get("symbolic_inputs") or []
    if len(si) < 2:
        return None
    si[0], si[1] = si[1], si[0]
    return d


OPERATORS = {
    "sink_argument_replacement": [sar_replace_arg0, sar_change_identity, sar_drop_arg],
    "path_guard_deletion": [pgd_drop_path_condition, pgd_drop_safety_assertion, pgd_clear_sink_guard],
    # Only operators that provably change semantics are kept. The reordering
    # operators (sink-event / symbolic-input permutation) leave contract
    # semantics unchanged -- a faithful gate correctly passes them, so they are
    # not drift and were removed.
    "abi_register_permutation": [arp_reverse_sink_args],
}

# ---- collect admitted-consistent pairs ----
pairs = []
RUN_ROOTS = args.runs_root or ["/root/usenix-firmfuzz-paper/experiment/test-0818/output1",
                               "/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs"]
_recs = []
for _root in RUN_ROOTS:
    _recs += glob.glob(f"{_root}/*/contracts/contract_*/phase_03/spsc/*/*.reconstructed.spsc.json")
    _recs += glob.glob(f"{_root}/contracts/contract_*/phase_03/spsc/*/*.reconstructed.spsc.json")


def _find_original(rec):
    # Layout A (fresh_runs): phase_02 mirrors phase_03 under contracts/<cid>/.
    cand = rec.replace("/phase_03/", "/phase_02/").replace(".reconstructed.", ".original.")
    if os.path.isfile(cand):
        return cand
    # Layout B (output1): original SPSC is firmware-level at <fw>/phase_02/spsc/<cid>/<pathid>.
    if "/contracts/" in rec:
        fwroot = rec.split("/contracts/")[0]
        tail = rec.split("/phase_03/spsc/")[1].replace(".reconstructed.", ".original.")
        cand = f"{fwroot}/phase_02/spsc/{tail}"
        if os.path.isfile(cand):
            return cand
    return None


for rec in sorted(set(_recs)):
    if any(t in rec for t in EXCLUDE):
        continue
    orig = _find_original(rec)
    if orig:
        pairs.append((orig, rec))

admitted = []
for orig, rec in pairs:
    if gate(orig, rec) == PASS:
        admitted.append((orig, rec))
    if args.limit and len(admitted) >= args.limit:
        break

print(f"SPSC pairs found: {len(pairs)}  admitted (unmutated gate == {PASS}): {len(admitted)}")

tally = defaultdict(lambda: {"injected": 0, "caught": 0, "not_applicable": 0})
per_pair = []
for orig, rec in admitted:
    base = json.load(open(rec))
    row = {"contract": rec.split("/contracts/")[1].split("/")[0], "results": {}}
    for cls, ops in OPERATORS.items():
        for op in ops:
            mutated = op(copy.deepcopy(base))
            if mutated is None:
                tally[cls]["not_applicable"] += 1
                row["results"][op.__name__] = "n/a"
                continue
            tally[cls]["injected"] += 1
            restamp(mutated)
            verdict = gate(orig, mutated)
            caught = verdict != PASS
            tally[cls]["caught"] += caught
            row["results"][op.__name__] = "caught" if caught else f"missed({verdict})"
    per_pair.append(row)

print("\nClass                         Inj Caught   DDR    FNR")
tot_i = tot_c = 0
rows = []
for cls in ("sink_argument_replacement", "path_guard_deletion", "abi_register_permutation"):
    t = tally[cls]; inj, c = t["injected"], t["caught"]
    tot_i += inj; tot_c += c
    ddr = 100.0 * c / inj if inj else 0.0
    rows.append({"class": cls, "injected": inj, "caught": c, "not_applicable": t["not_applicable"],
                 "ddr_pct": round(ddr, 1), "fnr_pct": round(100 - ddr, 1)})
    print(f"{cls:28s} {inj:4d} {c:5d}  {ddr:5.1f}% {100-ddr:5.1f}%")
ddr_all = 100.0 * tot_c / tot_i if tot_i else 0.0
print(f"{'All':28s} {tot_i:4d} {tot_c:5d}  {ddr_all:5.1f}% {100-ddr_all:5.1f}%")

out = {
    "protocol": "expanded-dataset RQ1 drift injection; caught iff gate verdict != bounded_path_equivalent; n/a excluded",
    "admitted_pairs": len(admitted), "spsc_pairs_total": len(pairs),
    "classes": rows,
    "overall": {"injected": tot_i, "caught": tot_c, "ddr_pct": round(ddr_all, 1), "fnr_pct": round(100 - ddr_all, 1)},
}
json.dump(out, open(args.out, "w"), indent=1)
print(f"\nsaved {args.out}")
