#!/usr/bin/env python3
"""RQ1 two-stage, two-source semantic-drift detection (expanded dataset).

Drift sources
  LLM-reconstruct drift : mutate the reconstructed core C (phase_03/core_sources)
  IDA-decompile  drift  : mutate ONLY the IDA decompiled C (variadic-call missing
                          argument), reconstruction left intact.

Two detection stages (a mutation is CAUGHT if either catches it)
  SPSC : re-extract the affected side's SPSC from the mutated source and run
         check_bounded_semantic_equivalence; caught if != bounded_path_equivalent.
  VEX  : only when SPSC misses -- rebuild the MIPS witness from the mutated core
         source on an ISOLATED copy and run run_reconstruction_tv_pre_gate against
         the real binary; caught if the relation is not proven.

Per mutation we record: applicable (source pattern found & build/extract usable),
caught_by in {spsc, vex, none}. Not-applicable mutations are excluded.

HEAVY: VEX rebuilds cross-compile + angr-prove per mutation. Run single-lane with
a memory cap. Usage:
    python3 rq1_twostage_harness.py --limit 100 [--sample-seed 0] [--no-vex]
"""
import argparse, copy, json, os, re, shutil, sys, tempfile, random, time
from pathlib import Path

sys.path.insert(0, "/root/FirmFuzz-io-dedup")
import symbolic_contracts as sc
import spsc_extractor as spx
import pipeline_runner as pr  # wires services
from firmfuzz.pipeline.orchestrator import run_reconstruction_tv_pre_gate

ap = argparse.ArgumentParser()
ap.add_argument("--runs-root", default="/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs")
ap.add_argument("--limit", type=int, default=100, help="number of VEX-proven pairs to sample")
ap.add_argument("--sample-seed", type=int, default=0)
ap.add_argument("--no-vex", action="store_true", help="SPSC stage only (fast dry pass)")
ap.add_argument("--vex-timeout", type=int, default=600)
ap.add_argument("--out", default="/root/usenix-firmfuzz-paper/experiment_SP/RQ1_twostage_results.json")
args = ap.parse_args()
EXCLUDE = ("_pre_", "_pilot", "_replay", "expansion", "_pilots_archive")
SPSC_PASS = "bounded_path_equivalent"
VARIADIC = ("sprintf", "snprintf", "vsprintf", "vsnprintf", "printf", "fprintf",
            "syslog", "scanf", "sscanf", "doSystem", "twsystem", "execl")


# ----- contract loading -----
def load_contract(fw, cid):
    camp = Path(args.runs_root) / fw / "contracts" / cid
    state = json.loads((camp / "pipeline_state.json").read_text())
    state.setdefault("output_dir", str(camp))
    a5p = camp / "phase_03/agent5_reconstructor/agent5_reconstructor_output.json"
    out = json.loads(a5p.read_text()); out = out.get("output") or out
    contracts = [c for c in state.get("semantic_contracts") or [] if isinstance(c, dict) and str(c.get("contract_id")) == cid]
    if not contracts:
        return None
    return camp, state, out, contracts[0]


def extract(contract, source_path, fname, addr, sink, role, path_id, dest):
    art, ref, _ = spx.extract_spsc_from_source(
        contract=contract, source_path=Path(source_path), function_name=fname,
        function_address=addr, sink_name=sink, role=role, path_id=path_id, artifact_path=Path(dest))
    return art


def spsc_verdict(orig_art, recon_art):
    try:
        return str(sc.check_bounded_semantic_equivalence(orig_art, recon_art).get("equivalence_status") or "unknown")
    except Exception as e:
        return f"spsc_error:{type(e).__name__}"


# ----- source mutation operators (compile-safe, semantics-changing) -----
def mut_sink_arg_const(text, sink):  # M1 data-dependency: sink first arg -> constant
    m = re.search(rf"(?<![\w]){re.escape(sink)}\s*\(", text)
    if not m:
        return None
    i = m.end()
    depth = 1; j = i; comma = -1
    while j < len(text) and depth:
        ch = text[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 1 and comma < 0:
            comma = j
        j += 1
    arg0 = text[i:(comma if comma > 0 else j - 1)]
    if not arg0.strip():
        return None
    return text[:i] + '"FIRMFUZZ_DRIFT"' + text[(comma if comma > 0 else j - 1):]


def mut_guard_true(text, sink):  # M2 control-dependency: first if(...) -> if(1)
    m = re.search(r"\bif\s*\(", text)
    if not m:
        return None
    i = m.end(); depth = 1; j = i
    while j < len(text) and depth:
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
        j += 1
    return text[:i] + "1" + text[j - 1:]


def mut_swap_sink_args(text, sink):  # M3 interface: swap first two sink args
    m = re.search(rf"(?<![\w]){re.escape(sink)}\s*\(", text)
    if not m:
        return None
    i = m.end(); depth = 1; j = i; commas = []
    while j < len(text) and depth:
        ch = text[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 1:
            commas.append(j)
        j += 1
    if len(commas) < 1:
        return None
    end = j - 1
    a = text[i:commas[0]]
    b = text[commas[0] + 1:(commas[1] if len(commas) > 1 else end)]
    rest = text[(commas[1] if len(commas) > 1 else end):end]
    return text[:i] + b + "," + a + rest + text[end:]


def mut_variadic_drop_arg(text, _sink):  # IDA drift: drop last arg of a variadic call
    for fn in VARIADIC:
        for m in re.finditer(rf"(?<![\w]){re.escape(fn)}\s*\(", text):
            i = m.end(); depth = 1; j = i; commas = []
            while j < len(text) and depth:
                ch = text[j]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                elif ch == "," and depth == 1:
                    commas.append(j)
                j += 1
            if len(commas) >= 1:  # has >=2 args -> drop the last
                end = j - 1
                return text[:commas[-1]] + text[end:]
    return None


LLM_OPS = {"M1_data_sink_arg": mut_sink_arg_const,
           "M2_control_guard": mut_guard_true,
           "M3_interface_argswap": mut_swap_sink_args}
IDA_OPS = {"IDA_variadic_drop_arg": mut_variadic_drop_arg}


# ----- pool: VEX-proven pairs (reuse gate verdict already on disk) -----
def proven_pairs():
    out = []
    for g in sorted(Path(args.runs_root).glob("*/contracts/contract_*/phase_06/vex_gate/gate-report.json")):
        s = str(g)
        if any(t in s for t in EXCLUDE):
            continue
        try:
            r = json.loads(g.read_text())
        except Exception:
            continue
        if str(r.get("status")) == "pass":
            fw = s.split("/contracts/")[0].split("/")[-1]
            cid = s.split("/contracts/")[1].split("/")[0]
            out.append((fw, cid))
    return out


pairs = proven_pairs()
random.Random(args.sample_seed).shuffle(pairs)
pairs = pairs[: args.limit]
print(f"VEX-proven pairs available/sampled: {len(pairs)}")

results = []
t0 = time.time()
for n, (fw, cid) in enumerate(pairs, 1):
    loaded = load_contract(fw, cid)
    if not loaded:
        continue
    camp, state, out, contract = loaded
    fname, addr = spx._edge_caller(contract)
    addr = addr or spx._path_node_address(contract, fname)
    sink = spx._name_of(contract.get("sink"))
    path_id = spx.stable_path_id(addr or fname, contract.get("required_call_edges") or [], cid)
    ida_export = state.get("ida_export_dir") or state.get("export_dir") or ""
    decompile_src, _, _ = spx._decompile_source_for_contract(contract, ida_export)
    core_files = [Path(p) for p in (out.get("core_source_files") or [])]
    recon_src = spx._choose_reconstructed_source(core_files, fname, sink)
    if not (decompile_src and recon_src and Path(decompile_src).is_file() and Path(recon_src).is_file()):
        results.append({"fw": fw, "cid": cid, "skip": "sources_missing"}); continue

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        orig_text = Path(decompile_src).read_text(errors="replace")
        recon_text = Path(recon_src).read_text(errors="replace")

        def run_spsc(mutated_decompile=None, mutated_recon=None):
            o_src = (tdp / "orig.c"); o_src.write_text(mutated_decompile if mutated_decompile is not None else orig_text)
            r_src = (tdp / "recon.c"); r_src.write_text(mutated_recon if mutated_recon is not None else recon_text)
            oa = extract(contract, o_src, fname, addr, sink, "original", path_id, tdp / "o.json")
            ra = extract(contract, r_src, fname, addr, sink, "reconstructed", path_id, tdp / "r.json")
            return spsc_verdict(oa, ra)

        base = run_spsc()  # sanity: unmutated should be equivalent
        for group, ops, side in (("llm", LLM_OPS, "recon"), ("ida", IDA_OPS, "decompile")):
            for opname, op in ops.items():
                src_text = recon_text if side == "recon" else orig_text
                mutated = op(src_text, sink)
                if mutated is None or mutated == src_text:
                    results.append({"fw": fw, "cid": cid, "group": group, "op": opname, "applicable": False}); continue
                # STAGE 1: SPSC
                v = run_spsc(mutated_recon=mutated) if side == "recon" else run_spsc(mutated_decompile=mutated)
                caught_by = "spsc" if v != SPSC_PASS else ""
                vex_v = ""
                # STAGE 2: VEX only when SPSC missed AND it is recon-side drift
                if not caught_by and side == "recon" and not args.no_vex:
                    try:
                        work = tdp / "vexwork"; shutil.copytree(camp, work, symlinks=True)
                        tgt = work / Path(recon_src).relative_to(camp)
                        tgt.write_text(mutated)
                        wstate = copy.deepcopy(state); wstate["output_dir"] = str(work)
                        wout = copy.deepcopy(out)
                        wout["core_source_files"] = [str(work / Path(p).relative_to(camp)) if str(p).startswith(str(camp)) else p for p in (out.get("core_source_files") or [])]
                        g = run_reconstruction_tv_pre_gate(wstate, wout)
                        if g is None:
                            vex_v = "vex_inconclusive"
                        else:
                            vex_v = str(g.get("equivalence") or g.get("status") or "unknown")
                            if vex_v not in ("proven", "pass", "bounded_functional_equivalent"):
                                caught_by = "vex"
                        shutil.rmtree(work, ignore_errors=True)
                    except Exception as e:
                        vex_v = f"vex_error:{type(e).__name__}"
                results.append({"fw": fw, "cid": cid, "group": group, "op": opname, "applicable": True,
                                "baseline_spsc": base, "spsc_verdict": v, "vex_verdict": vex_v,
                                "caught_by": caught_by or "none"})
    print(f"[{n}/{len(pairs)}] {fw}/{cid[:12]} done ({time.time()-t0:.0f}s)", flush=True)

json.dump(results, open(args.out, "w"), indent=1)

# ----- tally -----
from collections import Counter, defaultdict
tab = defaultdict(lambda: Counter())
for r in results:
    if not r.get("applicable"):
        continue
    key = (r["group"], r["op"])
    tab[key][r["caught_by"]] += 1
print("\ngroup/op                         inj  spsc  vex  none")
agg = Counter()
for (grp, op), c in sorted(tab.items()):
    inj = sum(c.values()); agg.update(c)
    print(f"{grp:4s} {op:26s} {inj:4d} {c['spsc']:5d} {c['vex']:4d} {c['none']:5d}")
inj = sum(agg.values()); caught = agg["spsc"] + agg["vex"]
print(f"\nALL applicable={inj}  caught(spsc+vex)={caught}  DDR={100*caught/inj:.1f}%  FNR={100*(inj-caught)/inj:.1f}%" if inj else "no applicable mutations")
print("saved", args.out)
