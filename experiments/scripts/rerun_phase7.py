#!/usr/bin/env python3
"""In-place phase-7 re-run (Agent9 seeds + Agent10 fuzz) over fresh_runs.

Why: the recorded fresh_runs findings were produced with the OLD seed
generator (raw_bytes/argv harnesses got 0 LLM seeds).  To realize the improved
seed generation we must regenerate seeds (Agent9) AND re-fuzz with them
(Agent10).  Agent7/8 (harness + admitted binary) are kept untouched -- the seed
fixes work on the existing ABI, so no recompile and no VEX re-gate.

For each canonical contract it:
  1. snapshots seeds/, phase_07/ and the result files into _pre_phase7_<ts>/
     (reversible AND the old-vs-new baseline for the paper's A/B),
  2. snapshots phase_03 by content so the post-load re-freeze cannot change the
     admitted core_source_sha256 (restored right after the checkpoint loads),
  3. resumes the pipeline at Agent9 (phase 7), keeping phase_05/06,
  4. runs Agent9 + Agent10 with the requested fuzz budget,
  5. records old-vs-new crash signal for comparison.

Resumable: per-contract status in --state; already-done contracts are skipped.
Run two lanes by launching two processes with --shard 0/2 and --shard 1/2.

Provider comes from the environment ONLY (ANTHROPIC_BASE_URL / ANTHROPIC_API_KEY
/ ANTHROPIC_MODEL / CLAUDE_MODEL win over proj.conf); nothing is written to disk.

Usage:
  python3 rerun_phase7.py --dry [--limit N]                 # resolve phase, no LLM
  python3 rerun_phase7.py --fuzz-time 10800 --shard 0/2 --state p7_laneA.json
  python3 rerun_phase7.py --fuzz-time 10800 --shard 1/2 --state p7_laneB.json
"""
import argparse, json, logging, os, shutil, sys, time
from pathlib import Path

logging.getLogger("angr").setLevel(logging.CRITICAL)
logging.getLogger("cle").setLevel(logging.CRITICAL)
sys.path.insert(0, "/root/FirmFuzz-io-dedup")

ap = argparse.ArgumentParser()
ap.add_argument("--runs-root", default="/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs")
ap.add_argument("--fuzz-time", type=int, default=10800, help="Agent10 max_total_time seconds (paper: 10800 = 3h)")
ap.add_argument("--agent-timeout", type=int, default=600, help="per-agent (Agent9 LLM) timeout seconds")
ap.add_argument("--shard", default="0/1", help="k/n: process only contracts with (index %% n)==k")
ap.add_argument("--firmware", default=None, help="comma-separated firmware names to restrict to")
ap.add_argument("--state", default=None, help="resumable checkpoint json (default: <runs-root>/../p7_state_<shard>.json)")
ap.add_argument("--limit", type=int, default=None)
ap.add_argument("--dry", action="store_true", help="resolve resume phase, restore, make no LLM calls / no fuzz")
ap.add_argument("--as-cap-gb", type=float, default=13.0,
                help="RLIMIT_AS ceiling (GB) so a runaway-allocation contract raises a catchable "
                     "MemoryError (recorded as error, skipped) instead of the container memory cgroup "
                     "OOM-killing the whole campaign. 0 disables.")
args = ap.parse_args()

# Cap address space BELOW the container memory cgroup limit so a memory-hog
# contract (observed: one contract's phase-7 allocates toward 16 GB and the
# cgroup OOM-kills the process before any state is written) instead raises a
# Python MemoryError the per-contract try/except catches -- the campaign then
# records it and moves on rather than dying.  Inherited by child fuzzer/CLI
# processes, which stay well under the cap.
if args.as_cap_gb and args.as_cap_gb > 0:
    import resource
    _cap = int(args.as_cap_gb * 1024 ** 3)
    try:
        _soft, _hard = resource.getrlimit(resource.RLIMIT_AS)
        resource.setrlimit(resource.RLIMIT_AS, (_cap, _hard if _hard > 0 else _cap))
        print(f"[rlimit] RLIMIT_AS = {args.as_cap_gb} GB (runaway alloc -> MemoryError, not cgroup OOM-kill)")
    except (ValueError, OSError) as _e:
        print(f"[rlimit] could not set RLIMIT_AS: {_e}")

# The pipeline's `claude --model` comes from CLAUDE_MODEL (then proj.conf
# [CLAUDE] MODEL), NOT ANTHROPIC_MODEL.  Mirror ANTHROPIC_MODEL into CLAUDE_MODEL
# so a custom-endpoint model set the obvious way still drives the CLI and the
# endpoint does not reject proj.conf's default model as unrecognized.
if os.environ.get("ANTHROPIC_MODEL") and not os.environ.get("CLAUDE_MODEL"):
    os.environ["CLAUDE_MODEL"] = os.environ["ANTHROPIC_MODEL"]

import pipeline_runner as pr
import firmfuzz.pipeline.inputs  # noqa: F401
from firmfuzz.pipeline.orchestrator import select_campaign_contracts

RUNS = Path(args.runs_root)
SHARD_K, SHARD_N = (int(x) for x in args.shard.split("/"))


def reap_orphan_fuzzers():
    """Kill leaked libFuzzer target binaries left by killed/teardown'd runs.

    Conservative: only a process whose resolved executable lives under the runs
    tree AND ends in ``_fuzz``/``_fuzzer`` is killed.  Never matches python,
    node, the claude CLI, or this session -- those executables are not under
    fresh_runs.
    """
    import signal
    runs_abs = str(RUNS.resolve())
    killed = 0
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            continue
        if exe.startswith(runs_abs) and (exe.endswith("_fuzz") or exe.endswith("_fuzzer")):
            try:
                os.kill(int(pid), signal.SIGKILL)
                killed += 1
            except OSError:
                pass
    if killed:
        print(f"[reap] killed {killed} orphan fuzzer process(es) from prior runs")
    return killed
STATE = Path(args.state) if args.state else RUNS.parent / f"p7_state_{SHARD_K}of{SHARD_N}.json"
STAMP = time.strftime("%Y%m%d_%H%M%S")
START_AGENT = 9                       # Agent9 == phase 7
EXPECT_PHASE = 7
# Keep phase_05 (harness) and phase_06 (admitted binary); move only phase-7 work.
MOVE = ("phase_07", "seeds", "crash_report.json", "coverage_summary.json",
        "campaign_summary.json", "sink_observation_report.json",
        "state_runtime_report.json", "seed_triage")

EXCLUDE = ("_pre_", "_pilot", "_pilots_archive", "_replay", "_pre_mipsfix",
           "_pre_regcheck", "_pre_vexfix", "expansion_staged", "expansion_work")


def is_canonical(p: Path) -> bool:
    s = str(p)
    return not any(tok in s for tok in EXCLUDE)


def enumerate_contracts():
    out = []
    for fw in sorted(RUNS.iterdir()):
        if not fw.is_dir() or fw.name.startswith("_"):
            continue
        cdir = fw / "contracts"
        if not cdir.is_dir():
            continue
        for c in sorted(cdir.iterdir()):
            if c.is_dir() and c.name.startswith("contract_") and is_canonical(c):
                out.append((fw.name, c.name))
    return out


def load_state():
    if STATE.is_file():
        return json.loads(STATE.read_text())
    return {}


def save_state(st):
    tmp = STATE.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=0))
    tmp.replace(STATE)


def old_signal(camp: Path):
    cr = camp / "crash_report.json"
    if cr.is_file():
        try:
            d = json.loads(cr.read_text())
            return {"cls": d.get("vulnerability_signal_class") or "",
                    "detected": bool(d.get("vulnerability_signal_detected")),
                    "fk": d.get("failure_kind")}
        except Exception:
            pass
    return {}


def restore(bak, camp, p3copy):
    if p3copy is not None and p3copy.exists():
        shutil.rmtree(camp / "phase_03", ignore_errors=True)
        shutil.move(str(p3copy), str(camp / "phase_03"))
    for item in list(bak.iterdir()):
        dst = camp / item.name
        if dst.exists():
            shutil.rmtree(dst) if dst.is_dir() else dst.unlink()
        shutil.move(str(item), str(dst))
    shutil.rmtree(bak, ignore_errors=True)


print("provider base_url:", os.environ.get("ANTHROPIC_BASE_URL") or "(proj.conf)")
print("         model   :", os.environ.get("CLAUDE_MODEL") or os.environ.get("ANTHROPIC_MODEL") or "(proj.conf)")
print("         api_key :", "(env, redacted)" if os.environ.get("ANTHROPIC_API_KEY") else "(proj.conf)")
print(f"shard {SHARD_K}/{SHARD_N}  fuzz_time {args.fuzz_time}s  mode {'DRY' if args.dry else 'LIVE'}  state {STATE}\n")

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


_all = enumerate_contracts()
if args.firmware:
    want = {s.strip() for s in args.firmware.split(",") if s.strip()}
    _all = [t for t in _all if t[0] in want]
targets = [t for i, t in enumerate(_all) if i % SHARD_N == SHARD_K]
if args.limit:
    targets = targets[: args.limit]
state = load_state()
reap_orphan_fuzzers()
print(f"shard targets: {len(targets)}  already recorded: {sum(1 for t in targets if f'{t[0]}/{t[1]}' in state)}\n")

for n, (fw, cid) in enumerate(targets, 1):
    key = f"{fw}/{cid}"
    if key in state and state[key].get("result") in ("ran", "skipped", "error") and not args.dry:
        continue
    camp = RUNS / fw / "contracts" / cid
    print(f"[{n}/{len(targets)}] {key}")
    if not camp.is_dir():
        state[key] = {"result": "skipped", "reason": "missing"}; save_state(state); continue
    try:
        parent = parent_for(fw)
        rt = next((r for r in ranked_for(parent) if str(r["contract_id"]) == cid), None)
    except Exception as exc:
        state[key] = {"result": "skipped", "reason": f"parent {type(exc).__name__}"}; save_state(state); continue
    if rt is None:
        state[key] = {"result": "skipped", "reason": "not in ranked set"}; save_state(state); continue

    old = old_signal(camp)
    state_path = camp / "pipeline_state.json"
    bak = camp / f"_pre_phase7_{STAMP}"
    bak.mkdir(exist_ok=True)
    p3copy = camp / f".phase_03_before_{STAMP}"
    if (camp / "phase_03").is_dir():
        shutil.copytree(camp / "phase_03", p3copy, copy_function=shutil.copy2)
    state_copy = bak / "pipeline_state.json.snapshot"
    if state_path.is_file():
        shutil.copy2(state_path, state_copy)
    for name in MOVE:
        p = camp / name
        if p.exists():
            shutil.move(str(p), str(bak / name))

    try:
        target_state, eff = pr.load_or_initialize_campaign_target(
            parent, pipeline, rt, camp, state_path, 3, requested_start_agent=START_AGENT)
    except Exception as exc:
        restore(bak, camp, p3copy)
        state[key] = {"result": "skipped", "reason": f"checkpoint {type(exc).__name__}: {exc}"}; save_state(state); continue

    # Keep the admitted phase_03 core sources byte-identical (undo any re-freeze).
    if p3copy.exists():
        shutil.rmtree(camp / "phase_03", ignore_errors=True)
        shutil.copytree(p3copy, camp / "phase_03", copy_function=shutil.copy2)

    if eff != EXPECT_PHASE or args.dry:
        restore(bak, camp, p3copy)
        state[key] = {"result": "dry_ok" if (args.dry and eff == EXPECT_PHASE) else "skipped",
                      "resume_phase": eff, "reason": "" if eff == EXPECT_PHASE else f"phase {eff} != {EXPECT_PHASE}"}
        save_state(state)
        print("   ->", state[key]); continue

    shutil.rmtree(p3copy, ignore_errors=True)
    target_state["fuzz_max_total_time"] = int(args.fuzz_time)
    t0 = time.time()
    try:
        status = pr.run_campaign_target_phases(
            target_state, pipeline, camp, state_path, eff, args.agent_timeout, False,
            stop_after_phase=None, start_agent=START_AGENT, end_agent=None)
    except Exception as exc:
        state[key] = {"result": "error", "error": f"{type(exc).__name__}: {exc}", "backup": str(bak)}
        save_state(state); print("   -> error", state[key]["error"]); continue

    new = old_signal(camp)
    a9 = camp / "phase_07/agent9_seed_generator/agent9_seed_generator_output.json"
    ai_new = None
    if a9.is_file():
        try:
            o = json.loads(a9.read_text()); o = o.get("output") or o; ai_new = o.get("ai_seed_count")
        except Exception:
            pass
    rec = {"result": "ran", "campaign_status": status, "ai_new": ai_new,
           "old_cls": old.get("cls"), "old_detected": old.get("detected"),
           "new_cls": new.get("cls"), "new_detected": new.get("detected"),
           "seconds": round(time.time() - t0), "backup": str(bak)}
    state[key] = rec; save_state(state)
    print("   ->", {k: rec[k] for k in ("campaign_status", "ai_new", "old_cls", "new_cls", "seconds")})

print(f"\ndone shard {SHARD_K}/{SHARD_N}. state: {STATE}")
