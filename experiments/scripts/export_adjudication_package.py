#!/usr/bin/env python3
"""Package every finding candidate + its evidence into a per-firmware handoff
bundle for human adjudication, and emit the scoring script that turns the
filled-in verdicts back into the RQ3/RQ4 numbers.

RUN THIS to produce the package (read-only on fresh_runs):
    python3 export_adjudication_package.py [--runs-root DIR] [--out DIR] [--tar]

Layout (organized BY FIRMWARE):
    <out>/
      README.md  README_CN.md
      adjudication_form.xlsx             # made by make_adjudication_form.py
      adjudication_candidates.csv        # one row per candidate, blank verdicts
      score_adjudication.py
      <firmware>/
        export_for_ai/                   # FULL IDA export (gate B: reachability)
        target_binary/<name>             # ORIGINAL firmware binary (gate B)
        contracts/<contract_id>/         # gate A: crash-side evidence
          crash_report.json
          trigger_input.bin
          integration_source.c           # reconstructed source compiled into harness
          fuzzer_driver.c                # Seed ABI (input bytes -> params)
          spsc.json                      # entry/sink identity
          sink_observations.jsonl
          stderr_tail.txt
          meta.json
          adjudication.md                # pre-filled gate-A + blank gate-B verdict

Candidate = any contract whose campaign reported a hook vulnerability signal OR
a crash/OOM/resource artifact.  The adjudicator fills verdict / fp_cause /
cve_id / finding_class in the CSV (and/or each contract's adjudication.md),
then score_adjudication.py recomputes RQ3 (ACR/FPR) and RQ4.

Two-gate methodology (see README):
  Gate A  bug-exists   : reconstructed line matches original decompile +
                         sanitizer crash at a firmware source line + root cause.
  Gate B  reachable    : B1 a real caller/dispatch chain reaches the entry from
          & controlled    a network input; B2 the trigger-critical argument is
                           attacker-derived, not a fixed constant.
"""
import argparse, csv, glob, hashlib, json, os, shutil, subprocess
from collections import Counter

ap = argparse.ArgumentParser()
ap.add_argument("--runs-root", default="/root/usenix-firmfuzz-paper/experiment_SP/fresh_runs")
ap.add_argument("--out", default="/root/usenix-firmfuzz-paper/experiment_SP/adjudication_package")
ap.add_argument("--max-trigger-bytes", type=int, default=65536, help="cap copied trigger input size")
ap.add_argument("--no-export", action="store_true", help="skip copying export_for_ai (debug/small)")
ap.add_argument("--tar", action="store_true", help="also produce <out>.tar.gz")
args = ap.parse_args()

RUNS = args.runs_root
OUT = args.out
EXCLUDE = ("_pre_", "_pilot", "_replay", "expansion", "_pilots_archive")

if os.path.exists(OUT):
    shutil.rmtree(OUT)
os.makedirs(OUT)


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def jsonl_head(path, n=50):
    rows = []
    if path and os.path.isfile(path):
        with open(path, errors="replace") as f:
            for i, line in enumerate(f):
                if i >= n:
                    break
                line = line.strip()
                if line:
                    rows.append(line)
    return rows


def first_existing(paths):
    for p in paths or []:
        if p and os.path.isfile(p):
            return p
    return None


def one_glob(pattern):
    hits = sorted(glob.glob(pattern))
    return hits[0] if hits else None


def classify(d):
    if d.get("vulnerability_signal_detected"):
        return "hook_signal"
    fk = d.get("failure_kind") or ""
    return {"memory_corruption_crash": "memory_crash", "libfuzzer_oom": "oom",
            "harness_resource_artifact": "resource"}.get(fk, "")


def hex_preview(path, n=64):
    try:
        return open(path, "rb").read(n).hex()
    except OSError:
        return ""


def first_firmware_frame(d):
    """First ASAN frame that points at reconstructed firmware source (file:line),
    skipping libFuzzer/harness frames -> the gate-A crash site. The frame list
    lives under vulnerability_evidence (fallback to top level)."""
    frames = (d.get("vulnerability_evidence") or {}).get("firmware_stack_frames") \
        or d.get("firmware_stack_frames") or []
    for fr in frames:
        if (("integration_sources" in fr or "core_sources" in fr) and ".c:" in fr):
            return fr.strip()
    return ""


def spsc_sink_identity(spsc_path):
    """Sink function name from the SPSC sink_events[0] (memory-crash fallback)."""
    if not spsc_path or not os.path.isfile(spsc_path):
        return ""
    try:
        ev = (json.load(open(spsc_path)).get("sink_events") or [])
        return ev[0].get("identity") or ev[0].get("source_callee") or "" if ev else ""
    except Exception:
        return ""


# ---- per-firmware assets (export_for_ai + original binary), done once each ----
_fw_done = set()


def firmware_export_dir(fw):
    inp = os.path.join(RUNS, fw, "phase_02/agent3_call_graph_slicer/agent3_call_graph_slicer_input.json")
    if os.path.isfile(inp):
        try:
            return json.load(open(inp)).get("ida_export_dir") or ""
        except Exception:
            return ""
    return ""


def firmware_target_binary(fw):
    st = os.path.join(RUNS, fw, "pipeline_state.json")
    if os.path.isfile(st):
        try:
            return json.load(open(st)).get("target_binary") or ""
        except Exception:
            return ""
    return ""


def ensure_firmware_assets(fw):
    """Copy export_for_ai (full) + original target binary into <out>/<fw>/. Once per fw."""
    rec = {"export_for_ai": "", "target_binary": "", "target_binary_sha256": ""}
    fwdir = os.path.join(OUT, fw)
    os.makedirs(os.path.join(fwdir, "contracts"), exist_ok=True)

    ex = firmware_export_dir(fw)
    if ex and os.path.isdir(ex) and not args.no_export:
        dest = os.path.join(fwdir, "export_for_ai")
        if not os.path.exists(dest):
            shutil.copytree(ex, dest, symlinks=True)
        rec["export_for_ai"] = f"{fw}/export_for_ai"

    tb = firmware_target_binary(fw)
    if tb and os.path.isfile(tb):
        dest = os.path.join(fwdir, "target_binary", os.path.basename(tb))
        if not os.path.exists(dest):
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy2(tb, dest)
        rec["target_binary"] = f"{fw}/target_binary/{os.path.basename(tb)}"
        rec["target_binary_sha256"] = _sha256(tb)
    return rec


_fw_assets = {}


def firmware_assets(fw):
    if fw not in _fw_assets:
        _fw_assets[fw] = ensure_firmware_assets(fw)
    return _fw_assets[fw]


ADJ_MD = """# Adjudication — {fw} / {cid}

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : {kind}
- sink_function  : {sink}
- failure        : {fk} / {fsub}
- crash site     : {frame}
- trigger bytes  : `{trig_hex}`  ({trig_name})
- sink arg sample: {arg}
- input controls sink arg? contains_fuzz_bytes={cfb} input_influence_status={iis}
- reproduce      : see meta.json "replay_command" (fuzz binary omitted; rebuild from sources)

Files here: crash_report.json, trigger_input.bin, integration_source.c (crash line),
fuzzer_driver.c (Seed ABI), spsc.json (entry/sink identity).

## Gate B — reachable & controlled (firmware side, FILL THIS IN)
Use `../export_for_ai/` (function_index.txt, pointers.txt, exports.txt, strings.txt,
imports.txt, decompile/, callsite_evidence/) and `../target_binary/`.

- B1 reachability : < Called-by chain to a network entry? direct / indirect(ptr-table,
                      dlsym/plugin hook) / none >  ->  reachable = yes | no
- B2 controllability: < is the trigger-critical argument ({sink} arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
"""

rows = []
for cr in sorted(glob.glob(f"{RUNS}/*/contracts/contract_*/crash_report.json")):
    if any(t in cr for t in EXCLUDE):
        continue
    try:
        d = json.load(open(cr))
    except Exception:
        continue
    kind = classify(d)
    if not kind:
        continue

    cdir_src = os.path.dirname(cr)                       # .../contracts/<cid>
    fw = cr.split("/contracts/")[0].split("/")[-1]
    cid = cr.split("/contracts/")[1].split("/")[0]
    assets = firmware_assets(fw)

    cdir = os.path.join(OUT, fw, "contracts", cid)
    os.makedirs(cdir, exist_ok=True)

    # --- gate-A evidence ---
    shutil.copy2(cr, os.path.join(cdir, "crash_report.json"))

    sink_report = (d.get("sink_observation_summary") or {}).get("report")
    sink_lines = jsonl_head(sink_report)
    if sink_lines:
        open(os.path.join(cdir, "sink_observations.jsonl"), "w").write("\n".join(sink_lines))
    open(os.path.join(cdir, "stderr_tail.txt"), "w").write(str(d.get("stderr_tail") or "")[-6000:])

    trigger = first_existing((d.get("trigger_artifacts") or []) + (d.get("crash_artifacts") or []) +
                             (d.get("oom_artifacts") or []) + (d.get("timeout_artifacts") or []))
    trig_name = trig_hex = ""
    if trigger:
        trig_name = os.path.basename(trigger)
        trig_hex = hex_preview(trigger)
        if os.path.getsize(trigger) <= args.max_trigger_bytes:
            shutil.copy2(trigger, os.path.join(cdir, "trigger_input.bin"))
        else:
            with open(trigger, "rb") as s, open(os.path.join(cdir, "trigger_input.bin.head"), "wb") as o:
                o.write(s.read(args.max_trigger_bytes))

    integ = one_glob(f"{cdir_src}/phase_05/agent7_fuzzer_generator/integration_sources/*.c")
    if integ:
        shutil.copy2(integ, os.path.join(cdir, "integration_source.c"))
    driver = one_glob(f"{cdir_src}/phase_05/agent7_fuzzer_generator/*_fuzzer.c")
    if driver:
        shutil.copy2(driver, os.path.join(cdir, "fuzzer_driver.c"))
    spsc = one_glob(f"{cdir_src}/phase_02/spsc/{cid}/*.spsc.json")
    if spsc:
        shutil.copy2(spsc, os.path.join(cdir, "spsc.json"))

    first_sink = {}
    if sink_lines:
        try:
            first_sink = json.loads(sink_lines[0])
        except Exception:
            first_sink = {}

    meta = {
        "firmware": fw, "contract_id": cid, "candidate_kind": kind,
        "signal_class": d.get("vulnerability_signal_class") or "",
        "sink_function": d.get("vulnerability_signal_sink") or first_sink.get("sink")
            or spsc_sink_identity(os.path.join(cdir, "spsc.json")) or "",
        "signal_reason": d.get("vulnerability_signal_reason") or "",
        "failure_kind": d.get("failure_kind") or "", "failure_subtype": d.get("failure_subtype") or "",
        "crash_site": first_firmware_frame(d),
        "export_for_ai": assets["export_for_ai"],
        "target_binary": assets["target_binary"], "target_binary_sha256": assets["target_binary_sha256"],
        "fuzz_harness_path": (d.get("command") or [None])[0] or "",
        "seed_dir": (d.get("command") or [None, ""])[1] if len(d.get("command") or []) > 1 else "",
        "trigger_artifact": trig_name, "trigger_hex_preview": trig_hex,
        "argument_sample": first_sink.get("argument_sample", ""),
        "contains_fuzz_bytes": first_sink.get("contains_fuzz_bytes", ""),
        "input_influence_status": first_sink.get("input_influence_status", ""),
        "shell_metacharacter_preservation": first_sink.get("shell_metacharacter_preservation", ""),
        "side_effect_blocked": first_sink.get("side_effect_blocked", ""),
        "artifact_origin": d.get("artifact_origin") or "",
        "elapsed_seconds_TTE": round(d.get("elapsed_seconds") or 0, 3),
        "replay_command": " ".join(str(x) for x in (d.get("command") or [])),
        "state_model_ref": d.get("firmware_state_model_ref") or "",
        "evidence_dir": f"{fw}/contracts/{cid}",
    }
    json.dump(meta, open(os.path.join(cdir, "meta.json"), "w"), indent=1)

    open(os.path.join(cdir, "adjudication.md"), "w").write(ADJ_MD.format(
        fw=fw, cid=cid, kind=kind, sink=meta["sink_function"] or "?",
        fk=meta["failure_kind"], fsub=meta["failure_subtype"],
        frame=meta["crash_site"] or "(no firmware frame recorded)",
        trig_hex=trig_hex or "(none)", trig_name=trig_name or "-",
        arg=meta["argument_sample"] or "(none)",
        cfb=meta["contains_fuzz_bytes"], iis=meta["input_influence_status"]))

    row = {k: meta[k] for k in meta if k != "replay_command"}
    row.update({"verdict": "", "fp_cause": "", "cve_id": "", "finding_class": "", "reviewer": "", "notes": ""})
    rows.append(row)

# ---- master CSV ----
fields = ["firmware", "contract_id", "candidate_kind", "signal_class", "sink_function", "signal_reason",
          "failure_kind", "failure_subtype", "crash_site", "argument_sample", "contains_fuzz_bytes",
          "input_influence_status", "shell_metacharacter_preservation", "side_effect_blocked",
          "artifact_origin", "trigger_artifact", "trigger_hex_preview", "elapsed_seconds_TTE",
          "export_for_ai", "target_binary", "target_binary_sha256", "fuzz_harness_path", "seed_dir",
          "state_model_ref", "evidence_dir",
          "verdict", "fp_cause", "cve_id", "finding_class", "reviewer", "notes"]
with open(os.path.join(OUT, "adjudication_candidates.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)

# ---- README (EN + CN) ----
README_EN = """# Finding-candidate adjudication package (per-firmware)

Organized by firmware:

    <firmware>/
      export_for_ai/        FULL IDA export  (gate B: reachability / xrefs)
      target_binary/<name>  original firmware binary  (gate B: .so / disasm)
      contracts/<cid>/      gate-A crash-side evidence + adjudication.md

Top level:

    adjudication_form.xlsx          fill-in table, one row per candidate (START HERE)
    adjudication_candidates.csv     same rows as CSV (machine-readable, blank verdicts)
    score_adjudication.py           RQ3/RQ4 scorer for the filled CSV
    README.md / README_CN.md        this file / Chinese version

The fuzz harness binary is NOT shipped; rebuild from `integration_source.c` +
`fuzzer_driver.c` if you want to replay (replay_command is in meta.json).

## Quick start
1. Open `adjudication_form.xlsx`, tab **Adjudication** (130 rows). Gray columns are
   auto-filled evidence (read only); fill only the **yellow** columns.
2. For each row open `<firmware>/contracts/<cid>/adjudication.md` (pre-filled gate A)
   and use `<firmware>/export_for_ai/` + `target_binary/` for gate B.
3. Save the tab as `adjudication_candidates.csv` (same column names) or return the xlsx.

## Two-gate confirmation methodology
A candidate becomes a CONFIRMED firmware vulnerability only if BOTH gates pass.

**Gate A - bug exists** (crash side, satisfied by inclusion):
 1. reproducible sanitizer crash;
 2. first firmware stack frame is reconstructed source (`crash_site`), not harness;
 3. that line matches the ORIGINAL `export_for_ai/decompile/<addr>.c` (faithfulness);
 4. a concrete root cause (alloc-size vs copy/format/command mismatch).
 (A few memory_crash rows have no auto-resolved `crash_site`; locate it in stderr_tail.txt.)

**Gate B - reachable & controlled** (firmware side, the human task):
 - **B1 reachability**: does a real caller chain reach the entry from a network
   input? Check `function_index.txt` Called-by; if `none`, check `pointers.txt`
   for a function-pointer / dynamic-symbol table slot and whether a dispatcher
   (dlsym/plugin hook, e.g. lighttpd `plugins_call_handle_*`) reaches it.
 - **B2 controllability**: is the trigger-critical argument attacker-derived or a
   fixed constant? Trace the real call-site expression (`callsite_evidence/`,
   the plugin `.so`); watch for a caller-side integer underflow producing the
   trigger value.

Verdict matrix: A & B1 & B2 -> confirmed; A & B1 & !B2 -> false_positive(param
not controllable); A & !B1 -> non_vuln(real but unreachable); !A -> drop.

## Columns the adjudicator fills (yellow in the xlsx; same names in the CSV)
- **verdict**: confirmed | false_positive | non_vuln
- **B1_reachable / B2_controlled**: yes | no | unclear
- **fp_cause** (if false_positive): contract_scope | host_model | other
- **cve_id** (if confirmed): matching public CVE, or blank for 0-day
- **finding_class** (if confirmed): command_injection / path_traversal /
  stack_overflow / memory_corruption / format_string / ssrf
- reviewer, notes: free text

## After adjudication
`python3 score_adjudication.py adjudication_candidates.csv` -> RQ3 (ACR/FPR,
FP-cause split) and RQ4 (confirmed findings, class split, CVE status). Nothing
is auto-filled; numbers come only from the verdict columns.

## Regenerating
`export_adjudication_package.py` wipes and rebuilds this whole directory (including
the xlsx). Re-create the form afterwards with `make_adjudication_form.py <this dir>`
(needs openpyxl). Do not re-run it over a package that already holds verdicts.
"""

README_CN = """# 发现候选裁决包(按固件组织)

目录按固件组织:

    <固件>/
      export_for_ai/        完整 IDA 导出(闸门 B:可达性 / 交叉引用)
      target_binary/<名称>  原始固件二进制(闸门 B:插件 .so / 反汇编)
      contracts/<cid>/      闸门 A 崩溃侧证据 + adjudication.md

顶层文件:

    adjudication_form.xlsx          裁决填写表,每个候选一行(从这里开始)
    adjudication_candidates.csv     同样的行,CSV 格式(机器可读,裁决列留空)
    score_adjudication.py           对回填后的 CSV 计算 RQ3/RQ4
    README.md / README_CN.md        英文版 / 本中文版

不提供 fuzz harness 可执行文件;如需复现,用 `integration_source.c` +
`fuzzer_driver.c` 重新编译(复现命令见 meta.json 的 replay_command)。

## 快速开始
1. 打开 `adjudication_form.xlsx` 的 **Adjudication** 页(130 行)。灰色列是自动填好的
   证据(只读),只填**黄色**列。
2. 每一行打开 `<固件>/contracts/<cid>/adjudication.md`(已预填闸门 A),闸门 B 用
   `<固件>/export_for_ai/` 与 `target_binary/` 判断。
3. 把该页另存为 `adjudication_candidates.csv`(列名不变),或直接回传 xlsx。

## 双闸门确认方法论
候选必须**同时通过两道闸门**才算确认的固件漏洞。

**闸门 A - 缺陷存在**(崩溃侧,入包即满足):
 1. sanitizer 崩溃可复现;
 2. 首个固件栈帧落在重构源码(`crash_site`),而非 harness;
 3. 该行与原始 `export_for_ai/decompile/<addr>.c` 逐行一致(忠实性);
 4. 根因明确(分配大小与拷贝/格式串/命令串不匹配)。
 (少数 memory_crash 行未能自动解析 `crash_site`,请到 stderr_tail.txt 中人工定位。)

**闸门 B - 可达且可控**(固件侧,人工完成):
 - **B1 可达性**:是否存在从网络输入到该入口函数的真实调用链?查看
   `function_index.txt` 的 Called-by;若为 `none`,再查 `pointers.txt` 中是否有函数指针 /
   动态符号表槽位,以及是否有分发器(dlsym / 插件钩子,如 lighttpd 的
   `plugins_call_handle_*`)能到达它。
 - **B2 可控性**:触发所需的关键参数是攻击者可推导的,还是固定常量?追踪真实调用点的
   实参表达式(`callsite_evidence/`、插件 `.so`);注意调用方一侧的整数下溢造成触发值。

裁决矩阵:A 且 B1 且 B2 -> confirmed;A 且 B1 且 非B2 -> false_positive(参数不可控);
A 且 非B1 -> non_vuln(真实但不可达);非A -> 丢弃。

## 裁决人需填写的列(xlsx 中为黄色,CSV 中同名)
- **verdict**:confirmed | false_positive | non_vuln
- **B1_reachable / B2_controlled**:yes | no | unclear
- **fp_cause**(仅 false_positive):contract_scope | host_model | other
- **cve_id**(仅 confirmed):对应公开 CVE;0-day 留空
- **finding_class**(仅 confirmed):command_injection / path_traversal /
  stack_overflow / memory_corruption / format_string / ssrf
- reviewer、notes:自由文本

## 裁决完成之后
`python3 score_adjudication.py adjudication_candidates.csv` -> 计算 RQ3(ACR/FPR、
假阳原因分布)与 RQ4(确认发现数、类别分布、CVE 状态)。不会自动填写任何裁决,
数字只来自 verdict 相关列。

## 重新生成
`export_adjudication_package.py` 会清空并重建整个目录(包括 xlsx)。重导之后用
`make_adjudication_form.py <本目录>` 重新生成表格(需要 openpyxl)。
不要在已经含有裁决结果的包上重新运行导出。
"""
open(os.path.join(OUT, "README.md"), "w").write(README_EN)
open(os.path.join(OUT, "README_CN.md"), "w").write(README_CN)

# ---- scoring script (unchanged logic) ----
open(os.path.join(OUT, "score_adjudication.py"), "w").write(r'''#!/usr/bin/env python3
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
''')

print(f"candidates packaged: {len(rows)}")
print("by firmware:", dict(Counter(r["firmware"] for r in rows)))
print("by kind:", dict(Counter(r["candidate_kind"] for r in rows)))
print("output dir:", OUT)
if args.tar:
    tarball = OUT + ".tar.gz"
    subprocess.run(["tar", "-czf", tarball, "-C", os.path.dirname(OUT), os.path.basename(OUT)], check=True)
    print("tarball:", tarball, f"({os.path.getsize(tarball)//(1024*1024)} MB)")
print("\nhand <firmware>/ dirs + adjudication_candidates.csv to reviewers; after verdicts, run score_adjudication.py")
