# Finding-candidate adjudication package (per-firmware)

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
