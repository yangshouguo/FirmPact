# Adjudication — m016_cstecgi_cgi / contract_2260c0bcb02e

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : oom
- sink_function  : strcpy
- failure        : libfuzzer_oom / target_or_unknown_oom
- crash site     : (no firmware frame recorded)
- trigger bytes  : `ededededededededededededededededff860052008000edededff00520080004dededededededededededededededff00520080004dd9b3b3b3b300eeb3b3b3`  (oom-04211115a71b28a511d4a232fbb6b9c2b78c953c)
- sink arg sample: (none)
- input controls sink arg? contains_fuzz_bytes= input_influence_status=
- reproduce      : see meta.json "replay_command" (fuzz binary omitted; rebuild from sources)

Files here: crash_report.json, trigger_input.bin, integration_source.c (crash line),
fuzzer_driver.c (Seed ABI), spsc.json (entry/sink identity).

## Gate B — reachable & controlled (firmware side, FILL THIS IN)
Use `../export_for_ai/` (function_index.txt, pointers.txt, exports.txt, strings.txt,
imports.txt, decompile/, callsite_evidence/) and `../target_binary/`.

- B1 reachability : < Called-by chain to a network entry? direct / indirect(ptr-table,
                      dlsym/plugin hook) / none >  ->  reachable = yes | no
- B2 controllability: < is the trigger-critical argument (strcpy arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
