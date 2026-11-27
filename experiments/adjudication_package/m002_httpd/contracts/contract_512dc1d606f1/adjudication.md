# Adjudication — m002_httpd / contract_512dc1d606f1

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : hook_signal
- sink_function  : sendto
- failure        : vulnerability_trigger / confirmed_non_memory_vulnerability
- crash site     : (no firmware frame recorded)
- trigger bytes  : `2541412e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e6e6e6e6eeeeeeeeeeeeeeeeeeeeeeeee0affffffffffffff7777777725777777777777777777`  (crash-6a0032c6b91c90d8702e15972c92e8325195431d)
- sink arg sample: (none)
- input controls sink arg? contains_fuzz_bytes=False input_influence_status=not_observed
- reproduce      : see meta.json "replay_command" (fuzz binary omitted; rebuild from sources)

Files here: crash_report.json, trigger_input.bin, integration_source.c (crash line),
fuzzer_driver.c (Seed ABI), spsc.json (entry/sink identity).

## Gate B — reachable & controlled (firmware side, FILL THIS IN)
Use `../export_for_ai/` (function_index.txt, pointers.txt, exports.txt, strings.txt,
imports.txt, decompile/, callsite_evidence/) and `../target_binary/`.

- B1 reachability : < Called-by chain to a network entry? direct / indirect(ptr-table,
                      dlsym/plugin hook) / none >  ->  reachable = yes | no
- B2 controllability: < is the trigger-critical argument (sendto arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
