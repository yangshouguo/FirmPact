# Adjudication — m014_cgibin_reva / contract_14c2594946b2

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : hook_signal
- sink_function  : printf
- failure        : vulnerability_trigger / confirmed_non_memory_vulnerability
- crash site     : #12 0x566eb8f4 in sub_40F8A0 /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_14c2594946b2/phase_05/agent7_fuzzer_generator/integration_sources/000_contract_14c2594946b2.c:80:10
- trigger bytes  : `2570257025702570`  (crash-c99d22210b3a4b24115be1b23f07295dde0d62e5)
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
- B2 controllability: < is the trigger-critical argument (printf arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
