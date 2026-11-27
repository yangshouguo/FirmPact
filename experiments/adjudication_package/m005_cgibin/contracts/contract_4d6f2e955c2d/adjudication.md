# Adjudication — m005_cgibin / contract_4d6f2e955c2d

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : hook_signal
- sink_function  : popen
- failure        : vulnerability_trigger / confirmed_non_memory_vulnerability
- crash site     : #12 0x567900c7 in sub_415EA0 /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_4d6f2e955c2d/phase_05/agent7_fuzzer_generator/integration_sources/000_sub_415EA0.c:93:8
- trigger bytes  : `26266964`  (crash-90004dfe3ae72652866d4f40d27c4e7b4d3159f2)
- sink arg sample: &&id
- input controls sink arg? contains_fuzz_bytes=True input_influence_status=runtime_observed
- reproduce      : see meta.json "replay_command" (fuzz binary omitted; rebuild from sources)

Files here: crash_report.json, trigger_input.bin, integration_source.c (crash line),
fuzzer_driver.c (Seed ABI), spsc.json (entry/sink identity).

## Gate B — reachable & controlled (firmware side, FILL THIS IN)
Use `../export_for_ai/` (function_index.txt, pointers.txt, exports.txt, strings.txt,
imports.txt, decompile/, callsite_evidence/) and `../target_binary/`.

- B1 reachability : < Called-by chain to a network entry? direct / indirect(ptr-table,
                      dlsym/plugin hook) / none >  ->  reachable = yes | no
- B2 controllability: < is the trigger-critical argument (popen arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
