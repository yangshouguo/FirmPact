# Adjudication — m005_cgibin / contract_d71f3ff475cf

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : memory_crash
- sink_function  : strcpy
- failure        : memory_corruption_crash / asan_stack-buffer-overflow
- crash site     : #0 0x5671f248 in strcpy /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_d71f3ff475cf/phase_05/agent7_fuzzer_generator/integration_sources/000_weblogin_log.c:66:19
- trigger bytes  : `3a3a666666663a6666ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff662c`  (crash-d33cfd5d928b771ff42c5da8df6f38d0c8fc5f56)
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
