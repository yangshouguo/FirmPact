# Adjudication — m002_httpd / contract_58488b2ece06

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : memory_crash
- sink_function  : connect
- failure        : memory_corruption_crash / asan_addresssanitizer
- crash site     : #6 0x566e53b6 in sub_41FD64 /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_58488b2ece06/phase_05/agent7_fuzzer_generator/integration_sources/000_reconstruction.c:47:3
- trigger bytes  : `2539393939393939393964`  (crash-c8eb3095b9313d143efeea05611be2456c1a9f8c)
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
- B2 controllability: < is the trigger-critical argument (connect arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
