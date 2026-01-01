# Adjudication — dir-615_revi / contract_49f055000a55

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : memory_crash
- sink_function  : calloc
- failure        : memory_corruption_crash / asan_addresssanitizer
- crash site     : /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-615_revi/contracts/contract_49f055000a55/phase_05/agent7_fuzzer_generator/integration_sources/000_bitset_init.c:46:40: runtime error: signed integer overflow: 2147483647 + 31 cannot be represented in type 'int'
- trigger bytes  : `ffffff7f00000080ffffffff`  (crash-73e9c48b7961b28468bc23d1f69f91c750c34f7b)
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
- B2 controllability: < is the trigger-critical argument (calloc arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
