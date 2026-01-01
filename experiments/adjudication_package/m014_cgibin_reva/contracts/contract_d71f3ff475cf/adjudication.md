# Adjudication — m014_cgibin_reva / contract_d71f3ff475cf

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : memory_crash
- sink_function  : strcpy
- failure        : memory_corruption_crash / asan_stack-buffer-overflow
- crash site     : NEW_FUNC[1/1]: 0x566ba328 in strcpy /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m014_cgibin_reva/contracts/contract_d71f3ff475cf/phase_05/agent7_fuzzer_generator/integration_sources/002_strcpy.c:16
- trigger bytes  : `792affff3a3a666666663add79792affff3a3a666666663add792affff3a3a66662affff3a3a666666663add`  (crash-badbc47016d713e1c43cbf143fbe6b4c6e5f6a14)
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
