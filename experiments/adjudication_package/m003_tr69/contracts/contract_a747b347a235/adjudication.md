# Adjudication — m003_tr69 / contract_a747b347a235

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : memory_crash
- sink_function  : vsprintf
- failure        : memory_corruption_crash / asan_addresssanitizer
- crash site     : NEW_FUNC[2/7]: 0x5676c858 in ixmlNode_free_new /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m003_tr69/contracts/contract_a747b347a235/phase_05/agent7_fuzzer_generator/integration_sources/000_reconstruction.c:466
- trigger bytes  : `48545450256f6e746578743a20485454505f534f4150414354494f4e2069732074000000000000686520534f4150416374696f6e206865616465722073746f72`  (crash-3301e05bfa7bd20e2c476c801eb0e2df2908aabe)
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
- B2 controllability: < is the trigger-critical argument (vsprintf arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
