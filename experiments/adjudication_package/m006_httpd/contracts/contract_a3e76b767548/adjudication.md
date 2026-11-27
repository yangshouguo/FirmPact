# Adjudication — m006_httpd / contract_a3e76b767548

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : hook_signal
- sink_function  : fopen
- failure        : vulnerability_trigger / confirmed_non_memory_vulnerability
- crash site     : #12 0x566d1ae6 in get_ifconfig_resetting_bytes /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_a3e76b767548/phase_05/agent7_fuzzer_generator/integration_sources/000_get_ifconfig_resetting_bytes.c:86:14
- trigger bytes  : `2e2e2f2e2e2f2e2e2f2e2e2f6574632f706173737764002f7661722f6574632f686e61706173737764`  (crash-a4a0328e12d37d31caa161f840dd3f12b0058781)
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
- B2 controllability: < is the trigger-critical argument (fopen arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
