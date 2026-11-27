# Adjudication — dir-818lw_reva / contract_677bbda78f4f

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : hook_signal
- sink_function  : popen
- failure        : vulnerability_trigger / confirmed_non_memory_vulnerability
- crash site     : #12 0x566f6358 in sub_4131D4 /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-818lw_reva/contracts/contract_677bbda78f4f/phase_05/agent7_fuzzer_generator/integration_sources/000_reconstruction.c:58:8
- trigger bytes  : `60696460`  (crash-a246cf42904edc372635fad1cfee6c42a7fa5399)
- sink arg sample: xmldbc -g /portal/entry:/name
- input controls sink arg? contains_fuzz_bytes=False input_influence_status=not_observed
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
