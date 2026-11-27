# Adjudication — m001_httpd / contract_11f032c06163

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : hook_signal
- sink_function  : system
- failure        : vulnerability_trigger / confirmed_non_memory_vulnerability
- crash site     : #12 0x56795e1e in sub_4FDCC0 /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m001_httpd/contracts/contract_11f032c06163/phase_05/agent7_fuzzer_generator/integration_sources/000_contract_11f032c06163_reconstruct.c:310:3
- trigger bytes  : `7b0a202022736565645f7265636f726473223a205b0a202020207b0a20202020202022736565645f6964223a2022736565645f303132222c0a20202020202022`  (crash-63d58d20ede6c98a1f87d3c2b87240a2b42db419)
- sink arg sample: wlanconfig ath1 list sta > /tmp/mainStations
- input controls sink arg? contains_fuzz_bytes=False input_influence_status=not_observed
- reproduce      : see meta.json "replay_command" (fuzz binary omitted; rebuild from sources)

Files here: crash_report.json, trigger_input.bin, integration_source.c (crash line),
fuzzer_driver.c (Seed ABI), spsc.json (entry/sink identity).

## Gate B — reachable & controlled (firmware side, FILL THIS IN)
Use `../export_for_ai/` (function_index.txt, pointers.txt, exports.txt, strings.txt,
imports.txt, decompile/, callsite_evidence/) and `../target_binary/`.

- B1 reachability : < Called-by chain to a network entry? direct / indirect(ptr-table,
                      dlsym/plugin hook) / none >  ->  reachable = yes | no
- B2 controllability: < is the trigger-critical argument (system arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
