# Adjudication — m013_cgibin / contract_bc54caf29d81

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : hook_signal
- sink_function  : system
- failure        : vulnerability_trigger / confirmed_non_memory_vulnerability
- crash site     : #12 0x567854f6 in lxmldbc_system /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m013_cgibin/contracts/contract_bc54caf29d81/phase_05/agent7_fuzzer_generator/integration_sources/000_reconstruction.c:51:10
- trigger bytes  : `485454505f53543d757569643a3b6563686f204649524d46555a5a0052454d4f54455f414444523d6669726d66757a7a3b6563686f204649524d46555a5a0052`  (crash-9fbad01e64a093f366892c075eca140c325d3e98)
- sink arg sample: /etc/scripts/upnp/M-SEARCH.sh uuid firmfuzz;echo FIRMFUZZ:firmfuzz;echo FIRMFUZZ firmfuzz;echo FIRMFUZZ uuid:;echo FIRMFUZZ &
- input controls sink arg? contains_fuzz_bytes=True input_influence_status=runtime_observed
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
