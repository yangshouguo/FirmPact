# Adjudication — m005_cgibin / contract_673b55e3df4f

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : hook_signal
- sink_function  : system
- failure        : vulnerability_trigger / confirmed_non_memory_vulnerability
- crash site     : #12 0x566bd386 in lxmldbc_system /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m005_cgibin/contracts/contract_673b55e3df4f/phase_05/agent7_fuzzer_generator/integration_sources/000_sub_40FDC4.c:167:10
- trigger bytes  : `75726e3a736368656d61732d75706e702d6f72673a736572766963653a57414e4950436f6e6e3a313b6563686f204649524d46555a5a`  (crash-cfa9634616ce1e4ada41bd1dcdb54106579b9f39)
- sink arg sample: /etc/scripts/wps.sh upnp:gdi > /dev/console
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
