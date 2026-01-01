# Adjudication — m006_httpd / contract_5f36ee7fb8a9

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : memory_crash
- sink_function  : free
- failure        : memory_corruption_crash / asan_addresssanitizer
- crash site     : /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m006_httpd/contracts/contract_5f36ee7fb8a9/phase_03/core_sources/auth_check_time.c:51:13: runtime error: signed integer overflow: 12 * 2147483647 cannot be represented in type 'int'
- trigger bytes  : `38383838383838383838383838383838383838383838383838383838383838383838383838383838383838383838383838383838383838383838383838383838`  (crash-69e88fa43be934ff446e740ed170183cf269ae4b)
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
- B2 controllability: < is the trigger-critical argument (free arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
