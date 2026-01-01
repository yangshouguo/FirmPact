# Adjudication — m002_httpd / contract_628d1317fed0

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : memory_crash
- sink_function  : vsnprintf
- failure        : memory_corruption_crash / asan_addresssanitizer
- crash site     : #3 0x5676a8d4 in sub_41B590 /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/m002_httpd/contracts/contract_628d1317fed0/phase_05/agent7_fuzzer_generator/integration_sources/000_reconstruction.c:180:3
- trigger bytes  : `253130373337343138323473`  (crash-b639a0a35356aba9d709ed0ca2d083d16dfca122)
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
- B2 controllability: < is the trigger-critical argument (vsnprintf arg) attacker-derived
                      or a fixed constant? trace the real call-site expression >  ->  controlled = yes | no

## Verdict (mirror into adjudication_candidates.csv)
- verdict      : confirmed | false_positive | non_vuln
- fp_cause     : contract_scope | host_model | other     (only if false_positive)
- cve_id       : <CVE or blank if 0-day>                 (only if confirmed)
- finding_class: command_injection | path_traversal | stack_overflow | memory_corruption | format_string | ssrf
- reviewer     :
- notes        :
