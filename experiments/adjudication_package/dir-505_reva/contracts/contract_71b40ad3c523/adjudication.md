# Adjudication — dir-505_reva / contract_71b40ad3c523

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : memory_crash
- sink_function  : strcpy
- failure        : memory_corruption_crash / asan_stack-buffer-overflow
- crash site     : #2 0x56747a3b in replace_special_char /root/usenix-firmfuzz-paper/experiment_SP/fresh_runs/dir-505_reva/contracts/contract_71b40ad3c523/phase_05/agent7_fuzzer_generator/integration_sources/005_replace_special_char.c:88:7
- trigger bytes  : `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f`  (crash-c6138d514ffa2135bfce0ed0b8fac65669917ec7)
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
