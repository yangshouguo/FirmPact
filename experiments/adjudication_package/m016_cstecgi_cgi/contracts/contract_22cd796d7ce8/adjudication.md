# Adjudication — m016_cstecgi_cgi / contract_22cd796d7ce8

## Gate A — bug exists (crash side, auto-derived)
- candidate_kind : oom
- sink_function  : system
- failure        : libfuzzer_oom / target_or_unknown_oom
- crash site     : (no firmware frame recorded)
- trigger bytes  : `636d64206563686f204649524d4655815a5a2069642075745474747474636d64206563686f204649524d46555a5a20696420756e616d65202d74747474747474`  (oom-f6184c532d0a82cb0a13332502d14bbbda14bfaf)
- sink arg sample: iwpriv ra0 set WscGenPinCode=1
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
