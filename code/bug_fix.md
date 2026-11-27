# FirmFuzz Pipeline Bug Fix Notes

Date: 2026-06-25

Branch: `pipeline_with_claude_agent_jsons`

Target used for verification:

```text
/root/FirmFuzz_pipeline/test_bins/cgibin_dir645_1.03
```

Run directory:

```text
/root/FirmFuzz_pipeline/runs/cgibin_dir645_1.03_20260624_071343_det
```

## Summary

The main goal was to make the semantic-contract/evidence-gate pipeline run automatically end-to-end on `cgibin_dir645_1.03`, including IDA-NO-MCP export, reconstruction, harness generation, compilation, fuzzing, and vulnerability evaluation.

The major failures were not in IDA export or Agent3 slicing. They were in context propagation and non-interactive Claude execution:

- Agent4 originally exceeded Claude context limits.
- Agent5 later inherited full Agent3 state and rebuilt a multi-megabyte prompt.
- Claude CLI blocked file writes in headless mode.
- Evidence gates kept the selected contract ineligible even after Agent6 compiled a valid fuzzer.
- The generated reconstructed source confirmed command-injection behavior, but Agent6 changed some original unsafe string APIs to bounded variants, so stack-overflow behavior could not be claimed from the current compiled reconstruction.

The final pipeline run completed all 6 phases and ran the fuzzer for 60 seconds.

## Issue 1: IDA-NO-MCP Export Was Not Integrated Into `main.py`

### Symptom

Running the main pipeline required a pre-existing IDA export directory. The user expected:

```text
python3 main.py /path/to/binary
```

to automatically run IDA-NO-MCP export before Agent1.

### Root Cause

IDA-NO-MCP export configuration and invocation were not part of the pipeline entrypoint. The code assumed `--ida-export-dir` had already been produced.

### Fix

Added a `main.py` wrapper around `pipeline_runner.main()` and integrated IDA-NO-MCP export into `pipeline_runner.py`.

The pipeline now:

1. Resolves the target binary.
2. Resolves the configured IDA executable.
3. Runs the IDA-NO-MCP batch export when `--ida-export-dir` is omitted.
4. Passes the generated export directory to Agent1-Agent4.

Relevant config:

```ini
[IDA_NO_MCP]
SCRIPT_PATH = /root/FirmFuzz/third_party/IDA-NO-MCP/INP.py
IDA_PATH = /root/ida/idat
EXPORT_ROOT = ./fuzz_outputs/ida_no_mcp_exports
```

Relevant CLI overrides:

```text
--ida-path
--ida-export-dir
```

## Issue 2: Claude CLI Path And IDA Path Were Hardcoded

### Symptom

The user provided:

```text
ida path: /root/ida/idat
claude cli path: /root/.local/bin/claude
```

and asked that both be configurable.

### Root Cause

The pipeline used implicit executable names or hardcoded paths instead of project configuration.

### Fix

Added config-based resolution:

```ini
[CLAUDE]
CMD = /root/.local/bin/claude

[IDA_NO_MCP]
IDA_PATH = /root/ida/idat
```

Also added environment and CLI override support:

```text
CLAUDE_CMD
IDA_NO_MCP_IDA_PATH
IDAT_PATH
IDA_PATH
--claude-cmd
--ida-path
```

## Issue 3: Agent4 Claude Context Limit Error

### Symptom

Agent4 initially failed with a Claude API context error:

```text
This model's maximum context length is 1048565 tokens.
However, you requested 2353517 tokens.
```

### Root Cause

Agent4 was receiving far too much upstream state:

- Hundreds of Agent3 slices.
- Full semantic contracts for all discovered source-to-sink paths.
- Recursive/legacy `source_to_sink_contract` fields.
- Large nested quality/reason fields.

This contradicted the paper's intended semantic-contract model: Agent4 should reconstruct one bounded selected contract at a time, not ingest every discovered path.

### Fix

Added bounded Agent4 input construction:

- Select only the top-ranked contract for reconstruction.
- Compact `semantic_contracts`.
- Compact `slices`.
- Drop recursive/legacy fields.
- Add a bounded `decompile_files` list that points only to decompile files on the selected call path.

Measured result:

```text
Agent4 input: about 16 KB
slices: 1
contracts: 1
decompile_files: 1
legacy_source_to_sink_contract: absent
```

Agent4 then completed successfully.

### Compact `semantic_contracts` Example

Compacting `semantic_contracts` is structural pruning, not gzip-style compression.

The pipeline first selects only the contract Agent4 needs:

```python
narrow_reconstruction_scope(input_data, max_contracts=1)
```

Then it keeps only fields that are part of the semantic contract needed for reconstruction:

```python
keep = {
    "contract_id",
    "entry",
    "sink",
    "call_path",
    "required_call_edges",
    "semantic_obligations",
    "input_channel",
    "binary_evidence",
    "quality",
}
```

Fields intentionally dropped include:

```text
created_at
legacy_source_to_sink_contract
quality.reasons
recursive duplicate contract objects
large historical debug fields
```

Example before compaction:

```json
{
  "contract_id": "contract_e8c7f5075502",
  "entry": {
    "name": "hnap_main",
    "address": "0x40f6f8",
    "reason": "D-Link HNAP protocol handler. Calls getenv('HTTP_SOAPACTION')..."
  },
  "sink": {
    "name": "system",
    "address": "0x435148",
    "category": "execution",
    "danger_level": "critical"
  },
  "call_path": ["hnap_main", "system"],
  "required_call_edges": [
    {
      "caller": "hnap_main",
      "caller_addr": "0x40f6f8",
      "callee": "system",
      "callee_addr": "0x435148"
    }
  ],
  "semantic_obligations": [
    {
      "function": "hnap_main",
      "role": "entry",
      "obligation": "preserve"
    },
    {
      "function": "system",
      "role": "sink",
      "obligation": "preserve"
    }
  ],
  "input_channel": {
    "kind": "http_like_environment",
    "delivery": ["envp", "stdin", "socket_shim"]
  },
  "binary_evidence": {
    "entry": {
      "name": "hnap_main",
      "address": "0x40f6f8"
    },
    "sink": {
      "name": "system",
      "address": "0x435148"
    }
  },
  "quality": {
    "fidelity": "semantic_gap_target",
    "campaign_eligible": false,
    "source_to_sink_complete": false,
    "gate_status": "pending_reconstruction",
    "reasons": [
      "large historical reason list...",
      "more repeated gate/debug history..."
    ]
  },
  "created_at": "2026-06-24T07:16:44.549442",
  "legacy_source_to_sink_contract": {
    "model": "agent3_full_call_path_v3",
    "entry_function": "hnap_main",
    "sink_function": "system",
    "path_complete": true,
    "path": ["hnap_main", "system"],
    "required_call_edges": [
      {
        "caller": "hnap_main",
        "callee": "system"
      }
    ],
    "legacy_source_to_sink_contract": {
      "...": "recursive or duplicated legacy evidence"
    }
  }
}
```

Example after compaction:

```json
{
  "contract_id": "contract_e8c7f5075502",
  "entry": {
    "name": "hnap_main",
    "address": "0x40f6f8",
    "reason": "D-Link HNAP protocol handler. Calls getenv('HTTP_SOAPACTION')..."
  },
  "sink": {
    "name": "system",
    "address": "0x435148",
    "category": "execution",
    "danger_level": "critical"
  },
  "call_path": ["hnap_main", "system"],
  "required_call_edges": [
    {
      "caller": "hnap_main",
      "caller_addr": "0x40f6f8",
      "callee": "system",
      "callee_addr": "0x435148"
    }
  ],
  "semantic_obligations": [
    {
      "function": "hnap_main",
      "role": "entry",
      "obligation": "preserve"
    },
    {
      "function": "system",
      "role": "sink",
      "obligation": "preserve"
    }
  ],
  "input_channel": {
    "kind": "http_like_environment",
    "delivery": ["envp", "stdin", "socket_shim"]
  },
  "binary_evidence": {
    "entry": {
      "name": "hnap_main",
      "address": "0x40f6f8"
    },
    "sink": {
      "name": "system",
      "address": "0x435148"
    }
  },
  "quality": {
    "fidelity": "semantic_gap_target",
    "campaign_eligible": false,
    "source_to_sink_complete": false,
    "gate_status": "pending_reconstruction"
  }
}
```

This leaves Agent4 with the paper-level contract tuple:

```text
entry + sink + call_path + required_edges + semantic_obligations + input_channel + binary_evidence
```

and removes repeated legacy/debug state that does not add reconstruction evidence.

### Important Design Constraint

An intermediate ad-hoc idea was rejected: generating a special local reconstruction only when the selected contract was `hnap_main -> system`.

That approach was removed. The final fix is generic:

- no `hnap_main`-specific Agent4 materializer
- no target-specific Agent5 driver generator
- no target-specific Agent6 compiler path

Agent4 still performs reconstruction through the normal pipeline role.

## Issue 4: Agent Prompt Passed Through argv

### Symptom

Large prompts were visible in process command lines and could also hit command-line argument limits.

### Root Cause

`call_claude_agent()` originally passed prompts directly as CLI arguments unless the prompt exceeded a size threshold.

### Fix

Changed Claude invocation to always pass prompts through stdin:

```text
claude -p ...
```

with:

```python
input=full_prompt
```

This fixed both command-line bloat and process-list leakage.

### argv Before/After Example

Before the fix, small prompts were appended directly to the Claude command argv:

```python
cmd = [
    CLAUDE_CMD,
    "-p",
    "--add-dir",
    str(PROJECT_ROOT),
]

if not prompt_via_stdin:
    cmd.append(full_prompt)
```

That produced process listings like this:

```text
/root/.local/bin/claude -p --add-dir /root/FirmFuzz_pipeline \
  "You are DecompilerAndDependencyCompleter. ... \
   ─── STRUCTURED INPUT ────────────────────────────── \
   { \"semantic_contracts\": [ ... thousands of JSON lines ... ] }"
```

This had three practical problems:

```text
1. ps/top process listings became huge and hard to inspect.
2. Prompt contents, including structured binary-analysis evidence, leaked through argv.
3. Large prompts could hit OS command-line length limits before Claude received them.
```

After the fix, the argv is stable and small:

```python
cmd = [
    CLAUDE_CMD,
    "-p",
    "--permission-mode",
    effective_claude_permission_mode(),
    "--add-dir",
    str(PROJECT_ROOT),
]

result = subprocess.run(
    cmd,
    input=full_prompt,
    capture_output=True,
    text=True,
    timeout=timeout_seconds,
    env={**os.environ, "CLAUDE_CODE_HEADLESS": "1"},
)
```

Now `ps -ef` shows only the fixed command:

```text
/root/.local/bin/claude -p --permission-mode acceptEdits \
  --add-dir /root/FirmFuzz_pipeline \
  --allowedTools Read,Write,Edit,MultiEdit,Bash
```

The full prompt is still saved for debugging:

```text
phase_XX/<agent_id>/<agent_id>_prompt.txt
```

but it is no longer exposed through process argv.

## Issue 5: Agent5 Re-Inflated The Prompt To About 4.9 MB

### Symptom

After Agent4 was fixed, Agent5 failed because its generated prompt was again huge:

```text
agent5_fuzzer_generator_input.json: about 4.9 MB
agent5_fuzzer_generator_prompt.txt: about 4.9 MB
```

### Root Cause

`build_agent_input()` collected the first matching field from any upstream agent. That meant Agent3's full `semantic_contracts` could win over Agent4's compact selected-contract output.

A second bug kept `source_to_sink_contract` as a stale alias pointing at an unrelated full contract, while `selected_contract` correctly pointed at the Agent4-selected contract.

### Fix

Changed input propagation to prefer later pipeline outputs over earlier broad discovery outputs.

Also forced:

```text
source_to_sink_contract == selected_contract
```

when both fields are present.

Measured result:

```text
Agent5 input before fix: about 4.9 MB
Agent5 input after fix: about 1.7 KB
selected_contract: contract_e8c7f5075502
source_to_sink_contract: contract_e8c7f5075502
```

## Issue 6: Claude CLI Needed File-Write Approval In Headless Mode

### Symptom

Agent5 returned text instead of JSON:

```text
Approval is needed to write the fuzzer driver file.
Once approved I'll save it and output the final JSON.
```

No fuzzer driver was written.

### Root Cause

Claude Code was running in non-interactive pipeline mode but still used default permission behavior, so file writes stopped for approval.

### First Attempt

Tried:

```text
--permission-mode bypassPermissions
```

but Claude rejected it under root:

```text
--dangerously-skip-permissions cannot be used with root/sudo privileges
```

### Fix

Added configurable Claude permission mode and allowed tools:

```ini
[CLAUDE]
PERMISSION_MODE = acceptEdits
ALLOWED_TOOLS = Read,Write,Edit,MultiEdit,Bash
```

The runner now passes:

```text
--permission-mode acceptEdits
--allowedTools Read,Write,Edit,MultiEdit,Bash
```

This allowed Agent5 to write:

```text
/root/FirmFuzz_pipeline/runs/cgibin_dir645_1.03_20260624_071343_det/hnap_main_fuzzer.c
```

and allowed Agent6 to compile/fix sources.

## Issue 7: Evidence Gate Updated All Contracts Instead Of The Selected Contract

### Symptom

After Agent4 output, many unrelated contracts were affected by the reconstruction result.

### Root Cause

`update_contracts_from_reconstruction()` applied one reconstruction result to every contract in `state["semantic_contracts"]`.

This violates the semantic-contract design: Agent4 reconstructs one selected contract, and the evidence gate should update only that contract.

### Fix

Changed reconstruction quality updates to use `selected_contract.contract_id` when available.

Only the selected contract is updated:

```text
contract_e8c7f5075502
```

## Issue 8: Off-Path Stubs Were Treated As Campaign-Blocking

### Symptom

Agent4 and Agent6 both reported:

```text
campaign_eligible: true
source_to_sink_complete: true
```

but phase 6 still skipped:

```text
Skipping agent7_seed_generator: no campaign-eligible semantic contract remains.
Skipping agent8_fuzzer_runner: no campaign-eligible semantic contract remains.
```

### Root Cause

The reconstruction gate downgraded any non-empty `critical_semantic_stubs` list to `semantic_gap_target`, even when Agent4 explicitly marked those stubs as off the critical GET source-to-sink path.

For this target, reported stubs included:

```text
sobj_* firmware string object library
ixmlParseBuffer / ixmlDocument_free
xmldbc_set / xmldbc_del
sub_412730 / sub_412FBC
```

Agent4/Agent6 classified them as off the critical GET path.

### Fix

Changed the gate policy:

- If `critical_semantic_stubs` exists and `campaign_eligible=false`, downgrade.
- If `critical_semantic_stubs` exists but Agent4/Agent6 says `campaign_eligible=true`, keep the contract eligible and record a warning.

Also added resume-time synchronization from completed Agent4/Agent6 outputs so phase 6 can recover correct contract quality after resuming.

## Issue 9: Agent6 Output Was Not Synced Back Into Contract Quality

### Symptom

Agent6 compiled successfully:

```json
{
  "compilation_status": "success",
  "compile_accuracy_status": "accurate",
  "campaign_eligible": true,
  "source_to_sink_complete": true
}
```

but `state["semantic_contracts"]` still held old ineligible quality values.

### Root Cause

The compile gate read Agent6 output but did not update the selected contract's stored quality before phase 6 skip checks.

### Fix

Added:

```text
sync_contract_quality_from_output()
sync_state_from_completed_agent_outputs()
```

Now resume and post-Agent6 gate application propagate:

```text
fidelity
campaign_eligible
source_to_sink_complete
gate_status
critical_semantic_stubs
```

to the selected contract.

## Issue 10: Pipeline Marked Success Even When Agents Were Skipped

### Symptom

Earlier runs printed:

```text
Pipeline Complete: 6/6 phases
```

even though Agent5/6/7/8 failed or were skipped.

### Root Cause

The phase loop counted phases as completed even when non-critical agents failed. This behavior was visible during debugging.

### Current Handling

For the final verified run, all relevant agents succeeded:

```text
agent4_decompiler: success
agent5_fuzzer_generator: success
agent6_compiler: success
agent7_seed_generator: success
agent8_fuzzer_runner: success, run_status=completed
```

The misleading intermediate "6/6" state is documented here because it made debugging harder. A future hardening step should make final phase success depend on required agent success, not only phase iteration.

## Issue 11: Agent6 Changed Some Dangerous APIs During Compile Repair

### Symptom

IDA decompile evidence for `hnap_main` contains:

```c
char s[260];
sprintf(s, ...);
strcpy(s, v22);
sprintf(s, "sh %s%s.sh ...", "/var/run/", v22);
system(s);
```

The final reconstructed source after Agent6 compile repair contains:

```c
snprintf(...)
strncpy(...)
system(s)
```

### Impact

The command-injection source-to-sink path is still present and was confirmed.

However, the stack-overflow behavior implied by unbounded `sprintf/strcpy` is not preserved in the current compiled reconstruction. Therefore the current fuzz binary cannot be used as proof of the stack overflow.

### Handling

The final vulnerability evaluation explicitly records:

```text
command_injection: confirmed_in_reconstructed_source
stack_overflow: not_verified_in_current_reconstructed_binary
```

Future gate hardening should reject or warn more strongly when Agent6 replaces dangerous sink APIs with bounded variants unless the replacement is explicitly marked as a harness-only safety transformation.

## Final Pipeline Result

Final state:

```text
pipeline_quality: success
completed_phases: [1, 2, 3, 4, 5, 6]
failed_phases: []
agent8 run_status: completed
```

Fuzzer binary:

```text
/root/FirmFuzz_pipeline/runs/cgibin_dir645_1.03_20260624_071343_det/hnap_main_fuzzer
```

Seed directory:

```text
/root/FirmFuzz_pipeline/runs/cgibin_dir645_1.03_20260624_071343_det/seeds
```

Crash report:

```text
/root/FirmFuzz_pipeline/runs/cgibin_dir645_1.03_20260624_071343_det/crash_report.json
```

Vulnerability evaluation:

```text
/root/FirmFuzz_pipeline/runs/cgibin_dir645_1.03_20260624_071343_det/vulnerability_evaluation.json
```

## Fuzz Result

The 60-second fuzz campaign completed:

```text
run_status: completed
returncode: 0
crash_files: []
executions: 32776893
```

No crash was found during the unguided fuzz window.

The fuzzer did discover additional coverage, but the generated framing makes random mutation unlikely to quickly satisfy the exact HNAP SOAPAction shape required for the unauthenticated GET path.

## Targeted Replay Result

A directed replay seed was created:

```text
/root/FirmFuzz_pipeline/runs/cgibin_dir645_1.03_20260624_071343_det/targeted_cmd_injection_seed_local.bin
```

It executed the compiled reconstructed fuzzer once:

```text
hnap_main_fuzzer targeted_cmd_injection_seed_local.bin -runs=1
```

The controlled payload created this marker:

```text
/root/FirmFuzz_pipeline/cmd_injection_marker_local
```

This confirms that the reconstructed source-to-sink path can execute shell metacharacters from `HTTP_SOAPACTION` through `system()`.

## Vulnerability Assessment

### Confirmed In Reconstructed Source

Command injection through:

```text
HTTP_SOAPACTION -> action_name -> shell command string -> system()
```

### Not Confirmed In Current Reconstructed Binary

Stack overflow through `char s[260]` was not confirmed because Agent6 changed unbounded string operations to bounded variants.

### Firmware Confidence

High potential, but full firmware confirmation still requires device/emulated-webserver validation because CGI environment normalization, webserver header handling, and shell quoting need to be verified against the real runtime.

## Verification Commands

Config validation:

```bash
python3 main.py --validate
```

Test suite:

```bash
python3 -m pytest -q
```

Observed result:

```text
17 passed
All configs valid.
```

Pipeline resume commands used during final recovery:

```bash
python3 main.py --resume-state runs/cgibin_dir645_1.03_20260624_071343_det/pipeline_state.json --start-phase 3 --agent-timeout 600 --verbose
python3 main.py --resume-state runs/cgibin_dir645_1.03_20260624_071343_det/pipeline_state.json --start-phase 4 --agent-timeout 600 --verbose
python3 main.py --resume-state runs/cgibin_dir645_1.03_20260624_071343_det/pipeline_state.json --start-phase 6 --agent-timeout 600 --verbose
```

## Files Touched By The Fixes

Core pipeline:

```text
pipeline_runner.py
semantic_contracts.py
main.py
```

Agent configuration:

```text
agents/agent4.json
agents/pipeline.json
agents/agent3.json
agents/agent5.json
agents/agent6.json
agents/agent7.json
agents/agent8.json
```

Project config:

```text
proj.conf
```

Tests:

```text
tests/test_semantic_contracts.py
tests/test_pipeline_config.py
```

Generated run artifacts:

```text
runs/cgibin_dir645_1.03_20260624_071343_det/
```

## Notes

- Do not copy secrets from `proj.conf` into reports or logs.
- The final solution avoids target-specific local reconstruction shortcuts.
- The next high-value hardening is a compile-drift gate that compares Agent4 source-to-sink sink APIs against Agent6 outputs and blocks silent replacement of unsafe binary APIs.
