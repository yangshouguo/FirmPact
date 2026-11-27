# CLAUDE.md

This file provides guidance to Claude Code when working with this repository.

## Project Overview

Firm-Slice-Fuzz is a multi-agent pipeline for automated firmware fuzzing. Each agent is driven by the **Claude Code CLI** (`claude`) using JSON configuration files. The pipeline takes firmware binaries and produces executable fuzz targets through 6 stages.

## Architecture

The pipeline is defined in `agents/`:

```
pipeline.json — execution order + global config
    │
    ├── agent1.json  (Phase 1, LLM)  Protocol Entry Identifier      ──┐  (parallel)
    ├── agent2.json  (Phase 1, DET)  Sink Function Identifier       ──┤
    │                                                                  │
    │         ┌────────────────────────────────────────────────────────┘
    │         ▼
    ├── agent3.json  (Phase 2, DET)  Call Graph Slicer + Semantic Relevance (merged Agent3.1)
    │         │
    │         ├──► SPSC: Original symbolic path contracts extracted from IDA decompile C
    │         ▼
    ├── agent35.json (Phase 2, LLM)  Semantic Analyst — ranks contracts by likelihood
    │         │
    │         ▼
    ├── agent4.json  (Phase 3, LLM)  Decompiler + Reconstruction + Combined Validation
    │         │
    │         ├──► SPSC: Reconstructed symbolic path contracts extracted from Agent4 C
    │         ├──► Reconstruction gate (LLM evaluator + clang compile + SPSC equivalence)
    │         ├──► Repair loop: up to N attempts when validation fails
    │         ▼
    ├── agent45.json (Phase 4, LLM)  Firmware State Modeler
    │         │
    │         ▼
    ├── agent5.json  (Phase 5, LLM)  Fuzzer Driver Generator
    │         │
    │         ▼
    ├── agent6.json  (Phase 6, LLM)  Compiler + Fixer
    │         │
    │         ├──► agent7.json  (Phase 7, DET)  Seed Generator         (parallel)
    │         └──► agent8.json  (Phase 7, DET)  Fuzzer Runner + Monitor (parallel)
```

### Key Files

| File | Purpose |
|------|---------|
| `pipeline_runner.py` | Main orchestrator — reads pipeline.json, invokes `claude` CLI per agent, runs evidence gates |
| `agents/pipeline.json` | Pipeline execution order, defaults, global inputs |
| `agents/agent{1-8}.json` | Agent configs with system prompt, I/O schema, tools |
| `pipeline_runner.py` | Config validation, input compaction, SPSC extraction, repair loops |
| `spsc_extractor.py` | Lightweight SPSC extraction from decompiler-style C sources |
| `symbolic_contracts.py` | SPSC schema, expression language, bounded equivalence checker |
| `IDANoMCP/index.py` | Local reader for IDA-NO-MCP `*_export_for_ai` directories |
| `tests/test_agents_json.py` | Configuration validation tests |

## Output Structure

```
pipeline_output/
├── pipeline_state.json       # Full pipeline state (resumable)
├── phase_01/
│   ├── agent1_entry_identifier/
│   └── agent2_sink_identifier/
├── phase_02/
│   ├── agent3_call_graph_slicer/
│   ├── agent35_semantic_analyst/
│   └── spsc/                 # Original SPSC artifacts
├── contracts/                # Per-contract campaign targets
│   ├── campaign_manifest.json
│   └── <contract_id>/
│       ├── pipeline_state.json
│       ├── phase_03/         # Agent4 reconstruction + combined validation
│       │   └── agent4_decompiler/
│       │       ├── agent4_decompiler_output.json
│       │       └── repair_*/  # Repair attempts
│       ├── phase_04/         # Agent4.5 state model
│       ├── phase_05/         # Agent5 fuzzer driver
│       ├── phase_06/         # Agent6 compilation
│       ├── phase_07/         # Agent7 seeds + Agent8 campaign
│       └── campaign_summary.json
```

## Key Design Decisions

- **Each agent is a `claude` CLI invocation** — no Python agent framework needed
- **IDA-NO-MCP export directory** is the primary input (not the binary directly)
- **Pipeline configuration is declarative JSON** — system prompts, schemas, tools all in one place
- **Deterministic agents don't use LLM** — agent2, agent3, agent7, agent8 use no `claude` call
- **Parallel phases** — Phase 1 (entry+sink) and Phase 7 (seeds+fuzz) run concurrently
- **Two-layer semantic contracts** — Entry-to-Sink contracts (what) + Symbolic Path SPSC (how)
- **Repair loops** — Agent4 has a combined evaluator/compiler/SPSC-gate repair loop
- **Configs are versioned** — each `agentX.json` has a `version` field
- **Prompt minimization** — LLM agents receive compact `input_view`; small decompile files (<8KB) are inlined
- **Timeout defaults** — Agent main call: 600s; Agent4 repair: 300s

## Configuration Validation

```bash
python3 pipeline_runner.py --validate
python3 pipeline_runner.py --graph
python3 -m pytest tests/test_agents_json.py -v
```

## Dependencies

- `claude` CLI (`npm install -g @anthropic-ai/claude-code`)
- Python 3.10+ (for the runner script)
- An IDA-NO-MCP `*_export_for_ai` export directory (produced by `IDANoMCP/exporter.py`)
