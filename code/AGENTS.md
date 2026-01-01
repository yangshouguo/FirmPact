# AGENTS.md

This file provides guidance to Codex (Codex.ai/code) when working with code in this repository.

## Project Overview

Firm-Slice-Fuzz is a multi-agent system for automated firmware fuzzing. It takes firmware binaries and produces executable fuzz targets through a JSON-configured pipeline. Binary-analysis evidence is exported from IDA with IDA-NO-MCP, then consumed by deterministic agents and Claude Code CLI-backed reconstruction/harness/compile agents.

## Architecture

The system follows a directed graph workflow where agents pass results downstream:

```
Agent1 (Entry Identification) ──┐
                                 ├──> Agent3 (Call Graph Slicing) ──> Agent4 (Decompilation) ──> Agent4.5 (State Model) ──> Agent5 (Fuzzer Driver) ──> Agent6 (Compilation) ──> Agent7/8 (Seeds + Run)
Agent2 (Sink Identification) ───┘
```

### Agent Responsibilities

- **Agent1**: Identifies protocol entry points (recv, read, getenv callers)
- **Agent2**: Identifies dangerous sink functions (strcpy, memcpy, system, etc.)
- **Agent3**: Generates call graph and slices paths from entry points to sinks
- **Agent4**: Decompiles slices via IDA, resolves dependencies, produces compilable C
- **Agent4.5**: Synthesizes `firmware_state_model` with env vars, filesystem fixtures, path remaps, input channels, sink observation, and reset policy
- **Agent5**: Generates state-aware libFuzzer drivers for each decompiled module
- **Agent6**: Compiles with clang, auto-fixes compilation errors
- **Agent7**: Generates deterministic and state-aware seed corpora
- **Agent8**: Runs fuzzers and records crash, coverage, and state-runtime reports

## Key Files

- `main.py`: Unified entry point; exports IDA-NO-MCP data and runs the pipeline
- `pipeline_runner.py`: JSON-configured orchestration, deterministic agents, resume/rewind, and evidence gates
- `agents/*.json`: Agent schemas, prompts, and pipeline graph
- `semantic_contracts.py`: Semantic contract construction and evidence-gate logic
- `IDANoMCP/`: Headless IDA export and local exported-file adapters
- `tests/`: JSON config, pipeline config, and semantic contract tests

## Running the System

### Prerequisites

1. Configure tool paths in `proj.conf`:
   - `[CLAUDE] CMD`
   - `[IDA_NO_MCP] IDA_PATH`
   - `[IDA_NO_MCP] SCRIPT_PATH`

### Running the Pipeline

```bash
# Run complete pipeline (exports IDA-NO-MCP data automatically when needed)
python main.py /path/to/firmware

# Run with verbose logging
python main.py /path/to/firmware --verbose

# Use an existing IDA-NO-MCP export
python main.py /path/to/firmware --ida-export-dir /path/to/export_for_ai

# Validate agent/pipeline JSON configs
python pipeline_runner.py --validate
```

### Command Line Options

| Option | Description |
|--------|-------------|
| `target_binary` | Path to firmware binary |
| `--ida-export-dir` | Existing IDA-NO-MCP export directory |
| `--start-phase` | Resume from phase N |
| `--agent-timeout` | Timeout per agent in seconds |
| `--verbose, -v` | Enable debug logging |
| `--dry-run` | Print the execution plan without running agents |
| `--validate` | Validate JSON configs |

### Running from Project Root

```bash
PYTHONPATH=. pytest -q
```

## IDA-NO-MCP Export

The agents consume a local `*_export_for_ai` directory instead of querying a
live IDA server. Important files include:
- `decompile/ADDR.c`: decompiled pseudocode with caller/callee headers
- `imports.txt`: imported symbols used by deterministic sink discovery
- `strings.txt`, `exports.txt`, and function metadata used as supporting evidence

The export path is passed through `--ida-export-dir` or generated automatically
from the configured IDA batch executable.

## LLM Configuration

LLM-backed roles are invoked through Claude Code CLI. Configure the executable
with `[CLAUDE] CMD` in `proj.conf` or pass `--claude-cmd`.

## Output Structure

Generated fuzz targets are saved in directories named by entry point function:
```
scandir_main/
  scandir_main.c          # Decompiled source
  firmware_state_model.json
  scandir_main_fuzzer.c   # libFuzzer driver
  scandir_main_fuzzer     # Compiled binary
  seeds/
  crash_report.json
  state_runtime_report.json
```

## Dependencies

Managed via `pyproject.toml` with uv:
- `pytest`: tests
- `jsonschema`: config/schema validation when enabled
- local Python standard-library orchestration for deterministic agents
- Claude Code CLI and IDA Pro are external tools configured outside Python

## Test Directory

All test files are located in the `tests/` directory at project root:
- `tests/test_agents_json.py`: agent and pipeline JSON consistency
- `tests/test_pipeline_config.py`: project config and CLI path resolution
- `tests/test_semantic_contracts.py`: semantic contract, evidence gate, and state-model tests

**IMPORTANT**: When creating new test files, always place them in the `tests/` directory, not in individual module directories.


## Multi-agent pipeline rules

When multiple agents exist (e.g. parser finder, sink analyzer, exploit analyzer):

Each agent must:

- Have a **single clear responsibility**
- Produce **structured output (JSON preferred)**
- Not rely on hidden context from previous agents

Pipeline must:

- Pass **explicit artifacts only**
- Avoid implicit memory leakage
- Be **replayable step-by-step**

## Agent Harness requirements

All agent execution must be wrapped in a harness that enforces:

### Execution control

- max steps
- timeout
- token budget

### Observability

- log every step:
  - input
  - reasoning (if enabled)
  - tool calls
  - outputs

### Reproducibility

- deterministic inputs where possible
- versioned prompts
- stable tool interfaces

### Safety

- restrict tool usage
- sandbox filesystem / execution
- validate all external inputs

---

## Memory & context management (CRITICAL)

Avoid long, unbounded prompts.

### Rules

- Never accumulate raw history indefinitely
- Summarize aggressively between steps
- Keep only:
  - task goal
  - current state
  - necessary artifacts

### Use structured memory

Instead of free text example:

```json
{
  "target_binary": "...",
  "identified_entries": [...],
  "confirmed_paths": [...]
}
