# Firm-Slice-Fuzz

Multi-agent system for automated firmware fuzzing, built around **Bounded Path Semantic Contracts (SPSC)** — a lightweight, deterministic symbolic behavior model that bridges IDA decompiler output and LLM-reconstructed C code through auditable equivalence checking.

---

## Core Innovation: Bounded Path Semantic Contracts

Reverse engineering and fuzzing firmware binaries faces a fundamental tension:

> **IDA decompiler output is incomplete** — variadic arguments are dropped, types are degraded, control flow is flattened by goto chains. Fuzzing directly from decompiled C loses critical source-to-sink semantics.
>
> **LLM code reconstruction is non-deterministic** — the same path may produce semantically different code across runs. Relying on an LLM's self-assessed fidelity is un-auditable.

**SPSC is the bridge.** For each function path, we extract a bounded symbolic model from the IDA-decompiled C, then after LLM reconstruction extract the same model from the generated C. A deterministic equivalence gate compares them:

```
Original C (decompile/*.c)
    │
    ├──► SPSC Extractor (spsc_extractor.py)
    │       - Tokenizer → Parser → CFG → Condition propagation
    │       - Switch desugaring: case → string_compare predicates
    │       - Contract-aware DNF collapse (preserves auth/parse/dispatch)
    │       - Sink event detection in return nodes
    │
    ▼
Original SPSC                 Reconstructed SPSC
    │                               │
    └──────► Bounded Equivalence Check ◄────┘
                Φ_bad = A ∧ (
                    (PC_o ⊕ PC_r)                      -- path domain
                    ∨ (PC_o ∧ PC_r ∧ O_o ≠ O_r)        -- observable outputs
                    ∨ (PC_o ∧ PC_r ∧ P(F_o) ≠ P(F_r))  -- final state
                    ∨ (PC_o ∧ PC_r ∧ α(E_o) ≠ α(E_r))  -- event trace
                    ∨ (PC_o ∧ PC_r ∧ ¬Safe_r)           -- safety
                )

    Result ◄────── bounds: {max_steps: 4096, loop_unroll: 8, ...}
        │
        ├── bounded_path_equivalent  → campaign eligible
        ├── semantic_mismatch       → drives Agent4 repair loop
        ├── unsupported_semantics   → blocks eligibility
        └── not_generated           → blocks eligibility
```

### Key Properties

- **Deterministic**: SPSC extraction and equivalence checking use fixed algorithms, no LLM involved.
- **Bounded**: All checks run within explicit limits (steps, loop unroll, string length, heap objects).
- **Contract-aware**: Critical functions (auth, parser, dispatcher) are derived from the contract's `semantic_obligations` and `call_path`, so they are never collapsed during DNF compression.
- **Auditable**: Every SPSC artifact carries SHA-256 digests of binary, source, normalized IR, and summary evidence.

---

## SPSC-Driven Pipeline Architecture

```
Firmware binary
  └── IDA-NO-MCP export: imports, exports, strings, decompile/*.c

  ┌─────────────────────────────────────────────────────────┐
  │  Phase 1-2:  Build Original SPSCs                       │
  │                                                         │
  │  Agent1 (entry discovery) ─┐                            │
  │                            ├──► Agent3 (call graph       │
  │  Agent2 (sink discovery) ──┘     slicing + contracts)   │
  │                                      │                   │
  │                            Original SPSC Extraction     │
  │                            construct_original_spsc_     │
  │                            artifacts()                  │
  │                                      │                   │
  │                            Agent3.5 (LLM ranking)       │
  │                                      │                   │
  │                            Top-K selection              │
  └──────────────────────────────────┬──────────────────────┘
                                     ▼
  ┌─────────────────────────────────────────────────────────┐
  │  Phase 3:  SPSC Equivalence Gate + Repair Loop           │
  │                                                         │
  │  Agent4 (LLM reconstruction)                            │
  │    ├── LLM Evaluator (7 rules: syntax, control flow,    │
  │    │   varargs, argument count, parity, eligibility)     │
  │    ├── Clang Compile Check                              │
  │    └── SPSC Equivalence Gate                            │
  │           ├── bounded_path_equivalent  → proceed        │
  │           └── semantic_mismatch/timeout → repair loop   │
  │                  ├── source files exist → edit mode     │
  │                  └── no source files  → full regen      │
  └──────────────────────────────────┬──────────────────────┘
                                     ▼
  ┌─────────────────────────────────────────────────────────┐
  │  Phase 4-7:  Carry Verified Contracts Through Fuzzing    │
  │                                                         │
  │  Agent4.5 → State Model                                 │
  │  Agent5    → Fuzzer Harness                             │
  │  Agent6    → Compilation + Fixes                        │
  │  Agent7    → State-Aware Seeds                          │
  │  Agent8    → Fuzz Campaign + Evidence Summary            │
  └─────────────────────────────────────────────────────────┘
```

The pipeline has two execution scopes. **Phases 1—2** are global analysis that discover entries, sinks, slices, and Original SPSC artifacts for the firmware application. **Phases 3—7** run independently per selected contract under `contracts/<contract_id>/`, each with its own SPSC equivalence gate, repair loop, and campaign evidence.

Evidence gates run after relevant phases. SPSC equivalence is the **deterministic authority** — an LLM's `campaign_eligible=true` claim cannot override a failing SPSC gate.

---

### Agent Responsibilities (SPSC Data Flow)

| Agent | Role | SPSC Relationship |
|-------|------|-------------------|
| IDA export | Binary-analysis artifact extraction | Produces `decompile/*.c` — the source for Original SPSC extraction |
| Agent1 | Entry function discovery | Defines path start for entry-to-sink contracts |
| Agent2 | Vulnerability-aware sink identification | Defines path end; sink aliases used for SPSC `sink_events` matching |
| Agent3 | Deterministic call graph slicing + contract construction | Builds entry-to-sink contracts; triggers **Original SPSC** extraction |
| Agent3.5 | LLM semantic analyst (likelihood ranking) | Ranks contracts for Top-K selection; cannot override SPSC gate |
| Agent4 | Code reconstruction + SPSC equivalence gate + repair loop | Generates C, triggers **Reconstructed SPSC** extraction, runs `check_bounded_semantic_equivalence()` |
| Agent4.5 | Firmware state model synthesis | Builds runtime environment on top of SPSC-verified paths |
| Agent5 | State-aware libFuzzer driver generation | Ensures fuzz input reaches the SPSC-modeled source |
| Agent6 | Compilation + auto-fix | Compiles SPSC-verified source; compilation gate checks for stub errors |
| Agent7 | Seed corpus generation | Creates initial seeds matching the contract's vulnerability class |
| Agent8 | Fuzz campaign + evidence summarization | Runs fuzzing on SPSC-verified + compiled targets |

---

## Two-Layer Semantic Contract System

FirmFuzz separates **what must be retained** (entry-to-sink topology) from **how a path computes its behavior** (per-function SPSC):

```text
Entry-to-Sink Semantic Contract
  ├── entry, sink, input channel, call path, required call edges
  ├── cross-function source-to-sink obligations
  └── references to Symbolic Path Semantic Contracts

Symbolic Path Semantic Contract (SPSC)
  ├── assumptions and path condition
  ├── symbolic state updates
  ├── canonical sink events with reachability conditions
  ├── observable outputs and final-state projection
  └── safety assertions and modeling uncertainties
```

### Entry-to-Sink Contract Example

```json
{
  "contract_id": "contract_d1bcd1361933",
  "entry": {"name": "pigwidgeoncgi_main", "address": "0x40c670"},
  "sink": {"name": "system", "address": "0x435148"},
  "call_path": ["pigwidgeoncgi_main", "lxmldbc_system", "system"],
  "semantic_obligations": [
    {"function": "pigwidgeoncgi_main", "obligation": "preserve"},
    {"function": "lxmldbc_system", "obligation": "preserve"}
  ],
  "symbolic_path_contract_refs": [
    {"role": "original", "path_id": "path_001", "digest": "sha256:..."}
  ]
}
```

### SPSC Artifact Example

```json
{
  "schema_version": 1,
  "function": {"name": "lxmldbc_system", "address": "0x413394", "architecture": "mips32", "pointer_width": 32},
  "path_id": "path_9d718822f008defd",
  "bounds": {"max_steps": 4096, "loop_unroll": 8, "max_string_length": 4096, "max_heap_objects": 32},
  "symbolic_inputs": [{"name": "call_result:sub_40cd50:truthy", "sort": "bool"}],
  "path_condition": [true],
  "sink_events": [{
    "kind": "sink", "identity": "system", "arg_count": 1,
    "condition": {"op": "var", "name": "call_result:sub_40cd50:truthy", "sort": "bool"}
  }],
  "safety_assertions": [true],
  "uncertainties": [],
  "artifact_digests": {"contract": "sha256:..."}
}
```

---

## Output Structure

```
pipeline_output/
├── pipeline_state.json
├── phase_01/
│   ├── agent1_entry_identifier/
│   └── agent2_sink_identifier/
├── phase_02/
│   ├── agent3_call_graph_slicer/
│   ├── agent35_semantic_analyst/
│   └── spsc/                 # Original SPSC artifacts (from decompile/*.c)
├── contracts/
│   ├── campaign_manifest.json
│   └── <contract_id>/
│       ├── pipeline_state.json
│       ├── phase_03/
│       │   └── agent4_decompiler/
│       │       ├── agent4_decompiler_output.json
│       │       ├── agent4_validation_00/   # LLM evaluator + compile check
│       │       ├── repair_01/              # Repair attempts
│       │       └── ...
│       ├── phase_03/spsc/                  # Reconstructed SPSC + counterexamples
│       ├── phase_04/                       # Agent4.5 firmware_state_model
│       ├── phase_05/                       # Agent5 fuzzer driver
│       ├── phase_06/                       # Agent6 compiled binary
│       ├── phase_07/                       # Agent7 seeds + Agent8 campaign
│       └── campaign_summary.json
```

---

## Quick Start

### Prerequisites

1. Install dependencies:
   ```bash
   uv sync
   ```

2. Prepare IDA-NO-MCP:

   **Prerequisites:**
   - [Python](https://www.python.org/downloads/) (**3.11 or higher**)
     - Use `idapyswitch` to switch to the newest Python version
   - [IDA Pro](https://hex-rays.com/ida-pro) (8.3 or higher, 9 recommended)
     - **IDA Free is not supported**

   **Installation:**

   Configure tool paths in `proj.conf`:
   ```ini
   [CLAUDE]
   CMD = /root/.local/bin/claude

   [IDA_NO_MCP]
   SCRIPT_PATH = /path/to/IDA-NO-MCP/INP.py
   IDA_PATH = /path/to/idat
   ```

   CLI flags such as `--claude-cmd` and `--ida-path` override `proj.conf`.

### Run Pipeline

```bash
# Run complete pipeline (exports IDA-NO-MCP data automatically)
python3 main.py /path/to/firmware

# Run with verbose logging
python3 main.py /path/to/firmware --verbose

# Start from a later phase when upstream artifacts already exist
python3 main.py /path/to/firmware --ida-export-dir /path/to/firmware_export_for_ai --start-phase 3

# Use an existing IDA-NO-MCP export directory
python3 main.py /path/to/firmware --ida-export-dir /path/to/firmware_export_for_ai

# Direct runner entry is equivalent
python3 pipeline_runner.py /path/to/firmware
```

### Command Line Options

| Option | Description |
|--------|-------------|
| `target_binary` | Path to firmware binary. If `--ida-export-dir` is omitted, IDA-NO-MCP export runs automatically. |
| `--output-dir` | Pipeline output directory. Defaults to `./pipeline_output`. |
| `--resume-state` | Resume from an existing `pipeline_state.json`. |
| `--agent-timeout` | Timeout per agent in seconds (default: 600; Agent4 repair: 300) |
| `--start-phase` | Start from pipeline phase N (1-7). For per-contract phases 3-7, valid target checkpoints are reused. |
| `--stop-after-phase` | Stop after completing phase N. |
| `--fuzz-time` | libFuzzer `-max_total_time` in seconds. |
| `--max-contracts` | Top-K semantic contracts to run as independent campaigns. |
| `--semantic-analysis` | `llm` or `off`; controls Agent3.5 semantic enrichment. |
| `--semantic-analysis-budget` | Maximum contracts sent to the LLM semantic analyst. |
| `--verbose, -v` | Enable debug logging |
| `--dry-run` | Print execution plan without running agents. |
| `--ida-export-dir` | Existing `*_export_for_ai` directory; skips automatic export. |
| `--ida-path` | Path to IDA batch executable, overriding `proj.conf`. |
| `--claude-cmd` | Path to Claude Code CLI, overriding `proj.conf`. |
| `--agent3-max-paths-per-sink` | Max BFS paths retained per entry-sink pair. |
| `--agent3-max-path-depth` | Max BFS path depth in call graph nodes. |
| `--graph` / `--validate` | Print graph or validate JSON configs. |

---

## Files

```
main.py                   # Unified entry point
pipeline_runner.py        # Orchestration, evidence gates, SPSC extraction, repair loops
agents/                   # Agent and pipeline JSON schemas/prompts
spsc_extractor.py         # SPSC extraction from C sources
symbolic_contracts.py     # SPSC schema, expression language, bounded equivalence checker
symbolic_path_contract.schema.json  # Versioned SPSC JSON Schema
semantic_contracts.py     # Semantic contract construction and evidence gates
IDANoMCP/
  exporter.py             # Headless IDA-NO-MCP export launcher
  index.py                # Local query adapter over exported files
```

---

## References

- **SPSC Extractor**: [`spsc_extractor.py`](spsc_extractor.py) — tokenizer, parser, CFG, condition propagation, switch desugaring, contract-aware DNF compression
- **Symbolic Contracts**: [`symbolic_contracts.py`](symbolic_contracts.py) — SPSC schema, expression canonicalization, `check_bounded_semantic_equivalence()`
- **Pipeline Runner**: [`pipeline_runner.py`](pipeline_runner.py) — `build_llm_input_view()`, `_run_agent4_reconstruction_repair_loop()`, evidence gates
